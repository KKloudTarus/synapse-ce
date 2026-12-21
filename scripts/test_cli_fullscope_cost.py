#!/usr/bin/env python3
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import cli_fullscope_cost as cost


FAKE_CLI = """#!{python}
import json, os, signal, sys, time
root = sys.argv[2]
mode = os.environ.get("FAKE_MODE", "ok")
if os.environ.get("FAKE_ENV_OUT"):
    with open(os.environ["FAKE_ENV_OUT"], "a", encoding="utf-8") as sink:
        # Only the variables the runner controls; ambient toolchain settings such as GOPATH vary by host.
        env = {{k: v for k, v in os.environ.items() if k.startswith("SYNAPSE_") or k in {runtime!r}}}
        go_env = {{k: v for k, v in os.environ.items() if k in {gocommand!r} or k in {gotoolchain!r}}}
        sink.write(json.dumps({{"argv": sys.argv[1:], "env": env, "go_env": go_env}}) + "\\n")
if os.environ.get("FAKE_KILL_AT"):
    counter = os.environ["FAKE_COUNTER"]
    calls = (int(open(counter).read()) if os.path.exists(counter) else 0) + 1
    open(counter, "w").write(str(calls))
    if calls == int(os.environ["FAKE_KILL_AT"]):
        os.kill(os.getppid(), signal.SIGKILL)
if mode == "fail":
    sys.stderr.write("boom\\n")
    sys.exit(3)
findings = [{{"path": os.path.join(root, "pkg", "a.js"), "rule": "r1"}}]
if mode == "drop":
    findings = []
doc = {{
    "scan_id": str(time.time_ns()),
    "generated_at": str(time.time()),
    "findings": findings,
    "engine_outcomes": [{{"engine": "sast", "status": "partial" if mode == "partial" else "complete"}}],
}}
sys.stdout.write(json.dumps(doc))
"""


class FullScopeCostTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cli = self.root / "fake-cli"
        self.cli.write_text(FAKE_CLI.format(python=sys.executable, runtime=cost.GO_RUNTIME_ENV, gocommand=cost.GO_COMMAND_ENV, gotoolchain=cost.GO_TOOLCHAIN_ENV), encoding="utf-8")
        self.cli.chmod(self.cli.stat().st_mode | stat.S_IXUSR)
        for name in ("original", "panel"):
            pkg = self.root / name / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "a.js").write_text(f"module.exports = '{name}'\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def manifest(self, **overrides):
        manifest = {
            "schema": cost.MANIFEST_SCHEMA,
            "cli": str(self.cli),
            "args": ["scan", "{input}", "--offline", "--json"],
            "inputs": [
                {"name": "original", "path": str(self.root / "original")},
                {"name": "panel", "path": str(self.root / "panel")},
            ],
            "repetitions": 3,
            "settings": {"FAKE_MODE": "ok", "SYNAPSE_API_TOKEN": "secret-value"},
            "normalize": {"drop_keys": ["scan_id", "generated_at"]},
        }
        manifest.update(overrides)
        path = self.root / "manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    def run_and_summarize(self, manifest_path):
        receipts = self.root / "receipts.jsonl"
        code = cost.main(["run", "--manifest", str(manifest_path), "--out", str(receipts)])
        self.assertEqual(code, 0)
        sessions, runs = cost.load_receipts(receipts)
        return sessions, runs, cost.summarize(sessions, runs)

    def test_three_repetitions_reconcile_after_normalization(self):
        sessions, runs, summary = self.run_and_summarize(self.manifest())
        self.assertTrue(summary["complete"], summary["problems"])
        self.assertEqual(len(runs), 6)
        self.assertEqual([run["input"] for run in runs[:2]], ["original", "panel"])  # interleaved order
        for name in ("original", "panel"):
            entry = summary["inputs"][name]
            self.assertEqual(entry["successful"], 3)
            self.assertTrue(entry["reconciled"])
            self.assertEqual(len(entry["normalized_outputs"]), 1)
            for metric in ("wall_seconds", "cpu_seconds", "peak_rss_bytes", "output_bytes"):
                self.assertEqual(entry[metric]["n"], 3)
                self.assertLessEqual(entry[metric]["min"], entry[metric]["median"])
                self.assertLessEqual(entry[metric]["median"], entry[metric]["max"])
        # The raw output differs every run because of the volatile fields; only the normalized digest is stable.
        raw = {run["output_digest"] for run in runs if run["input"] == "original"}
        self.assertEqual(len(raw), 3)
        # The two inputs keep separate identities even when their normalized documents happen to match.
        self.assertNotEqual(summary["inputs"]["original"]["input_identities"],
                            summary["inputs"]["panel"]["input_identities"])
        settings = sessions[0]["environment"]["settings"]
        self.assertEqual(settings["SYNAPSE_API_TOKEN"], "<redacted>")
        self.assertEqual(settings["FAKE_MODE"], "ok")
        self.assertNotIn("secret-value", (self.root / "receipts.jsonl").read_text(encoding="utf-8"))

    def test_failed_attempts_stay_visible_and_block_completion(self):
        _, runs, summary = self.run_and_summarize(self.manifest(settings={"FAKE_MODE": "fail"}))
        self.assertFalse(summary["complete"])
        self.assertTrue(all(run["status"] == "failed" for run in runs))
        entry = summary["inputs"]["original"]
        self.assertEqual(entry["attempts"], 3)
        self.assertEqual(entry["successful"], 0)
        self.assertEqual(len(entry["not_counted"]), 3)
        self.assertIn("exit code 3", entry["not_counted"][0]["reason"])
        self.assertIsNone(entry["wall_seconds"])

    def test_a_dropped_record_or_changed_coverage_breaks_reconciliation(self):
        _, runs, _ = self.run_and_summarize(self.manifest(repetitions=3))
        baseline = [run for run in runs if run["input"] == "original"]
        for mode in ("drop", "partial"):
            with self.subTest(mode=mode):
                receipts = self.root / f"{mode}.jsonl"
                cost.main(["run", "--manifest", str(self.manifest(settings={"FAKE_MODE": mode})), "--out", str(receipts)])
                _, changed = cost.load_receipts(receipts)
                mixed = baseline[:2] + [run for run in changed if run["input"] == "original"][:1]
                for run in mixed:
                    run["manifest_digest"] = baseline[0]["manifest_digest"]
                summary = cost.summarize([], mixed)
                self.assertFalse(summary["inputs"]["original"]["reconciled"])
                self.assertFalse(summary["complete"])

    def test_signing_seeds_and_private_keys_never_reach_receipts(self):
        settings = {"SYNAPSE_EVIDENCE_SIGNING_SEED": "seed-value", "SYNAPSE_EGRESS_GRANT_SIGNING_SEED": "grant-seed-value",
                    "SYNAPSE_FLEET_PRIVATE_PEM": "private-value", "FAKE_MODE": "ok"}
        sessions, _, _ = self.run_and_summarize(self.manifest(settings=settings))
        recorded = sessions[0]["environment"]["settings"]
        for name in ("SYNAPSE_EVIDENCE_SIGNING_SEED", "SYNAPSE_EGRESS_GRANT_SIGNING_SEED", "SYNAPSE_FLEET_PRIVATE_PEM"):
            self.assertEqual(recorded[name], "<redacted>")
        receipts = (self.root / "receipts.jsonl").read_text(encoding="utf-8")
        for value in ("seed-value", "grant-seed-value", "private-value"):
            self.assertNotIn(value, receipts)

    def test_a_scheduled_input_without_attempts_blocks_completion(self):
        sessions, runs, _ = self.run_and_summarize(self.manifest(order="blocked"))
        # A session interrupted after the first input's block leaves no receipt for the second input.
        interrupted = cost.summarize(sessions, [run for run in runs if run["input"] == "original"])
        self.assertFalse(interrupted["complete"])
        self.assertEqual(interrupted["inputs"]["panel"]["attempts"], 0)
        self.assertIn("panel: 0 successful repetitions", " ".join(interrupted["problems"]))
        header_only = cost.summarize(sessions, [])
        self.assertFalse(header_only["complete"])

    def run_killed(self, manifest_path, receipts, kill_at):
        # Run the harness in its own process so the fake CLI can kill it at one attempt, as an interrupted
        # session would be. The trigger comes from the caller's environment, so the manifest stays the same.
        script = Path(cost.__file__).resolve()
        env = dict(os.environ, FAKE_KILL_AT=str(kill_at), FAKE_COUNTER=str(self.root / f"counter-{kill_at}"))
        result = subprocess.run([sys.executable, str(script), "run", "--manifest", str(manifest_path), "--out", str(receipts)],
                                capture_output=True, text=True, env=env)
        self.assertLess(result.returncode, 0, result.stderr)

    def test_a_session_killed_before_its_last_repetition_is_not_complete(self):
        receipts = self.root / "receipts.jsonl"
        self.run_killed(self.manifest(repetitions=5), receipts, kill_at=7)
        sessions, runs = cost.load_receipts(receipts)
        self.assertEqual(len(runs), 6)  # every input already has at least 3 successful repetitions
        summary = cost.summarize(sessions, runs)
        self.assertFalse(summary["complete"])
        self.assertIn("original: 3 of 5 scheduled attempts recorded", summary["problems"])

    def test_a_killed_second_session_is_not_complete(self):
        manifest = self.manifest()
        receipts = self.root / "receipts.jsonl"
        self.assertEqual(cost.main(["run", "--manifest", str(manifest), "--out", str(receipts)]), 0)
        self.run_killed(manifest, receipts, kill_at=2)
        sessions, runs = cost.load_receipts(receipts)
        self.assertEqual((len(sessions), len(runs)), (2, 7))
        summary = cost.summarize(sessions, runs)
        self.assertFalse(summary["complete"])
        self.assertIn("original: 4 of 6 scheduled attempts recorded", summary["problems"])
        self.assertIn("panel: 3 of 6 scheduled attempts recorded", summary["problems"])

    def test_child_sees_only_manifest_synapse_and_go_runtime_settings(self):
        env_out = self.root / "env.jsonl"
        caller = {"SYNAPSE_LEAK": "caller-value", "GOMAXPROCS": "1", "GOGC": "off", "GOMEMLIMIT": "1MiB"}
        settings = {"FAKE_MODE": "ok", "FAKE_ENV_OUT": str(env_out), "SYNAPSE_SCAN_CACHE_ENABLED": "false", "GOMAXPROCS": "2"}
        with mock.patch.dict(os.environ, caller):
            sessions, _, summary = self.run_and_summarize(self.manifest(settings=settings))
        self.assertTrue(summary["complete"], summary["problems"])
        seen = [json.loads(line) for line in env_out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(seen), 6)
        for child in seen:
            self.assertEqual(child["env"], {"SYNAPSE_SCAN_CACHE_ENABLED": "false", "GOMAXPROCS": "2"})
        self.assertEqual(sessions[0]["environment"]["go_runtime"], {"GOMAXPROCS": "2"})

    def test_ambient_go_command_settings_never_reach_the_child_and_toolchain_paths_are_recorded(self):
        env_out = self.root / "env.jsonl"
        gobin = self.root / "gobin"
        gobin.mkdir()
        fake_go = gobin / "go"
        # Answers `go env -json` with what it was given, so the record shows the pinned environment.
        fake_go.write_text("#!/bin/sh\nprintf '{\"GOMODCACHE\":\"%s\",\"GOFIPS140\":\"%s\"}' \"$GOMODCACHE\" \"$GOFIPS140\"\n", encoding="utf-8")
        fake_go.chmod(fake_go.stat().st_mode | stat.S_IXUSR)
        caller = {
            "GOFIPS140": "bogus",
            "GOEXPERIMENT": "bogus",
            "GO111MODULE": "off",
            "GOFLAGS": "-mod=vendor",
            "GOWORK": "/elsewhere/go.work",
            "GOTOOLCHAIN": "go1.99.0",
            "GOENV": "/elsewhere/env",
            "GOROOT": "/opt/go-ambient",
            "GOPATH": "/home/ambient/go",
            "GOMODCACHE": "/home/ambient/go/pkg/mod",
            "PATH": str(gobin) + os.pathsep + os.environ.get("PATH", ""),
        }
        settings = {"FAKE_MODE": "ok", "FAKE_ENV_OUT": str(env_out), "GOFLAGS": "-mod=readonly"}
        with mock.patch.dict(os.environ, caller):
            sessions, _, summary = self.run_and_summarize(self.manifest(settings=settings))
        self.assertTrue(summary["complete"], summary["problems"])
        seen = [json.loads(line) for line in env_out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(seen), 6)
        for child in seen:
            # Ambient go-command settings are stripped; the manifest's own value still applies.
            self.assertEqual(child["go_env"], {
                "GOFLAGS": "-mod=readonly",
                "GOROOT": "/opt/go-ambient",
                "GOPATH": "/home/ambient/go",
                "GOMODCACHE": "/home/ambient/go/pkg/mod",
            })
        environment = sessions[0]["environment"]
        self.assertEqual(environment["go_command"], {"GOFLAGS": "-mod=readonly"})
        toolchain = environment["go_toolchain"]
        self.assertEqual(toolchain["GOROOT"], "/opt/go-ambient")
        self.assertEqual(toolchain["GOPATH"], "/home/ambient/go")
        self.assertEqual(toolchain["GOMODCACHE"], "/home/ambient/go/pkg/mod")
        self.assertEqual(toolchain["go_executable"], str(fake_go))
        self.assertEqual(toolchain["go_executable_sha256"], cost.sha256_file(fake_go))
        self.assertEqual(toolchain["go_env"], {"GOMODCACHE": "/home/ambient/go/pkg/mod", "GOFIPS140": ""})

    def test_the_configured_go_binary_is_the_one_recorded(self):
        gobin = self.root / "gobin"
        gobin.mkdir()
        for name in ("go", "go-pinned"):
            (gobin / name).write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
            (gobin / name).chmod((gobin / name).stat().st_mode | stat.S_IXUSR)
        with mock.patch.dict(os.environ, {"PATH": str(gobin)}):
            record = cost.go_toolchain_record(cost.child_environment({"settings": {"SYNAPSE_GO_BIN": str(gobin / "go-pinned")}}))
        self.assertEqual(record["go_executable"], str(gobin / "go-pinned"))
        self.assertTrue(record["go_env"].startswith("unavailable: "), record["go_env"])

    def test_unset_toolchain_paths_and_a_missing_go_are_recorded_as_such(self):
        clean = {key: value for key, value in os.environ.items() if key not in cost.GO_TOOLCHAIN_ENV}
        clean["PATH"] = str(self.root / "no-such-dir")
        with mock.patch.dict(os.environ, clean, clear=True):
            record = cost.go_toolchain_record(cost.child_environment({"settings": {}}))
        self.assertEqual(record, {"GOROOT": "unset", "GOPATH": "unset", "GOMODCACHE": "unset", "go_executable": "not found"})

    def test_arguments_reach_the_cli_without_a_shell(self):
        env_out = self.root / "env.jsonl"
        args = ["scan", "{input}", "--json", "$(touch pwned);x", "a b", "*"]
        self.run_and_summarize(self.manifest(args=args, settings={"FAKE_MODE": "ok", "FAKE_ENV_OUT": str(env_out)}))
        first = json.loads(env_out.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(first["argv"], ["scan", str((self.root / "original").resolve()), "--json", "$(touch pwned);x", "a b", "*"])
        self.assertFalse((self.root / "pwned").exists())

    def test_a_bare_cli_name_runs_the_file_it_hashes(self):
        decoys = self.root / "decoys"
        decoys.mkdir()
        decoy = decoys / "fake-cli"
        decoy.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")
        decoy.chmod(decoy.stat().st_mode | stat.S_IXUSR)
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            with mock.patch.dict(os.environ, {"PATH": f"{decoys}{os.pathsep}{os.environ.get('PATH', '')}"}):
                sessions, runs, summary = self.run_and_summarize(self.manifest(cli="fake-cli"))
        finally:
            os.chdir(cwd)
        self.assertTrue(summary["complete"], summary["problems"])
        self.assertEqual(runs[0]["cli_digest"], cost.sha256_file(self.cli))

    def test_credentials_in_setting_urls_never_reach_receipts(self):
        settings = {"FAKE_MODE": "ok", "SYNAPSE_OSV_URL": "https://ci:pw-value@mirror.example/osv",
                    "HTTPS_PROXY": "http://proxyuser@proxy.example:3128", "SYNAPSE_DEPSDEV_URL": "https://deps.example/v3?page=2",
                    "SYNAPSE_KEV_URL": "https://kev.example/feed?format=json&access_token=tok-value",
                    "SYNAPSE_EPSS_URL": "https://epss.example/data?X-Amz-Signature=sig-value"}
        sessions, _, _ = self.run_and_summarize(self.manifest(settings=settings))
        recorded = sessions[0]["environment"]["settings"]
        self.assertEqual(recorded["SYNAPSE_OSV_URL"], "<redacted>")
        self.assertEqual(recorded["HTTPS_PROXY"], "<redacted>")
        self.assertEqual(recorded["SYNAPSE_DEPSDEV_URL"], "https://deps.example/v3?page=2")
        self.assertEqual(recorded["SYNAPSE_KEV_URL"], "<redacted>")
        self.assertEqual(recorded["SYNAPSE_EPSS_URL"], "<redacted>")
        receipts = (self.root / "receipts.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("pw-value", receipts)
        self.assertNotIn("proxyuser", receipts)
        self.assertNotIn("tok-value", receipts)
        self.assertNotIn("sig-value", receipts)

    def test_changed_input_is_reported(self):
        _, runs, _ = self.run_and_summarize(self.manifest())
        original = [run for run in runs if run["input"] == "original"]
        original[1]["input_identity"] = dict(original[1]["input_identity"], digest="sha256:" + "0" * 64)
        summary = cost.summarize([], original)
        self.assertIn("the input changed", " ".join(summary["problems"]))

    def test_manifest_is_validated_before_any_run(self):
        cases = {
            "two repetitions": {"repetitions": 2},
            "no input placeholder": {"args": ["scan", "--json"]},
            "duplicate input names": {"inputs": [{"name": "a", "path": "x"}, {"name": "a", "path": "y"}]},
            "input without a path": {"inputs": [{"name": "a"}]},
            "unknown order": {"order": "random"},
            "non-string setting": {"settings": {"FAKE_MODE": 1}},
        }
        for name, override in cases.items():
            with self.subTest(name):
                with self.assertRaises(cost.ManifestError):
                    cost.load_manifest(self.manifest(**override))

    def test_input_identity_tracks_content_and_paths(self):
        tree = self.root / "original"
        first = cost.input_identity(tree)
        self.assertEqual(first, cost.input_identity(tree))
        (tree / "pkg" / "a.js").write_text("changed\n", encoding="utf-8")
        self.assertNotEqual(first["digest"], cost.input_identity(tree)["digest"])
        os.rename(tree / "pkg" / "a.js", tree / "pkg" / "b.js")
        self.assertEqual(cost.input_identity(tree)["files"], 1)

    def test_normalization_drops_keys_and_input_root_only(self):
        document = {"scan_id": "x", "nested": [{"generated_at": "t", "path": "/in/pkg/a.js", "rule": "r"}]}
        normalized = cost.normalize_document(document, ["scan_id", "generated_at"], "/in")
        self.assertEqual(normalized, {"nested": [{"path": "<input>/pkg/a.js", "rule": "r"}]})

    def test_profile_top_reports_outermost_focus_without_summing(self):
        text = """File: synapse-cli
Duration: 5.35s, Total samples = 16.06s (300.19%)
      flat  flat%   sum%        cum   cum%
     0.10s  0.62%  0.62%     10.95s 68.18%  github.com/x/sast.(*Analyzer).ScanSource
     0.20s  1.25%  1.87%      9.80s 61.02%  github.com/x/sast.evaluateFile
     3.10s 19.30% 21.17%      3.10s 19.30%  regexp.(*Regexp).doExecute
"""
        report = cost.parse_top(text, focus=["sast."])
        hours = """Duration: 2.1hrs, Total samples = 2.5hrs (119.05%)
     0.01hrs  0.40%  0.40%      1.50hrs 60.00%  github.com/x/sast.(*Analyzer).ScanSource
       100s  1.11%  1.51%        200s  2.22%  github.com/x/sast.evaluateFile
"""
        self.assertEqual(cost.parse_top(hours, focus=["sast."])["focus"][0]["match"]["cum_seconds"], 5400.0)
        self.assertEqual(report["total_samples"], "16.06s")
        self.assertEqual(len(report["rows"]), 3)
        match = report["focus"][0]["match"]
        self.assertEqual(match["function"], "github.com/x/sast.(*Analyzer).ScanSource")
        self.assertAlmostEqual(match["cum_percent"], 68.18)

    def test_summarize_exit_code_follows_completeness(self):
        _, _, _ = self.run_and_summarize(self.manifest())
        with redirect_stdout(io.StringIO()) as out:
            code = cost.main(["summarize", "--receipts", str(self.root / "receipts.jsonl")])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["complete"])


if __name__ == "__main__":
    unittest.main()
