#!/usr/bin/env python3
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import stat
import sys
import tempfile
import unittest

import cli_fullscope_cost as cost


FAKE_CLI = """#!{python}
import json, os, sys, time
root = sys.argv[2]
mode = os.environ.get("FAKE_MODE", "ok")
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
        self.cli.write_text(FAKE_CLI.format(python=sys.executable), encoding="utf-8")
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
