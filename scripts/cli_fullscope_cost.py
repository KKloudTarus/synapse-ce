#!/usr/bin/env python3
"""Record the full-scope cost of synapse-cli runs on pinned dependency inputs.

Three subcommands:

  run          time the stock CLI binary under one frozen manifest and append one receipt per attempt
  summarize    reconcile the receipts and report median and range per input
  profile-top  report cumulative CPU attribution from a pprof file taken outside the timed runs

The timed boundary is the child process: it starts at spawn and ends when wait4 returns the
child's resource usage. Hashing the input, normalizing the output and writing the receipt happen
outside that boundary. Profiles are never taken during a timed run.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path


MANIFEST_SCHEMA = "synapse-cli-fullscope-cost-manifest-v1"
RECEIPT_SCHEMA = "synapse-cli-fullscope-cost-receipt-v1"
SUMMARY_SCHEMA = "synapse-cli-fullscope-cost-summary-v1"
PROFILE_SCHEMA = "synapse-cli-fullscope-cost-profile-v1"
MIN_REPETITIONS = 3
COVERAGE_KEYS = (
    "engine_outcomes",
    "analysis_coverage",
    "result_accounting",
    "unreadable_coverage",
    "source_warnings",
    "sast_language_coverage",
    "iac_unprocessed_inputs",
    "risk_unavailable",
)
SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|DSN|SEED|PRIVATE)", re.IGNORECASE)
URL_CREDENTIALS = re.compile(r"://[^/@\s]+@")
URL_SECRET_QUERY = re.compile(r"[?&][^=&#\s]*(TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|SIGNATURE|SIG|AUTH)[^=&#\s]*=", re.IGNORECASE)
# Go runtime settings change what a run costs, so the child sees only those the manifest sets.
GO_RUNTIME_ENV = ("GOMAXPROCS", "GOMEMLIMIT", "GOGC", "GODEBUG", "GOTRACEBACK")
# The CLI's offline Go metadata step (gomodgraph) runs the go command with the child's environment.
# It pins GOPROXY, GOFLAGS, GOWORK, GOTOOLCHAIN, GOEXPERIMENT and GO111MODULE itself, but these
# pass through and decide which toolchain and module cache answer, so every session records them.
GO_TOOLCHAIN_ENV = ("GOROOT", "GOPATH", "GOMODCACHE")
# Ambient values of these fail or redirect the go command (an unknown GOEXPERIMENT exits 2,
# GO111MODULE=off exits 1, an invalid GOFIPS140 or architecture level exits 2), so the child sees
# them only when the manifest sets them. Current CLI builds also pin them; stripping them keeps a
# run of an older build comparable.
GO_COMMAND_ENV = ("GOEXPERIMENT", "GO111MODULE", "GOFLAGS", "GOWORK", "GOTOOLCHAIN", "GOENV",
                  "GOFIPS140", "GO386", "GOAMD64", "GOARM", "GOARM64", "GOMIPS", "GOMIPS64", "GOPPC64", "GORISCV64", "GOWASM")
STDERR_TAIL_BYTES = 2048


class ManifestError(ValueError):
    pass


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def load_manifest(path):
    raw = Path(path).read_bytes()
    try:
        manifest = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, ValueError) as error:
        raise ManifestError(f"read manifest {path}: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError(f"manifest schema must be {MANIFEST_SCHEMA}")
    for field in ("cli", "args", "inputs", "repetitions", "normalize"):
        if field not in manifest:
            raise ManifestError(f"manifest is missing {field!r}")
    if not isinstance(manifest["args"], list) or "{input}" not in manifest["args"]:
        raise ManifestError("manifest args must be a list that names {input}")
    if not isinstance(manifest["repetitions"], int) or manifest["repetitions"] < MIN_REPETITIONS:
        raise ManifestError(f"manifest repetitions must be an integer of at least {MIN_REPETITIONS}")
    inputs = manifest["inputs"]
    if not isinstance(inputs, list) or not inputs:
        raise ManifestError("manifest inputs must be a non-empty list")
    names = [entry.get("name") for entry in inputs if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"]]
    if len(names) != len(inputs) or any(not name for name in names) or len(set(names)) != len(names):
        raise ManifestError("each manifest input needs a unique name and a path")
    if manifest.get("order", "interleaved") not in ("interleaved", "blocked"):
        raise ManifestError("manifest order must be interleaved or blocked")
    normalize = manifest["normalize"]
    if not isinstance(normalize, dict) or not isinstance(normalize.get("drop_keys", []), list):
        raise ManifestError("manifest normalize must hold a drop_keys list")
    settings = manifest.get("settings", {})
    if not isinstance(settings, dict) or any(not isinstance(v, str) for v in settings.values()):
        raise ManifestError("manifest settings must map names to string values")
    return manifest, sha256_bytes(raw)


def input_identity(path):
    """Digest a file or a directory tree by relative path, size and content, in sorted order."""
    root = Path(path)
    if root.is_file():
        return {"kind": "file", "files": 1, "bytes": root.stat().st_size, "digest": sha256_file(root)}
    if not root.is_dir():
        raise FileNotFoundError(f"input {path} does not exist")
    entries = []
    total = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            full = Path(current) / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                entries.append(f"L {rel} {os.readlink(full)}")
                continue
            size = full.stat().st_size
            total += size
            entries.append(f"F {rel} {size} {sha256_file(full)}")
    listing = "\n".join(entries).encode("utf-8")
    return {"kind": "tree", "files": len(entries), "bytes": total, "digest": sha256_bytes(listing)}


def normalize_document(value, drop_keys, input_root=None):
    """Drop volatile keys anywhere in the document and replace the absolute input root."""
    drop = set(drop_keys)
    if isinstance(value, dict):
        return {key: normalize_document(item, drop_keys, input_root) for key, item in value.items() if key not in drop}
    if isinstance(value, list):
        return [normalize_document(item, drop_keys, input_root) for item in value]
    if isinstance(value, str) and input_root:
        return value.replace(input_root, "<input>")
    return value


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def coverage_record(document):
    if not isinstance(document, dict):
        return {}
    return {key: document[key] for key in COVERAGE_KEYS if key in document}


def redacted_settings(settings):
    return {
        name: ("<redacted>" if SECRET_NAME.search(name) or URL_CREDENTIALS.search(value) or URL_SECRET_QUERY.search(value) else value)
        for name, value in sorted(settings.items())
    }


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def child_environment(manifest):
    controlled = set(GO_RUNTIME_ENV) | set(GO_COMMAND_ENV)
    env = {key: value for key, value in os.environ.items() if not key.startswith("SYNAPSE_") and key not in controlled}
    env.update(manifest.get("settings", {}))
    return env


def go_toolchain_record(env):
    """Records the Go toolchain the CLI's metadata step will run: the go executable it resolves
    (SYNAPSE_GO_BIN, default go on the child's PATH; path and SHA-256), the pass-through paths as
    set, and what that go resolves them to. Values are paths."""
    record = {name: env.get(name, "unset") for name in GO_TOOLCHAIN_ENV}
    go = shutil.which(env.get("SYNAPSE_GO_BIN") or "go", path=env.get("PATH", ""))
    record["go_executable"] = go or "not found"
    if go:
        try:
            record["go_executable_sha256"] = sha256_file(Path(go).resolve())
        except OSError as error:
            record["go_executable_sha256"] = f"unreadable: {error}"
        # Unset GOPATH and GOMODCACHE default from the home directory, and GOROOT from the executable.
        pinned = {**env, **{name: "" for name in GO_COMMAND_ENV}, "GOENV": "off", "GOTOOLCHAIN": "local"}
        try:
            result = subprocess.run([go, "env", "-json", *GO_TOOLCHAIN_ENV], env=pinned, capture_output=True, timeout=60, check=True)
            record["go_env"] = json.loads(result.stdout)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            record["go_env"] = f"unavailable: {error}"
    return record


def environment_record(manifest):
    cache = manifest.get("cache") or {}
    cache_dir = cache.get("dir")
    cache_state = {"label": cache.get("label", "unspecified")}
    if cache_dir:
        cache_path = Path(cache_dir)
        cache_state["dir_exists"] = cache_path.is_dir()
        if cache_path.is_dir():
            cache_state["files"] = sum(len(files) for _, _, files in os.walk(cache_path))
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "cgroup_cpu_max": read_text("/sys/fs/cgroup/cpu.max"),
        "cgroup_memory_max": read_text("/sys/fs/cgroup/memory.max"),
        "build": manifest.get("build", {}),
        "cache": cache_state,
        "settings": redacted_settings(manifest.get("settings", {})),
        "go_runtime": redacted_settings({name: value for name, value in manifest.get("settings", {}).items() if name in GO_RUNTIME_ENV}),
        "go_toolchain": go_toolchain_record(child_environment(manifest)),
        "go_command": redacted_settings({name: value for name, value in manifest.get("settings", {}).items() if name in GO_COMMAND_ENV}),
    }


def schedule(manifest):
    names = [entry["name"] for entry in manifest["inputs"]]
    reps = manifest["repetitions"]
    if manifest.get("order", "interleaved") == "blocked":
        return [(name, rep) for name in names for rep in range(1, reps + 1)]
    return [(name, rep) for rep in range(1, reps + 1) for name in names]


def timed_run(argv, env, stdout_path, stderr_path):
    """Run one child and return its exit code, wall seconds and wait4 resource usage."""
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        started = time.monotonic()
        process = subprocess.Popen(argv, stdout=out, stderr=err, env=env)
        _, status, usage = os.wait4(process.pid, 0)
        wall = time.monotonic() - started
    process.returncode = os.waitstatus_to_exitcode(status)
    return process.returncode, wall, usage


def peak_rss_bytes(usage):
    # Linux reports ru_maxrss in KiB, macOS in bytes.
    return usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024


def run_one(manifest, manifest_digest, cli, cli_digest, entry, repetition, position, workdir):
    path = str(Path(entry["path"]).resolve())
    # argv[0] is the resolved file that was hashed, so a bare name is never looked up on PATH instead.
    argv = [cli] + [arg.replace("{input}", path) for arg in manifest["args"]]
    env = child_environment(manifest)
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "manifest_digest": manifest_digest,
        "cli_digest": cli_digest,
        "input": entry["name"],
        "repetition": repetition,
        "position": position,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "argv": [manifest["cli"]] + [arg.replace("{input}", "<input>") for arg in manifest["args"]],
    }
    try:
        receipt["input_identity"] = input_identity(path)
    except OSError as error:
        receipt.update(status="excluded", reason=f"input unreadable: {error}")
        return receipt
    stdout_path = Path(workdir) / f"{position}.stdout"
    stderr_path = Path(workdir) / f"{position}.stderr"
    try:
        code, wall, usage = timed_run(argv, env, stdout_path, stderr_path)
    except OSError as error:
        receipt.update(status="failed", reason=f"spawn failed: {error}")
        return receipt
    output = stdout_path.read_bytes()
    stderr = stderr_path.read_bytes()
    receipt.update(
        exit_code=code,
        wall_seconds=round(wall, 6),
        cpu_user_seconds=round(usage.ru_utime, 6),
        cpu_system_seconds=round(usage.ru_stime, 6),
        peak_rss_bytes=peak_rss_bytes(usage),
        output_bytes=len(output),
        output_digest=sha256_bytes(output),
        stderr_tail=stderr[-STDERR_TAIL_BYTES:].decode("utf-8", "replace"),
    )
    accepted = set(manifest.get("accepted_exit_codes", [0]))
    if code not in accepted:
        receipt.update(status="failed", reason=f"exit code {code} is not in accepted_exit_codes {sorted(accepted)}")
        return receipt
    try:
        document = json.loads(output)
    except json.JSONDecodeError as error:
        receipt.update(status="failed", reason=f"stdout is not one JSON document: {error.msg}")
        return receipt
    normalized = normalize_document(document, manifest["normalize"].get("drop_keys", []), path)
    coverage = coverage_record(normalized)
    receipt.update(
        status="ok",
        normalized_output_digest=sha256_bytes(canonical_bytes(normalized)),
        coverage=coverage,
        coverage_digest=sha256_bytes(canonical_bytes(coverage)),
    )
    return receipt


def command_run(args):
    manifest, manifest_digest = load_manifest(args.manifest)
    cli = Path(manifest["cli"]).resolve()
    if not cli.is_file():
        raise ManifestError(f"cli {cli} does not exist")
    cli_digest = sha256_file(cli)
    inputs = {entry["name"]: entry for entry in manifest["inputs"]}
    header = {
        "schema": RECEIPT_SCHEMA,
        "kind": "session",
        "manifest_digest": manifest_digest,
        "cli_digest": cli_digest,
        "normalize": manifest["normalize"],
        "inputs": sorted(inputs),
        "repetitions": manifest["repetitions"],
        "environment": environment_record(manifest),
    }
    with tempfile.TemporaryDirectory(prefix="fullscope-") as workdir, open(args.out, "a", encoding="utf-8") as sink:
        sink.write(json.dumps(header, sort_keys=True) + "\n")
        for position, (name, repetition) in enumerate(schedule(manifest), start=1):
            receipt = run_one(manifest, manifest_digest, str(cli), cli_digest, inputs[name], repetition, position, workdir)
            sink.write(json.dumps(receipt, sort_keys=True) + "\n")
            sink.flush()
            print(f"{name} rep {repetition}: {receipt['status']}", file=sys.stderr)
    return 0


def load_receipts(path):
    sessions, runs = [], []
    with Path(path).open(encoding="utf-8") as source:
        for number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            record = json.loads(line, object_pairs_hook=_reject_duplicate_keys)
            if record.get("schema") != RECEIPT_SCHEMA:
                raise ValueError(f"line {number}: schema must be {RECEIPT_SCHEMA}")
            (sessions if record.get("kind") == "session" else runs).append(record)
    return sessions, runs


def spread(values):
    if not values:
        return None
    return {"median": statistics.median(values), "min": min(values), "max": max(values), "n": len(values)}


def summarize(sessions, runs):
    manifests = sorted({session["manifest_digest"] for session in sessions} | {run["manifest_digest"] for run in runs})
    problems = []
    if len(manifests) != 1:
        problems.append(f"receipts span {len(manifests)} manifests; a summary needs exactly one")
    clis = sorted({run.get("cli_digest") for run in runs if run.get("cli_digest")})
    if len(clis) > 1:
        problems.append(f"receipts span {len(clis)} CLI binaries")
    per_input = {}
    # Every session schedules its repetitions for each of its inputs; an interrupted session falls short.
    scheduled = {}
    for session in sessions:
        for name in session.get("inputs", []):
            scheduled[name] = scheduled.get(name, 0) + session.get("repetitions", 0)
    for name in sorted(set(scheduled) | {run["input"] for run in runs}):
        attempts = [run for run in runs if run["input"] == name]
        ok = [run for run in attempts if run.get("status") == "ok"]
        identities = sorted({run["input_identity"]["digest"] for run in attempts if "input_identity" in run})
        outputs = sorted({run["normalized_output_digest"] for run in ok})
        coverages = sorted({run["coverage_digest"] for run in ok})
        reconciled = len(identities) == 1 and len(outputs) == 1 and len(coverages) == 1
        entry = {
            "attempts": len(attempts),
            "successful": len(ok),
            "input_identities": identities,
            "normalized_outputs": outputs,
            "coverage_digests": coverages,
            "reconciled": reconciled,
            "not_counted": [
                {"repetition": run["repetition"], "status": run.get("status"), "reason": run.get("reason", "")}
                for run in attempts if run.get("status") != "ok"
            ],
            "wall_seconds": spread([run["wall_seconds"] for run in ok]),
            "cpu_seconds": spread([run["cpu_user_seconds"] + run["cpu_system_seconds"] for run in ok]),
            "peak_rss_bytes": spread([run["peak_rss_bytes"] for run in ok]),
            "output_bytes": spread([run["output_bytes"] for run in ok]),
        }
        if len(attempts) != scheduled.get(name, len(attempts)):
            problems.append(f"{name}: {len(attempts)} of {scheduled[name]} scheduled attempts recorded")
        if len(ok) < MIN_REPETITIONS:
            problems.append(f"{name}: {len(ok)} successful repetitions, need at least {MIN_REPETITIONS}")
        if len(identities) > 1:
            problems.append(f"{name}: the input changed between attempts ({len(identities)} identities)")
        if len(outputs) > 1:
            problems.append(f"{name}: normalized output differs between repetitions ({len(outputs)} digests)")
        if len(coverages) > 1:
            problems.append(f"{name}: coverage differs between repetitions ({len(coverages)} digests)")
        per_input[name] = entry
    return {
        "schema": SUMMARY_SCHEMA,
        "manifest_digest": manifests[0] if len(manifests) == 1 else None,
        "cli_digest": clis[0] if len(clis) == 1 else None,
        "boundary": "child process from spawn to wait4; input hashing and output normalization excluded",
        "inputs": per_input,
        "complete": not problems,
        "problems": problems,
    }


def command_summarize(args):
    sessions, runs = load_receipts(args.receipts)
    summary = summarize(sessions, runs)
    json.dump(summary, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0 if summary["complete"] else 1


TOP_HEADER = re.compile(r"Duration:\s*(?P<duration>\S+),\s*Total samples\s*=\s*(?P<total>\S+)")
TOP_ROW = re.compile(
    r"^\s*(?P<flat>[0-9.]+)(?P<flat_unit>[a-zµ]*)\s+(?P<flat_pct>[0-9.]+)%\s+(?P<sum_pct>[0-9.]+)%\s+"
    r"(?P<cum>[0-9.]+)(?P<cum_unit>[a-zµ]*)\s+(?P<cum_pct>[0-9.]+)%\s+(?P<name>.+?)\s*$"
)
UNIT_SECONDS = {"": 1.0, "s": 1.0, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9, "m": 60.0, "mins": 60.0,
                "h": 3600.0, "hrs": 3600.0, "days": 86400.0}


def parse_top(text, focus=()):
    """Parse `go tool pprof -top -cum` output.

    Cumulative values overlap whenever one listed function calls another, so they are reported
    per function and never added together. Flat values partition the samples.
    """
    header = TOP_HEADER.search(text)
    rows = []
    for line in text.splitlines():
        match = TOP_ROW.match(line)
        if not match:
            continue
        rows.append({
            "function": match["name"],
            "flat_seconds": float(match["flat"]) * UNIT_SECONDS.get(match["flat_unit"], 1.0),
            "flat_percent": float(match["flat_pct"]),
            "cum_seconds": float(match["cum"]) * UNIT_SECONDS.get(match["cum_unit"], 1.0),
            "cum_percent": float(match["cum_pct"]),
        })
    focused = []
    for pattern in focus:
        hits = [row for row in rows if pattern in row["function"]]
        # Report the outermost match only: the largest cumulative share already contains its callees.
        best = max(hits, key=lambda row: row["cum_seconds"], default=None)
        focused.append({"pattern": pattern, "match": best})
    return {
        "schema": PROFILE_SCHEMA,
        "duration": header["duration"] if header else None,
        "total_samples": header["total"] if header else None,
        "note": "cumulative shares overlap and are never summed; flat shares partition the samples",
        "rows": rows,
        "focus": focused,
    }


def command_profile_top(args):
    if args.top_text:
        text = Path(args.top_text).read_text(encoding="utf-8")
    else:
        result = subprocess.run(
            [args.go, "tool", "pprof", "-top", "-cum", f"-nodecount={args.nodecount}", args.pprof],
            check=True, capture_output=True, text=True,
        )
        text = result.stdout
    json.dump(parse_top(text, args.focus or ()), sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="time the CLI under a frozen manifest")
    run.add_argument("--manifest", required=True)
    run.add_argument("--out", required=True, help="receipt file; attempts are appended")
    run.set_defaults(handler=command_run)
    summary = sub.add_parser("summarize", help="reconcile receipts and report median and range")
    summary.add_argument("--receipts", required=True)
    summary.set_defaults(handler=command_summarize)
    profile = sub.add_parser("profile-top", help="cumulative attribution from a separate pprof file")
    source = profile.add_mutually_exclusive_group(required=True)
    source.add_argument("--pprof", help="CPU profile to read with go tool pprof")
    source.add_argument("--top-text", help="saved output of go tool pprof -top -cum")
    profile.add_argument("--go", default="go")
    profile.add_argument("--nodecount", type=int, default=40)
    profile.add_argument("--focus", action="append", help="function substring to report, repeatable")
    profile.set_defaults(handler=command_profile_top)
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (ManifestError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
