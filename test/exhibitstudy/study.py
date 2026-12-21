#!/usr/bin/env python3
"""Drive the sealed-exhibit selection study one process at a time.

Each phase runs a compiled test binary of this package. Exports run pinned to two CPUs with
GOMAXPROCS=2 and GOMEMLIMIT=1GiB, and the runtime pool holds one connection, the limits of the
matched four-core ARM64 study. The driver records the child's own rusage (wall time from spawn to wait4,
CPU, peak RSS) next to the in-process measurement of the render.

  study.py run --new-bin NEW --old-bin OLD --work DIR [--rounds 5] [--cpus 2,3]
  study.py summarize --work DIR

Connection settings come from the SYNAPSE_EXHIBIT_STUDY_* variables documented in
common_test.go. The object store secret is never printed.
"""
import argparse
import json
import os
import statistics
import subprocess
import sys
import time

LEDGERS = ["legacy", "sealed"]
TEXTS = [0, 60]
TYPES = ["external", "retest"]
FORMATS = ["html", "docx"]


def engagement(ledger, texts):
    return f"{ledger}-t{texts}"


def run_phase(binary, test, extra, out, cpus=None, limits=False):
    env = dict(os.environ)
    env.update({f"SYNAPSE_EXHIBIT_STUDY_{k}": str(v) for k, v in extra.items()})
    env["SYNAPSE_EXHIBIT_STUDY_OUT"] = out
    cmd = [binary, "-test.run", f"^{test}$", "-test.count=1"]
    if limits:
        env["GOMAXPROCS"] = "2"
        env["GOMEMLIMIT"] = "1GiB"
    if cpus:
        cmd = ["taskset", "-c", cpus] + cmd
    start = time.monotonic()
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    _, status, ru = os.wait4(proc.pid, 0)
    wall = time.monotonic() - start
    output = proc.stdout.read().decode(errors="replace")
    proc.stdout.close()
    if os.waitstatus_to_exitcode(status) != 0 or "--- SKIP" in output:
        sys.stderr.write(output)
        raise SystemExit(f"{test} {extra} failed")
    child = {"child_wall_ms": round(wall * 1000, 1), "child_cpu_ms": round((ru.ru_utime + ru.ru_stime) * 1000, 1),
             "child_max_rss_kib": ru.ru_maxrss}
    return child


def load(path):
    with open(path) as f:
        return json.load(f)


def cmd_run(args):
    work = args.work
    os.makedirs(work, exist_ok=True)
    ledgers = [engagement(l, t) for l in LEDGERS for t in TEXTS]
    capcost = [f"capcost-{side}-r{i}" for i in range(args.rounds) for side in ("old", "new")]
    run_phase(args.new_bin, "TestSeed", {"MODE": "seed", "ENGAGEMENT": ",".join(ledgers + capcost)}, f"{work}/seed.json")
    for l in LEDGERS:
        binary = args.old_bin if l == "legacy" else args.new_bin
        for t in TEXTS:
            e = engagement(l, t)
            run_phase(binary, "TestCapture", {"MODE": "capture", "ENGAGEMENT": e, "TEXTS": t, "LABEL": e}, f"{work}/capture-{e}.json", args.cpus, True)
    for i in range(args.rounds):
        order = ("old", "new") if i % 2 == 0 else ("new", "old")
        for side in order:
            e = f"capcost-{side}-r{i}"
            binary = args.old_bin if side == "old" else args.new_bin
            child = run_phase(binary, "TestCapture", {"MODE": "capture", "ENGAGEMENT": e, "TEXTS": 60, "LABEL": side}, f"{work}/capcost-{side}-r{i}.json", args.cpus, True)
            rec = load(f"{work}/capcost-{side}-r{i}.json")
            rec.update(child)
            with open(f"{work}/capcost-{side}-r{i}.json", "w") as f:
                json.dump(rec, f, indent=2)
    run_phase(args.new_bin, "TestLedger", {"MODE": "ledger", "ENGAGEMENT": ",".join(ledgers + capcost)}, f"{work}/ledger.json")
    arms = [(l, t, ty, fo) for l in LEDGERS for t in TEXTS for ty in TYPES for fo in FORMATS]
    results = []
    for rnd in range(args.rounds + 1):  # round 0 is the warmup round and is not reported
        shift = rnd % len(arms)
        for l, t, ty, fo in arms[shift:] + arms[:shift]:
            e = engagement(l, t)
            out = f"{work}/export-r{rnd}-{e}-{ty}-{fo}.json"
            child = run_phase(args.new_bin, "TestExport", {"MODE": "export", "ENGAGEMENT": e, "FORMAT": fo, "TYPE": ty, "LABEL": l}, out, args.cpus, True)
            rec = load(out)
            rec.update(child)
            rec.update({"round": rnd, "ledger": l, "texts": t})
            results.append(rec)
    with open(f"{work}/exports.json", "w") as f:
        json.dump(results, f, indent=2)


def med_range(values):
    values = sorted(values)
    return statistics.median(values), values[0], values[-1]


def fmt(values, digits=1):
    m, lo, hi = med_range(values)
    if digits == 0:
        return f"{m:.0f} ({lo:.0f}..{hi:.0f})"
    return f"{m:.{digits}f} ({lo:.{digits}f}..{hi:.{digits}f})"


def cmd_summarize(args):
    work = args.work
    rows = [r for r in load(f"{work}/exports.json") if r["round"] > 0]
    lines = ["| ledger | texts | type | format | n | wall ms | CPU ms | peak RSS MiB | SQL stmts | S3 GET | S3 bytes in | output bytes |",
             "|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for t in TEXTS:
        for ty in TYPES:
            for fo in FORMATS:
                for l in LEDGERS:
                    g = [r for r in rows if r["ledger"] == l and r["texts"] == t and r["type"] == ty and r["format"] == fo]
                    if not g:
                        continue
                    # object GETs only; listings, location lookups and HEADs are metadata, listed after the count
                    gets = [r["s3_requests"].get("GET", 0) for r in g]
                    other = {k for r in g for k in r["s3_requests"] if k != "GET"}
                    lines.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} | {}{} | {} | {} |".format(
                        l, t, ty, fo, len(g),
                        fmt([r["wall_ms"] for r in g]),
                        fmt([r["cpu_user_ms"] + r["cpu_sys_ms"] for r in g]),
                        fmt([r["process_max_rss_kib"] / 1024 for r in g]),
                        fmt([r["sql_statements"] + r["sql_batched_statements"] for r in g], 0),
                        fmt(gets, 0), (" +" + ",".join(sorted(other))) if other else "",
                        fmt([r["s3_bytes_in"] for r in g], 0),
                        fmt([r["output_bytes"] for r in g], 0)))
    cap = {"old": [], "new": []}
    for name in sorted(os.listdir(work)):
        if name.startswith("capcost-") and name.endswith(".json"):
            rec = load(f"{work}/{name}")
            cap["old" if "-old-" in name else "new"].append(rec)
    lines += ["", "| capture code | n | 110 captures ms | median capture us | SQL stmts | S3 PUT | S3 bytes out |", "|---|---:|---:|---:|---:|---:|---:|"]
    for side in ("old", "new"):
        g = cap[side]
        if g:
            lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
                "before sealing" if side == "old" else "with sealing", len(g),
                fmt([r["capture_ms"] for r in g]), fmt([r["median_capture_us"] for r in g]),
                fmt([r["sql_statements"] + r["sql_batched_statements"] for r in g], 0),
                fmt([r["s3_requests"].get("PUT", 0) for r in g], 0),
                fmt([r["s3_bytes_out"] for r in g], 0)))
    print("\n".join(lines))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--new-bin", required=True)
    r.add_argument("--old-bin", required=True)
    r.add_argument("--work", required=True)
    r.add_argument("--rounds", type=int, default=5)
    r.add_argument("--cpus", default="2,3")
    s = sub.add_parser("summarize")
    s.add_argument("--work", required=True)
    a = p.parse_args()
    if a.cmd == "run":
        cmd_run(a)
    else:
        cmd_summarize(a)


if __name__ == "__main__":
    main()
