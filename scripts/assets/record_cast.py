#!/usr/bin/env python3
"""Record a real command run into an asciinema v2 .cast file.

The command runs under a pseudo-terminal of the given size. Every chunk it
writes becomes one [seconds, "o", data] event with the time it arrived. The
first event is the shell prompt and the command line, so the recording shows
what ran. --redact OLD=NEW rewrites text in every event, and the recorder
always replaces $HOME and the login name, so no local path or user name
reaches the file. POSIX only (it needs the pty module).

Usage:
  python3 -I scripts/assets/record_cast.py --out docs/assets/demo/scan.cast \
      --cwd /tmp/fixture --cols 110 --rows 40 -- synapse-cli scan shop-api --fail-on high

--display replaces the argv shown after the prompt, for a command wrapped in
bash -c that should read as typed.
"""
import argparse
import getpass
import json
import os
import pty
import select
import shlex
import struct
import subprocess
import sys
import time

try:
    import fcntl
    import termios
except ImportError:  # pragma: no cover - Windows
    raise SystemExit("record_cast.py needs a POSIX pty")


def redactor(pairs):
    rules = []
    for pair in pairs:
        old, sep, new = pair.partition("=")
        if not sep or not old:
            raise SystemExit(f"--redact wants OLD=NEW, got {pair!r}")
        rules.append((old, new))
    home = os.path.expanduser("~")
    if home and home != "/":
        rules.append((home, "~"))
    user = getpass.getuser()
    # Longest first, so a path is rewritten before the user name inside it.
    rules.sort(key=lambda r: len(r[0]), reverse=True)

    def apply(text):
        for old, new in rules:
            text = text.replace(old, new)
        if user and len(user) > 2:
            text = text.replace(user, "user")
        return text

    return apply


def record(argv, cwd, cols, rows):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    env = dict(os.environ, TERM="xterm-256color", COLUMNS=str(cols), LINES=str(rows))
    start = time.monotonic()
    proc = subprocess.Popen(argv, cwd=cwd, stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True)
    os.close(slave)
    events = []
    while True:
        ready, _, _ = select.select([master], [], [], 0.1)
        if master in ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                data = b""
            if not data:
                break
            events.append((time.monotonic() - start, data))
        elif proc.poll() is not None:
            break
    os.close(master)
    return proc.wait(), events


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--cwd", default=os.getcwd())
    ap.add_argument("--cols", type=int, default=110)
    ap.add_argument("--rows", type=int, default=40)
    ap.add_argument("--title", default="")
    ap.add_argument("--display", default="", help="command line shown after the prompt; default is argv")
    ap.add_argument("--redact", action="append", default=[], metavar="OLD=NEW")
    ap.add_argument("argv", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    argv = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
    if not argv:
        raise SystemExit("no command given after --")

    clean = redactor(args.redact)
    code, chunks = record(argv, args.cwd, args.cols, args.rows)

    # Decode the whole stream once, so a UTF-8 sequence split across reads stays intact.
    lead = 0.5
    header = {"version": 2, "width": args.cols, "height": args.rows, "timestamp": int(time.time()),
              "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}}
    if args.title:
        header["title"] = args.title
    lines = [json.dumps(header)]
    shown = args.display or shlex.join(argv)
    lines.append(json.dumps([0.0, "o", "$ " + clean(shown) + "\r\n"]))
    pending = b""
    for t, data in chunks:
        pending += data
        try:
            text = pending.decode("utf-8")
        except UnicodeDecodeError:
            continue
        pending = b""
        lines.append(json.dumps([round(lead + t, 6), "o", clean(text)]))
    if pending:
        lines.append(json.dumps([round(lead + chunks[-1][0], 6), "o", clean(pending.decode("utf-8", "replace"))]))

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"recorded {len(lines) - 1} events, exit code {code}, into {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
