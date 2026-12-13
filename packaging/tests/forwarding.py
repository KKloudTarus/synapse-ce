"""Check the staging forwarding guard without reading or changing host sysctls."""

import json
from pathlib import Path
import re
import subprocess


def check(command):
    # Run a fixed predicate for each supported spelling without evaluating template text.
    fixture = r"""
set -euo pipefail
sysctl() {
    [[ "$*" == "-n net.ipv4.ip_forward" ]] || return 2
    printf '%s' "$VALUE"
    return "$STATUS"
}
case "$1" in
    test) value=$(sysctl -n net.ipv4.ip_forward); test "$value" = 1 ;;
    grep) sysctl -n net.ipv4.ip_forward | grep "$2" 1 ;;
esac
# The deployed check has more commands after it.
:
"""
    grep = re.fullmatch(r"sysctl -n net\.ipv4\.ip_forward \| grep -([Fxq]{3}) 1", command)
    if grep and set(grep[1]) == set("Fxq"):
        predicate = ["grep", "-" + grep[1]]
    elif command == 'value=$(sysctl -n net.ipv4.ip_forward); test "$value" = 1':
        predicate = ["test"]
    else:
        raise SystemExit("unsupported IPv4 forwarding check in staging worker")
    for value, status, expected in (("1", 0, True), ("0", 0, False), ("", 0, False), ("", 1, False), ("1", 1, False)):
        result = subprocess.run(
            ["bash", "-c", fixture, "forwarding", *predicate],
            env={"PATH": "/usr/bin:/bin", "VALUE": value, "STATUS": str(status)},
            check=False,
        )
        if (result.returncode == 0) != expected:
            raise SystemExit(f"IPv4 forwarding check failed for value {value!r} and read status {status}")


template = Path("deploy/aws/staging/worker.tf").read_text(encoding="utf-8")
# Ignore HCL comments, preserving quoted strings such as URLs and grep arguments.
template = re.sub(
    r'("(?:\\.|[^"\\])*")|/\*[\s\S]*?\*/|//[^\n]*|#[^\n]*',
    lambda match: match[1] or " ",
    template,
)
steps = re.findall(
    r'(?m)^\s*name\s*=\s*"ValidatePackageAndUnits"\s+action\s*=\s*"ExecuteBash"\s+'
    r'inputs\s*=\s*\{\s*commands\s*=\s*\[(.*?)^\s*\]',
    template,
    re.DOTALL,
)
if len(steps) != 1:
    raise SystemExit("expected active IPv4 forwarding validation step")
commands = [json.loads(line.strip().removesuffix(",")) for line in steps[0].splitlines() if line.strip()]
if not commands or commands[0] != "set -euo pipefail":
    raise SystemExit("IPv4 forwarding check requires pipefail and error handling")
checks = [cmd for cmd in commands if "sysctl -n net.ipv4.ip_forward" in cmd]
if len(checks) != 1:
    raise SystemExit("expected one IPv4 forwarding check in staging worker")
check(checks[0])
