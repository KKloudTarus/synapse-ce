#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
. ./packaging/tests/worker-stubs.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/packaging/scripts" "$tmp/dist/worker"
cp packaging/scripts/build-worker-package.sh "$tmp/packaging/scripts/"
cat >"$tmp/bin/go" <<'SH'
#!/bin/sh
set -eu
case "$1:${2:-}" in
    --check-exec:*) exit 0 ;;
    env:GOOS) printf '%s\n' linux ;;
    env:GOARCH) printf '%s\n' amd64 ;;
    build:-trimpath)
        test "$3" = -o
        printf '%s\n' "$4" >>"$CALLS"
        : >"$4"
        ;;
    *) exit 99 ;;
esac
SH
cat >"$tmp/bin/nfpm" <<'SH'
#!/bin/sh
set -eu
if [ "$1" = --check-exec ]; then exit 0; fi
printf '%s\n' "$*" >>"$CALLS"
SH
# A direct execution probe exercises the same mount as the PATH stubs.
chmod 0755 "$tmp/bin/go" "$tmp/bin/nfpm"
require_worker_stubs "$tmp/bin/go" "$tmp/bin/nfpm"

export PATH="$tmp/bin:$PATH" CALLS="$tmp/calls"
export SYNAPSE_VERSION=0.0.1 SYNAPSE_ARCH=amd64 SYNAPSE_PACKAGE_TYPE=rpm
export SYNAPSE_SYFT_BIN="$tmp/tool input" SYNAPSE_GRYPE_BIN="$tmp/tool input"
export SYNAPSE_SUBFINDER_BIN="$tmp/tool input" SYNAPSE_HTTPX_BIN="$tmp/tool input" SYNAPSE_NAABU_BIN="$tmp/tool input"
printf '%s\n' 'tool' >"$tmp/tool input"
printf '%s\n' 'existing output' >"$tmp/dist/worker/sentinel"
printf '%s\n' 'existing hashes' >"$tmp/dist/worker-tool-hashes"

build() {
    bash "$tmp/packaging/scripts/build-worker-package.sh"
}

expect_early_failure() {
    local diagnostic=$1
    shift
    if "$@" >"$tmp/output" 2>&1; then
        printf 'worker build accepted invalid input: %s\n' "$diagnostic" >&2
        exit 1
    fi
    grep -Fq "$diagnostic" "$tmp/output"
    test ! -e "$CALLS"
    grep -Fxq 'existing output' "$tmp/dist/worker/sentinel"
    grep -Fxq 'existing hashes' "$tmp/dist/worker-tool-hashes"
}

wrong_platform() { SYNAPSE_ARCH=arm64 build; }
unset_input() { (unset SYNAPSE_SYFT_BIN && build); }
empty_input() { SYNAPSE_SYFT_BIN='' build; }
bad_input() { (export "$1=$2" && build); }
missing_nfpm() { (PATH="$tmp/no-nfpm" && build); }

expect_early_failure 'synapse-ast requires a native Linux arm64 package build' wrong_platform
# A closed PATH, so an nfpm installed on this machine is not found.
mkdir "$tmp/no-nfpm"
cp "$tmp/bin/go" "$tmp/no-nfpm/"
for tool in bash dirname rm install; do
    ln -s "$(command -v "$tool")" "$tmp/no-nfpm/$tool"
done
expect_early_failure 'nfpm is required' missing_nfpm
expect_early_failure 'set SYNAPSE_SYFT_BIN' unset_input
expect_early_failure 'set SYNAPSE_SYFT_BIN' empty_input
for input in SYNAPSE_SYFT_BIN SYNAPSE_GRYPE_BIN SYNAPSE_SUBFINDER_BIN SYNAPSE_HTTPX_BIN SYNAPSE_NAABU_BIN; do
    expect_early_failure "$input must point to a readable file" bad_input "$input" "$tmp/missing"
    expect_early_failure "$input must point to a readable file" bad_input "$input" "$tmp/bin"
done

# Each of these paths stops resolving once the build clears dist/worker.
ln -s "$tmp/tool input" "$tmp/dist/worker/link"
ln -s dist/worker/link "$tmp/link through stage"
ln -s "$tmp" "$tmp/dist/worker/dir"
printf '%s\n' 'tool' >"$tmp/-tool"
SYNAPSE_SYFT_BIN=dist/worker/sentinel SYNAPSE_GRYPE_BIN=-tool SYNAPSE_SUBFINDER_BIN="$tmp/link through stage" \
    SYNAPSE_HTTPX_BIN="dist/worker/dir/tool input" SYNAPSE_NAABU_BIN=dist/worker/link build
grep -Fxq 'existing output' "$tmp/dist/worker/syft"
for tool in grype subfinder httpx naabu; do
    grep -Fxq 'tool' "$tmp/dist/worker/$tool"
    test -x "$tmp/dist/worker/$tool"
done
test ! -e "$tmp/dist/worker/sentinel"
test "$(wc -l <"$CALLS")" -eq 8
grep -Fxq 'dist/worker/synapse-ast' "$CALLS"
grep -Fxq 'package -f packaging/nfpm-worker.yaml -p rpm -t dist/' "$CALLS"
grep -Fq '/opt/synapse/naabu=' "$tmp/dist/worker-tool-hashes"
