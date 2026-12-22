#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$root"

: "${SYNAPSE_VERSION:?set SYNAPSE_VERSION}"
: "${SYNAPSE_ARCH:=amd64}"
: "${SYNAPSE_LIBC_FLOOR:=2.34}"
: "${SYNAPSE_PACKAGE_TYPE:=rpm}"

if [[ "$(go env GOOS)" != linux || "$(go env GOARCH)" != "$SYNAPSE_ARCH" ]]; then
    printf '%s\n' "synapse-ast requires a native Linux $SYNAPSE_ARCH package build" >&2
    exit 1
fi

: "${SYNAPSE_SYFT_BIN:?set SYNAPSE_SYFT_BIN to the verified pinned Syft executable}"
: "${SYNAPSE_GRYPE_BIN:?set SYNAPSE_GRYPE_BIN to the verified pinned Grype executable}"
: "${SYNAPSE_SUBFINDER_BIN:?set SYNAPSE_SUBFINDER_BIN to the verified pinned Subfinder executable}"
: "${SYNAPSE_HTTPX_BIN:?set SYNAPSE_HTTPX_BIN to the verified pinned HTTPX executable}"
: "${SYNAPSE_NAABU_BIN:?set SYNAPSE_NAABU_BIN to the verified pinned Naabu executable}"
stage=$(realpath -m -- dist)/worker
for input in SYNAPSE_SYFT_BIN SYNAPSE_GRYPE_BIN SYNAPSE_SUBFINDER_BIN SYNAPSE_HTTPX_BIN SYNAPSE_NAABU_BIN; do
    if [[ ! -f "${!input}" || ! -r "${!input}" ]]; then
        printf '%s must point to a readable file: %s\n' "$input" "${!input}" >&2
        exit 1
    fi
    # The build also clears a link inside the stage, even when its target is elsewhere.
    parent=$(realpath -- "$(dirname -- "${!input}")")
    if [[ "$(realpath -- "${!input}")" == "$stage"/* || "$parent/" == "$stage"/* ]]; then
        printf '%s must be outside dist/worker, which this build clears: %s\n' "$input" "${!input}" >&2
        exit 1
    fi
done

rm -rf dist/worker
install -d -m 0755 dist/worker
for command in synapse-worker synapse-egress-broker synapse-sandbox-check synapse-dast-helper synapse-callgraph synapse-cspm; do
    CGO_ENABLED=0 GOOS=linux GOARCH="$SYNAPSE_ARCH" go build -trimpath -o "dist/worker/$command" "./cmd/$command"
done

CGO_ENABLED=1 go build -trimpath -o dist/worker/synapse-ast ./cmd/synapse-ast

install -m 0755 -- "$SYNAPSE_SYFT_BIN" dist/worker/syft
install -m 0755 -- "$SYNAPSE_GRYPE_BIN" dist/worker/grype
install -m 0755 -- "$SYNAPSE_SUBFINDER_BIN" dist/worker/subfinder
install -m 0755 -- "$SYNAPSE_HTTPX_BIN" dist/worker/httpx
install -m 0755 -- "$SYNAPSE_NAABU_BIN" dist/worker/naabu

# Build-time SHA-256 pins for every packaged binary. The runtime renderer merges them into
# SYNAPSE_TOOL_HASHES, so the worker's launch gate and sandbox refuse a binary changed after the build.
rm -f dist/worker-tool-hashes
for tool in dist/worker/*; do
    digest=$(sha256sum "$tool" | cut -d' ' -f1)
    printf '/opt/synapse/%s=%s\n' "$(basename "$tool")" "$digest" >>dist/worker-tool-hashes
done
grep -Fq '/opt/synapse/synapse-sandbox-check=' dist/worker-tool-hashes

export SYNAPSE_VERSION SYNAPSE_ARCH SYNAPSE_LIBC_FLOOR
nfpm package -f packaging/nfpm-worker.yaml -p "$SYNAPSE_PACKAGE_TYPE" -t dist/
