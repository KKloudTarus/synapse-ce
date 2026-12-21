#!/bin/sh
# Prints the CPU architecture the iac-render stage downloads Helm and Kustomize for.
#
# The stage's own Debian architecture decides it. The binaries run in the `full` image, which is built
# for the same target platform as this stage, so the two always agree, including on a builder that
# supplies no TARGETARCH. When TARGETARCH is set it must match; a mismatch fails the build instead of
# installing binaries for another CPU. Only architectures with pinned checksums are accepted.
set -eu

stage=$(dpkg --print-architecture)
target=${TARGETARCH:-}

if [ -n "$target" ] && [ "$target" != "$stage" ]; then
  echo "TARGETARCH=$target does not match the build stage architecture $stage" >&2
  exit 1
fi

case "$stage" in
  amd64|arm64) printf '%s\n' "$stage" ;;
  *)
    echo "no pinned helm/kustomize checksum for $stage" >&2
    exit 1
    ;;
esac
