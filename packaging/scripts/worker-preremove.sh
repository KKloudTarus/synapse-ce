#!/bin/sh
set -eu

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop synapse-asg-lifecycle synapse-worker-drain.path synapse-worker synapse-egress-broker >/dev/null 2>&1 || true
    systemctl disable synapse-asg-lifecycle synapse-worker synapse-egress-broker >/dev/null 2>&1 || true
fi
