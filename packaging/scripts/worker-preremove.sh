#!/bin/sh
set -eu

# Only a final erase may change the operator's service enablement choices.
# dpkg also calls prerm for upgrades and replacements. RPM passes the number
# of installed copies that will remain after this one is removed.
case "${1:-}" in
    0) ;;
    remove) [ "$#" -eq 1 ] || exit 0 ;;
    *) exit 0 ;;
esac

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop synapse-asg-lifecycle synapse-worker-drain.path synapse-worker synapse-egress-broker >/dev/null 2>&1 || true
    systemctl disable synapse-asg-lifecycle synapse-worker synapse-egress-broker >/dev/null 2>&1 || true
fi
