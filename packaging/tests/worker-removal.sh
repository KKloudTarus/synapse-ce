#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export CALLS="$tmp/calls"
cat >"$tmp/systemctl" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$CALLS"
SH
chmod 0755 "$tmp/systemctl"

check() {
    expected=$1
    shift
    : >"$CALLS"
    PATH="$tmp:$PATH" sh packaging/scripts/worker-preremove.sh "$@"
    if [ "$(cat "$CALLS")" != "$expected" ]; then
        printf 'unexpected service actions on removal with arguments [%s]\n' "$*" >&2
        exit 1
    fi
}

cleanup='stop synapse-asg-lifecycle synapse-worker-drain.path synapse-worker synapse-egress-broker
disable synapse-asg-lifecycle synapse-worker synapse-egress-broker'
check "$cleanup" remove
check "$cleanup" 0
check '' upgrade 2.0
check '' failed-upgrade 1.0 2.0
check '' deconfigure in-favour replacement 2.0
check '' remove in-favour replacement 2.0
check '' 1
check '' 2
check ''
