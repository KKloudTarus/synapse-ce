#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
. ./packaging/tests/worker-stubs.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export STATE="$tmp"
export PATH="$tmp:$PATH"

cat >"$tmp/systemctl" <<'SH'
#!/bin/sh
set -eu
case "$1" in
    --check-exec) exit 0 ;;
    is-enabled)
        if [ -f "$STATE/unreadable" ]; then exit 1; fi
        if [ -f "$STATE/$2" ]; then
            echo enabled
        else
            echo disabled
            exit 1
        fi ;;
    enable) touch "$STATE/$2" ;;
    *) echo "unexpected service request: $*" >&2; exit 1 ;;
esac
SH
cat >"$tmp/dpkg" <<'SH'
#!/bin/sh
set -eu
case "$1" in
    --check-exec) exit 0 ;;
    -f|-qp) echo "${PACKAGE_NAME:-synapse-worker}" ;;
    -i|-U)
        # The previously installed version disabled all units, even on upgrade.
        rm -f "$STATE"/synapse-*.service
        touch "$STATE/upgraded"
        exit "$RESULT" ;;
    *) exit 1 ;;
esac
SH
chmod 0755 "$tmp/systemctl" "$tmp/dpkg"
ln -s dpkg "$tmp/dpkg-deb"
ln -s dpkg "$tmp/rpm"
require_worker_stubs "$tmp/systemctl" "$tmp/dpkg" "$tmp/dpkg-deb" "$tmp/rpm"

for type in deb rpm; do
    for result in 0 42; do
        rm -f "$tmp/upgraded"
        touch "$tmp/worker.$type" "$tmp/synapse-worker.service" "$tmp/synapse-asg-lifecycle.service"
        status=0
        RESULT=$result sh packaging/scripts/upgrade-worker-package.sh "$tmp/worker.$type" || status=$?
        test "$status" -eq "$result"
        test -f "$tmp/upgraded"
        test -f "$tmp/synapse-worker.service"
        test ! -f "$tmp/synapse-egress-broker.service"
        test -f "$tmp/synapse-asg-lifecycle.service"
    done
done

rm -f "$tmp/upgraded"
if PACKAGE_NAME=other sh packaging/scripts/upgrade-worker-package.sh "$tmp/worker.deb" 2>"$tmp/error"; then
    echo "accepted a different package" >&2
    exit 1
fi
test ! -f "$tmp/upgraded"
touch "$tmp/unreadable"
if sh packaging/scripts/upgrade-worker-package.sh "$tmp/worker.rpm" 2>"$tmp/error"; then
    echo "upgraded without reading the previous enablement" >&2
    exit 1
fi
test ! -f "$tmp/upgraded"
