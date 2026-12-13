#!/bin/sh
set -eu

# Run once when upgrading a worker whose outgoing hook still disables services.
# dpkg runs that hook before the incoming package gets control.
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    echo "usage: $0 <verified synapse-worker.deb or .rpm>" >&2
    exit 2
fi
package=$1
case "$package" in /*) ;; *) package=./$package ;; esac
case "$package" in
    *.deb)
        name=$(dpkg-deb -f "$package" Package)
        set -- dpkg -i "$package" ;;
    *.rpm)
        name=$(rpm -qp --qf '%{NAME}' "$package")
        set -- rpm -U "$package" ;;
    *) echo "expected a .deb or .rpm file" >&2; exit 2 ;;
esac
if [ "$name" != synapse-worker ]; then
    echo "expected the synapse-worker package" >&2
    exit 2
fi

enabled=
for unit in synapse-worker.service synapse-egress-broker.service synapse-asg-lifecycle.service; do
    state=$(systemctl is-enabled "$unit") || :
    case "$state" in
        enabled) enabled="$enabled $unit" ;;
        disabled) ;;
        *) echo "cannot safely preserve $unit state: $state" >&2; exit 1 ;;
    esac
done

# The old hook can run even if a later installation step fails.
status=0
"$@" || status=$?
for unit in $enabled; do
    if ! systemctl is-enabled "$unit" >/dev/null; then
        systemctl enable "$unit" || status=1
    fi
done
exit "$status"
