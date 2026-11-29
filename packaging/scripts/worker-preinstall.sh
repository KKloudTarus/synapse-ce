#!/bin/sh
set -eu

if ! getent group synapse-worker >/dev/null 2>&1; then
    groupadd --system synapse-worker
fi
if ! getent passwd synapse-worker >/dev/null 2>&1; then
    useradd --system --gid synapse-worker --no-create-home \
        --home-dir /var/lib/synapse --shell /sbin/nologin synapse-worker
fi

# synapse-host-unhealthy@.service reads unit state and reports host health as this user.
if ! getent group synapse-health >/dev/null 2>&1; then
    groupadd --system synapse-health
fi
if ! getent passwd synapse-health >/dev/null 2>&1; then
    useradd --system --gid synapse-health --no-create-home \
        --home-dir / --shell /sbin/nologin synapse-health
fi

# synapse-asg-lifecycle.service answers the Auto Scaling lifecycle hooks as this user.
if ! getent group synapse-lifecycle >/dev/null 2>&1; then
    groupadd --system synapse-lifecycle
fi
if ! getent passwd synapse-lifecycle >/dev/null 2>&1; then
    useradd --system --gid synapse-lifecycle --no-create-home \
        --home-dir / --shell /sbin/nologin synapse-lifecycle
fi

install -d -o root -g synapse-worker -m 0750 /etc/synapse-worker
install -d -o root -g root -m 0755 /run/netns
install -d -o synapse-worker -g synapse-worker -m 0750 \
    /var/lib/synapse/project-uploads \
    /var/lib/synapse/project-source-artifacts \
    /var/cache/synapse/scan
