# Sourced by the worker packaging fixtures after creating their fake commands.
require_worker_stubs() {
    for stub do
        # Invoke by path so a blocked stub cannot resolve to a host command.
        if ! "$stub" --check-exec >/dev/null 2>&1; then
            printf 'worker packaging tests cannot execute stub %s. Set TMPDIR to a private, writable directory that permits execution (without noexec).\n' "$stub" >&2
            exit 1
        fi
    done
}
