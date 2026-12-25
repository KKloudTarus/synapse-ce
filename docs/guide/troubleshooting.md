# Troubleshooting

[Documentation home](README.md)

Every entry here is a failure that happened on a real deployment, with the symptom as the
operator saw it, why it happens, the command that confirms it, and the fix. They are grouped by
where you notice them, not by which subsystem is at fault, because the two rarely match: a scan
that reports "no dependency manifests" is usually a host setting, and a recon run that blames a
network namespace is usually a file permission.

Start with [the readiness checks](#readiness-checks) if you do not yet know which part is wrong.

## Readiness checks

Run these four before diagnosing anything specific. Each one answers a different question.

```bash
# 1. Which subsystems are enabled, and which can the API confirm are ready?
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  http://localhost:8080/api/v1/capabilities \
  | jq -r '.capabilities[] | "\(.enabled)\t\(.readiness.state)\t\(.name)"'

# 2. Can this host run the sandbox and reach the network under it?
synapse-cli doctor .

# 3. Are the sandbox controls actually enforced on this host?
synapse-sandbox-check -mode full -output -

# 4. Is the server serving at all?
curl -s http://localhost:8080/healthz
```

`synapse-sandbox-check` reports each control (filesystem confinement, effective capabilities, the
memory limit, network isolation, binary integrity) as enforced or not, and `-strict` makes an
unenforced control a non-zero exit. It is the fastest way to tell a host problem from a Synapse
problem, because every sandbox failure below shows up here first.

`capabilities` is the authority on what is switched on. A screen that renders is not proof the
feature behind it is reachable: several surfaces render their own "switched off" state, and one
of them used to name an environment variable that had nothing to do with it. When a feature is
missing, read this list first and believe it over the screen.

## Scanning

### The Supply Chain tab is empty, or the scan says "no recognized dependency manifests"

The target has a manifest (`package.json`, `composer.json`, `Gemfile`, `pyproject.toml`) but no
committed lockfile. A manifest alone declares version ranges, so there is nothing to pin and
nothing to match against advisories. Synapse resolves it by running the ecosystem's own lock tool
over a throwaway copy, and that step reaches the registry, so it only works when the sandbox can
open an egress namespace.

Confirm which step failed and why:

```bash
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  "http://localhost:8080/api/v1/engagements/$ENGAGEMENT/scan-status" \
| jq -r '.debug_events[] | "\(.step)\t\(.status)\t\(.message)\t\(.counts)"'
```

A healthy resolve reads `npm-resolve  succeeded  npm dependency tree resolved  {"components":1171,"edges":733}`.
The failures to expect, in the order they are most common:

| What the step says | Cause | Fix |
| --- | --- | --- |
| `spec carries an egress policy but egress enforcement is not configured` | the process has no egress applier, usually because it lacks `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` | run the execution tier with those capabilities, or accept that only lockfile-bearing targets resolve |
| `egress setup … ip_forward` | `net.ipv4.ip_forward` is `0` | `sudo sysctl -w net.ipv4.ip_forward=1`, and persist it in `/etc/sysctl.d/` |
| `npm resolve: no package-lock.json produced` | the lock tool ran and failed, usually no route to the registry | check the egress allow-list covers the registry host |
| the step is absent entirely | the resolver is not enabled | set `SYNAPSE_NPM_RESOLVE_ENABLED=true` (and the equivalent for other ecosystems) |

A resolved scan should also carry dependency **edges**, not only components. With zero edges every
vulnerability is reported as transitive with no path to a direct dependency, which is legal output
but much less useful:

```bash
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  "http://localhost:8080/api/v1/engagements/$ENGAGEMENT/scan" \
| jq '{components: (.sbom.Components|length), edges: (.sbom.Dependencies|length),
       with_path: ([.vulnerabilities[]|select(.Path)]|length)}'
```

### The scan says bun.lockb was not read

The completeness warning names `bun` as an unresolved build system, and `synapse-cli doctor` names a
`bun.lockb` that has no `bun.lock` beside it. `bun.lockb` is the binary lockfile Bun wrote before 1.2.
Nothing but Bun can read it, so Synapse cannot report the versions Bun installed. Where the npm resolver
runs, the components come from npm resolving `package.json`'s ranges today, which can differ from what
Bun installed. The result is therefore reported incomplete rather than confident.

Write the text lockfile and commit it:

```bash
bun install --save-text-lockfile
git add bun.lock
```

Bun has written `bun.lock` by default since 1.2. With `bun.lock` beside it, a leftover `bun.lockb` is
ignored, because Bun reads `bun.lock` first.

In a Bun workspace, the root `bun.lock` covers every member its `package.json` lists under `workspaces`
(for example `packages/*`), so a `bun.lockb` left in such a member is not reported. A `bun.lockb` in a
directory the workspace globs do not match is still reported. Running `bun install --save-text-lockfile`
inside a member writes the root lockfile, so it does not clear the warning for a member's file. Delete a
leftover `bun.lockb` in a workspace member instead. Files under `node_modules`, `vendor` and `.git` are
never counted, because the scan does not read lockfiles there.

### Starting a scan returns 409 conflict, and it never stops

One scan may run per engagement, enforced by a partial unique index
(`scan_jobs_one_running_per_engagement`). A scan the API was running in-process dies with the
process, and its row stays `running`, so every later scan is rejected. There is no route to cancel
a scan.

```bash
psql "$SYNAPSE_DB_DSN" -c \
  "SELECT id, status, stage, progress, started_at FROM scan_jobs WHERE status = 'running';"
```

On PostgreSQL deployments, the stale-scan sweeper checks every five minutes. A `running` row
is eligible for reclamation when its run lease is free and the scan started more than
`SYNAPSE_SCAN_TIMEOUT + 5m` ago. A temporary error reading the job or its sealed run can delay
cleanup until a later pass. Waiting is the supported fix. If you cannot wait, finalize the
stranded row by hand and record why.

```sql
UPDATE scan_jobs
   SET status = 'failed', stage = 'stranded', error = 'reclaimed by operator', finished_at = now()
 WHERE id = '<the stranded id>';
```

Do not delete the row. The scan's evidence is chained to it.

### An imported license scan fails after an interruption

Sealing and resuming a native run require `SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED=true` on the
worker. This setting is off by default. When enabled, a license-only scan of an imported SBOM
seals its native run under the job ID before publishing findings, the result cache and the
assessment lifecycle projection.

The queue can retry an unsealed job even when snapshots are disabled. A queued retry protects
an unsealed job from the sweeper only until the recovery window and a short grace period expire.
Jobs queued before the upgrade use different queue IDs, so the sweeper cannot see their pending
retries and can reclaim them sooner. Marking a job failed by hand also prevents its next delivery
from resuming it.

After sealing, the queue can redeliver an interrupted job. The worker reuses the sealed run only
when the tenant, the assessment, the lane target with the admitted SBOM digest, the license lane,
and the stored manifest and evidence hashes all match what this delivery computes. The run header
must also record the outcome this delivery expects: a failed, cancelled or unknown run never
resumes into a successful job, and the stored evidence must belong to the same run. Each stored
lane must carry the result reference and terminal status this delivery would seal, so a failed
license lane under a partial header is refused. If the checks pass, the worker retries publication.
It preserves finding statuses and assignees and never overwrites a cached result from a newer job.

A job can succeed without updating the latest result cache. The worker skips the update if
the active import ID has changed or a job queued before the upgrade lacks the original import ID.
Re-importing the same SBOM gives it a new ID even when the bytes are identical.

Two failure messages can appear after sealing.

- `... sealed imported license run does not match this delivery; start a new license scan`. The
  run under the job ID failed one of the checks, for example because its evidence hash no longer
  verifies. The text before it names the check that failed. A job queued without an admitted
  inventory generation also gets this reason, because republishing it would write a second SBOM
  snapshot.
- `imported license publication was interrupted after its native run was sealed and did not
  resume; start a new license scan`. The sweeper allows a limited time for a retry to finish
  publishing the results. Once that window closes, the sweeper can fail the job even if a
  retry is still queued. The worker can also report this error when it runs out of retries.
  If a retest moved to a different parent, the worker can report this error immediately
  when the original baseline is no longer eligible for a missed comparison.

In both cases the sealed run stays as recorded evidence. Re-import the SBOM if it changed, then
start a new license-only scan. The new job gets its own run ID.

A job that was queued before an upgrade of the server binary can fail with
`admitted SBOM is no longer available for this scan` when the build that queued it did not record the
admitted document digest. That refusal is not an interruption; see
[Upgrading with pending imported SBOM license jobs](deployment.md#upgrading-with-pending-imported-sbom-license-jobs)
for how to reconcile the recorded jobs.

### An async scan fails after an interruption

A queued repository, image or source scan seals its scan evidence and its native scan run under
the job ID before it publishes the scan snapshot, findings, the result cache and the assessment
lifecycle projection. When a worker is interrupted after the run commits, the queue redelivers
the job and the scan runs again. The redelivery reuses the committed run only when the tenant,
the assessment, the lane target (including the evaluated commit or digest), and the stored
manifest and evidence hashes all match what this delivery computes. It then republishes the
remaining steps and completes the job once, with no second evidence link and no second run. A
resumed delivery does not update the latest result cache, so it never overwrites a cached result
from a newer job. Its findings and run history still record the scan. It also does not re-apply
stored VEX decisions, so a finding status an operator changed after the first delivery is kept. A
finding that only the resumed delivery wrote gets those decisions on the next scan. An interruption
before the run commits re-runs the scan as a fresh delivery.

Two failure reasons name this path:

- `... sealed scan run does not match this delivery; start a new scan`. The run under the job ID
  failed one of the checks. The text before it names the check, for example `a lane target differs
  from this delivery's target` when the repository moved to another commit between deliveries,
  `the stored evidence differs from this delivery's result` when the rerun found different findings,
  or `the delivery has no admitted inventory generation` when the queued job came from a binary that
  did not record one. Without that generation the scan snapshot cannot be replayed and would be
  written twice. A stored lane whose result reference or terminal status differs from the lane this
  delivery rebuilds fails with `a lane result reference differs from this delivery` or `a lane
  terminal status differs from this delivery's outcome`.
- `scan publication was interrupted after its native run was sealed and did not resume; start a
  new scan`. The worker wrote this when the job ran out of retries. An imported SBOM scan outside
  license mode also gets this message once its native run is sealed. The stale-scan sweeper reads
  runs only for imported SBOM jobs that may be license-only. It writes this message when such a
  job's sealed run is not license-only, and the license-specific reason when it is. Any other job
  the sweeper finalizes keeps the sweeper's default reason.

In both cases the committed run stays as recorded evidence. Start a new scan; it gets its own run
ID.

### A scan times out part-way through

`SYNAPSE_SCAN_TIMEOUT` bounds the whole pipeline, and the default is generous for a small
repository and short for a large one. On a large JavaScript application the `derive-findings` step
alone can take six minutes. Raise the timeout rather than the memory limit first: an out-of-memory
kill reads differently in the step trace (the step disappears rather than reporting a deadline).

Change one variable at a time. Raising the timeout, the sandbox memory cap and the pid cap together
makes the next failure impossible to attribute.

## Recon and the sandbox

### The worker refuses to start on Ubuntu 24.04: `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`

The worker probes bubblewrap with the namespace and seccomp setup a real run uses, and refuses to
start when the probe fails. Refusing is correct: the worker does not run tools without the sandbox.
Where you see the error depends on how the worker runs.

With the packaged units, `synapse-worker-sandbox-check.service` runs the full sandbox suite before
the worker, and `synapse-worker.service` requires it. The check unit fails and the worker never
starts:

```bash
sudo journalctl -u synapse-worker-sandbox-check --no-pager -o cat | tail -3
# synapse-sandbox-check: construct production sandbox runner: sandbox unavailable:
# bubblewrap isolation self-check failed: exit status 1:
# bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted
```

Run directly, the worker logs one JSON line and exits 1. The `msg` field reads
`synapse-worker requires the sandbox (bubblewrap) – install it`, or, with `SYNAPSE_SANDBOX_ENABLED`
set, `SYNAPSE_SANDBOX_ENABLED is set but the sandbox is unavailable`. Either way the error ends with
the same bwrap line. Bubblewrap is installed, so ignore the advice to install it.

Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1`. An unconfined process that
creates a user namespace is moved into the `unprivileged_userns` AppArmor profile, which denies
every capability inside the new namespace. Bubblewrap needs `CAP_NET_ADMIN` inside its namespace
to bring up the loopback interface of the isolated network namespace, so it fails at that step.
The kernel log names the profile and the denied capability:

```bash
sysctl kernel.apparmor_restrict_unprivileged_userns       # 1 on Ubuntu 24.04
sudo journalctl -k --no-pager | grep -E 'unprivileged_userns|userns_create' | tail -3
# apparmor="AUDIT" operation="userns_create" ... comm="bwrap" ...
# apparmor="DENIED" operation="capable" profile="unprivileged_userns" comm="bwrap" capname="net_admin"
```

The supported fix is an AppArmor profile that grants user namespaces to the bubblewrap binary. The
attachment path must match the `bwrap` the worker resolves. The packaged unit searches
`/opt/synapse:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin`, so the Ubuntu package resolves to
`/usr/bin/bwrap` unless another copy sits earlier on that path.

```bash
sudo tee /etc/apparmor.d/synapse-bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile synapse-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  include if exists <local/synapse-bwrap>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/synapse-bwrap
sudo aa-status | grep synapse-bwrap
```

The AppArmor service loads every profile under `/etc/apparmor.d` at boot, so the profile survives
a reboot without further steps.

The failed units do not start again by themselves. Restart the check unit, which runs the strict
sandbox suite, and start the worker only when it reports `active`:

```bash
sudo systemctl reset-failed synapse-worker-sandbox-check.service synapse-worker.service
sudo systemctl restart synapse-worker-sandbox-check.service
systemctl is-active synapse-worker-sandbox-check.service      # active
sudo systemctl restart synapse-worker.service
```

What the profile changes: any local user who runs `/usr/bin/bwrap` can create a user namespace
with capabilities inside it, which the restriction otherwise denies. That includes other programs:
the user can start any program through `bwrap`, for example with `--cap-add ALL`, and it then holds
those capabilities inside the namespace. A direct call is still refused, so `unshare -Ur true` fails
with `write failed /proc/self/uid_map: Operation not permitted`, but that does not stop a user who
goes through `bwrap`. The capabilities do not apply outside the namespace. They do reach kernel code
that the restriction is there to protect, so use the profile on a host without untrusted local users.
`flags=(unconfined)` means the profile adds no AppArmor confinement of its own. The tools inside
the sandbox run under the `synapse-bwrap` label, and the sandbox's own controls apply to them:
the read-only root, the network namespace, the seccomp allowlist and the cgroup limits.

Do not set `kernel.apparmor_restrict_unprivileged_userns=0`, and do not turn the sandbox off.
Either one makes the worker start. The sysctl lifts the restriction for every binary on the host.
Turning the sandbox off removes the confinement the worker exists to provide.

The profile covers the native worker on the host. A process inside a container runs under the
container runtime's AppArmor profile, so a profile attached by host path does not apply there.
See [deployment](deployment.md#host-prerequisites-for-the-execution-tier) for running the
execution tier natively.

Earlier packaged units also set `ProtectKernelTunables=true`, which on Ubuntu 24.04 keeps
bubblewrap from mounting `/proc` for the sandbox (`bwrap: Can't mount proc on /newroot/proc:
Operation not permitted`). The current units no longer set it. If an older unit or a local drop-in
still sets it, remove that setting from both `synapse-worker-sandbox-check.service` and
`synapse-worker.service`. The worker runs as the unprivileged `synapse-worker` user, so it still
cannot write `/proc/sys` or `/sys`.

### Enabling live recon is refused

Live recon is the moment execution against a real target becomes possible, so a boolean is not
enough: the request must re-confirm the acceptable-use policy version and record a
lab-authorization attestation, both of which are written to the append-only audit log.

```bash
curl -s -X PUT -H "Authorization: Bearer $SYNAPSE_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled":true,
       "aup_version":"1.0",
       "attestation":"Written authorization on file for 203.0.113.0/24, ref TICKET-1234."}' \
  "http://localhost:8080/api/v1/engagements/$ENGAGEMENT/live-recon"
```

Without `aup_version` the server answers `400 enabling live recon requires re-confirming the AUP
version`; disabling needs neither field. The target must also be in the engagement's scope and
inside its authorization window, both checked server-side before any tool runs.

### A recon run fails with `ip netns attach … No such file or directory`

The message names the symptom: the sandbox process was gone by the time the broker attached its
network namespace. The cause is on the line the sandbox wrote to stderr before it died, which the
run error now carries after the step that failed. Read the whole error:

```bash
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  "http://localhost:8080/api/v1/engagements/$ENGAGEMENT/recon/runs" | jq -r '.[0].error'
```

The most common cause is where the tool binary lives:

```
bwrap: Can't find source path /home/ubuntu/go/bin/httpx: Permission denied
```

`make tools RECON=1` installs through `go install`, which writes to `$(go env GOPATH)/bin`, usually
under a home directory. A home directory is mode `0750` on current Ubuntu, and the sandbox drops
privileges into a user namespace before it binds anything, so it cannot traverse the path. Put the
recon binaries somewhere the sandbox's read-only root already covers:

```bash
sudo cp "$(go env GOPATH)/bin/httpx" "$(go env GOPATH)/bin/subfinder" /usr/local/bin/
# and make sure /usr/local/bin precedes $GOPATH/bin on the server's PATH
```

The curated root binds `/usr`, `/bin`, `/sbin`, `/lib` and `/lib64` read-only and deliberately omits
`/home`, `/root`, `/opt`, `/var` and `/srv`, so host credentials are absent rather than merely
unreadable. A binary outside that set is bound as a single file when its path is absolute; it is
still subject to the permissions on every directory above it.

### Egress enforcement looks configured and nothing is reachable

The applier builds the namespace, the veth pair, the masquerade rule and the forward accepts
without needing `net.ipv4.ip_forward`, and with forwarding off the kernel silently drops every
packet crossing the veth. A destination the policy allowed is then exactly as unreachable as one it
denied, and the scan blames the target.

```bash
cat /proc/sys/net/ipv4/ip_forward     # must be 1
sudo sysctl -w net.ipv4.ip_forward=1
```

The probe refuses and names the setting rather than degrading silently, so a host in this state
reports the sandbox as unusable instead of pretending to enforce.

### A subfinder run fails at `no-source-answered`

Subfinder never contacts the target. It asks public passive sources (certificate transparency logs,
passive DNS and archive services such as `crt.sh`) over HTTPS, so it needs DNS resolution for those
hosts and outbound TCP 443 to them. `subfinder -ls` lists the sources the installed binary uses; the
ones that need an API key are skipped unless the key is configured.

Neither sandbox posture gives it that egress. A network-isolated sandbox has no route at all, and a
sandbox with kernel egress enforcement allows only the destinations compiled from the engagement
scope, which does not include the sources. Every source then ends in an error and subfinder exits 0
with no names. Synapse runs subfinder with `-stats` and without `-silent`, because `-silent` suppresses the
per-source table that `-stats` prints on standard error. When the run found no names and the table shows no
source that answered, the run ends `failed` at stage `no-source-answered` and its error names the failing
sources (the first five and a count):

```bash
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  "http://localhost:8080/api/v1/engagements/$ENGAGEMENT/recon/runs" | jq -r '.[0] | .stage, .error'
```

`GET .../recon/runs/{rid}/results` answers `available: false` with reason `not_observed` for such a
run, and the sealed terminal log holds the table the verdict was read from. Request URLs and
credentials in the usual forms (`api_key=`, `X-API-Key`, bearer tokens) are removed from it; other forms, such as
a basic authorization header, are not. A run in which at least one source answered and found nothing ends `succeeded` with an
observed count of 0, even when other sources failed: the sources that answered hold no names for the domain,
and the table shows which ones failed.

A row with 0 results and 0 errors counts as an answer, with exceptions for how subfinder v2.6.6 fills the
table. `builtwith`, `dnsdb` and `virustotal` print `0s 0 0` without an API key although they asked nothing, so
such a row counts only when it took at least 100 ms. `bevigil`, `c99`, `gitlab`, `hunter` and `shodan` do not
count all of their request errors, so their empty row never counts. `crtsh` asks the crt.sh database on TCP
5432 and then its HTTPS API, so with one error it still gave one empty answer. A source that reports a used-up
quota as a normal answer, as `hackertarget` does, also reads as empty.

The scope-derived egress policy (`internal/usecase/egress/policy.go`) compiles only the engagement scope, so it
allows a source only when that source's hostname is in scope.

### `timeout` inside the sandbox does not bound anything, or a tool cannot fork

Both are seccomp allowlist gaps and both are fixed; they are recorded here because the symptoms are
confusing enough to send you looking elsewhere.

- GNU `timeout` has only `timer_create` and `alarm`. With both denied it printed one warning and
  returned success after the full duration, so a tool relying on it silently lost its bound.
- glibc issues `vfork` as its own syscall rather than routing it through `clone`. With `vfork`
  denied, a shell could run `echo x | cat` (a pipeline, which forks) but not `/bin/true` (a simple
  command, which vforks), so every tool that shells out failed with "Cannot fork".

If you see either on a build of your own, compare `internal/infrastructure/sandbox/seccomp_linux_amd64.go`
(or `seccomp_linux_arm64.go` on arm64) against the syscalls your libc uses. On arm64, glibc's
`vfork()` is a `clone` with `CLONE_VM|CLONE_VFORK`, which the clone flag check admits, so arm64 has no
separate `vfork` entry.

### Sandbox resource limits are not applied

The runner puts each run in a delegated cgroup when it has one, and falls back to
`systemd-run --scope` when it does not. Neither exists when the process has no cgroup delegation at
all, and then `SYNAPSE_SANDBOX_MEM_MAX` and `SYNAPSE_SANDBOX_PIDS_MAX` have nothing to act on.

The fallback pairs its RAM cap with `MemorySwapMax=0`, matching direct cgroups so allocations
cannot grow beyond the budget through swap. Startup rejects a fallback whose user manager
refuses the required memory, swap or task limits.

Run the execution tier as a systemd unit, or under `systemd-run --user`, so a delegated subtree
exists. In a container, the cgroup namespace must be delegated to it; most default container
runtimes do not.

### "the helm renderer could not start on the scan host"

A chart or overlay with this reason, or the same one for `kustomize`, was not rendered because of the
host. It was not evaluated as rendered, so the reason says nothing about its content. Check on the host
that runs the scan that the binary runs there, for example with `helm version` or `kustomize version`.
With the sandbox on, also check:

- `helm` and `kustomize` are on the `PATH` of the service, not only of your shell. A missing one gives
  the reason "the helm binary was not found" instead.
- A digest for them in `SYNAPSE_TOOL_HASHES` matches the installed binary. After you replace a binary,
  restart the service, because it also refuses a binary that changed since its first run.
- The startup log has no `scan sandbox has no resource limits` error. If it has, see
  [Sandbox resource limits are not applied](#sandbox-resource-limits-are-not-applied).

Then run a new scan. A stored result keeps the reason it was recorded with.

## Database and startup

### The server refuses to start: "the DB role cannot enforce row level security"

Tenant isolation is enforced by PostgreSQL row-level security, and a superuser bypasses RLS
entirely. Serving tenant data as a role that cannot be constrained would make the isolation
decorative, so the server refuses rather than starting in that state.

Give the application its own role and keep the owner credential for migrations only:

```sql
CREATE ROLE synapse_app LOGIN PASSWORD '…' NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO synapse_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO synapse_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO synapse_app;
```

Then point `SYNAPSE_DB_DSN` at `synapse_app` and `SYNAPSE_DB_MIGRATION_DSN` at the owner.
`SYNAPSE_DB_HALT_WRITER_DSN`, when used, needs the same treatment.

### A down-migration refuses, or the PostgreSQL suite fails only on a second run

Migration 0085 refuses to roll back while any `audit_log` row carries `hash_version = 2`, because
rolling back would drop the column those rows depend on. A test fixture that leaves such a row
behind therefore breaks every down-migration test that runs after it, and only on the second pass
over the same database, which is exactly what CI does.

The audit log is append-only, enforced by a trigger, so an ordinary `DELETE` is rejected. A fixture
that must clean up suspends the trigger on its own connection and restores it:

```sql
SET session_replication_role = replica;
DELETE FROM audit_log WHERE tenant_id = '…';
SET session_replication_role = origin;
```

Never discard the error from that delete. A cleanup that silently stops working is what makes this
invisible until CI's second pass.

## Dashboard

### A tab reports its feature as switched off

Read `/api/v1/capabilities` first. `enabled` reflects configuration, including required dependencies.
If an enabled subsystem reports `unavailable`, check `readiness.reason` for the cause.
If it reports `unknown`, the API lacks a current observation. For example, the API can confirm that
notifications are enabled without knowing whether the delivery worker is ready.

Check these dependencies when a feature appears switched off.

- **Data governance** (legal hold, subject-access export, erasure) rides the detection ledger,
  because its projection is the data being governed. It needs `SYNAPSE_FLEET_ENABLED=true` and
  `SYNAPSE_FLEET_DETECTION_INGEST_ENABLED=true`.
- **Cloud posture** and **OIDC browser login** are off by default and each needs its own
  configuration; see [configuration](configuration.md).
- **DAST** can be switched on and still refuse new work. The tab reads the `dast` capability's
  `operations`: on a dispatch-only API, "Starting a DAST scan is not available here" means
  `execution` is `unavailable` with reason `dispatch_only`, while runtime verification and recorded
  runs stay usable when `verification` and `history` are `available`. Check them with
  `jq '.capabilities[] | select(.key=="dast") | .operations'`.

### A Code Quality project shows "No completed analysis yet" and an analysis exists

A project bound to a local path has no source ref, so its analyses are recorded under an empty
branch. Confirm the analysis is there and which branch it is on:

```bash
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  http://localhost:8080/api/v1/projects/$KEY/analyses | jq '.items[0] | {id, created_at, origin}'
curl -s -H "Authorization: Bearer $SYNAPSE_API_TOKEN" \
  http://localhost:8080/api/v1/projects/$KEY/branches
```

A branch list holding a single entry whose name is empty is the local-binding case, and the screen
shows it as "no branch". If the screen still asks you to run the first analysis, the request is
being made for a branch that has none; check the `branch` query parameter in the URL.

### An engagement screen is slow to open

One engagement's scan result is a single response, and on an application with a thousand resolved
components it is measured in megabytes. Every fresh page load fetches it once; switching tabs
inside the engagement does not refetch it. Over a slow link the first paint waits for that
response, which is worth knowing before you go looking for a server problem.

## Reporting something that is not here

Collect these four before opening an issue. Together they are usually enough to reproduce:

1. `GET /api/v1/capabilities` output.
2. The failing scan or run's full record, including `debug_events` for a scan and `error` for a run.
3. `synapse-cli doctor . --json` from the host that executes.
4. The server log lines around the failure, which carry the request id the API returned.
