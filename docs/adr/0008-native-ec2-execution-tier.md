# ADR 0008: Native EC2 execution tier

**Status:** Accepted, amended 2026-11-29 · **Date:** 2026-08-22 · **Deciders:** Issues #589 and #591; amendment Issue #1559

## Context

[ADR 0005](0005-production-helm-eks-topology.md) selected EKS for the production control plane and placed
execution workers in a separate Deployment. Standard EKS nodes did not provide a reliable positive path for
the exact nested Bubblewrap namespace, mount, seccomp, and cgroup boundary without granting unacceptable
container privileges. Production must not compensate with `privileged: true`, broad `SYS_ADMIN`, unrestricted
sudo, host namespaces, or an unsandboxed fallback.

The API also needs an authorization boundary that a compromised worker cannot forge. Network access for an
untrusted process must be derived again from live control-plane state and bound to the exact Bubblewrap process
and network namespace before that process starts.

## Decision

ADR 0005 remains authoritative for the API, web, migration, database, object-store, and ingress topology. This
ADR supersedes only its execution-worker placement decision:

- Keep `synapse-api`, web, and the ordered migration Job on EKS. Production APIs run in `dispatch-only` posture
  and cannot instantiate local untrusted-tool runners.
- Run native, non-root `synapse-worker` processes under systemd in a private EC2 Auto Scaling Group. Instances
  have no public IP, SSH key, or inbound application port; operators use SSM. The launch image is produced by
  EC2 Image Builder from a governed parent AMI and installs a digest-pinned worker RPM.
- `synapse-worker.service` has an empty capability set, `NoNewPrivileges=true`, and delegated cgroup v2. Its
  `ExecStartPre` invokes the same strict sandbox runner used by tools. A failed exact-runner check prevents queue
  claims.
- A separate root-owned broker may administer only per-run network namespaces and firewall rules. It exposes a
  typed Unix-socket protocol with no command or argv fields, authenticates the worker and Bubblewrap process,
  and retains the authenticated namespace file descriptor. Its bounding set includes `SYS_PTRACE` and
  `DAC_READ_SEARCH` only for read-only cross-UID procfs inspection of the executable, namespaces, and inherited
  block pipe; `KILL` remains absent and pidfd liveness is poll-based. The worker receives no `NET_ADMIN`,
  `SYS_ADMIN`, sudo, or direct firewall command access.
- Networked execution requires a short-lived Ed25519 grant from a separate machine-only API listener. The issuer
  reloads authoritative tenant, execution, engagement, authorization-window, scope, rules-of-engagement, and tool
  state; independently derives canonical IPv4 CIDR/port rules; and signs tenant, execution kind/id, broker run,
  namespace slot, Bubblewrap PID, exact rules, and expiry. The broker holds only the public verification key.
- The broker fsyncs an append-only replay journal before privileged mutation. A failed setup burns its grant;
  malformed, insecure, or uncertain journal state blocks startup. Broker restart removes stale namespace state
  before accepting requests.
- The authority uses a dedicated internal TLS NLB. Its frontend security group accepts TCP/443 only from the
  native-worker security group; its egress reaches only the EKS backend port. Dedicated NLB subnet CIDRs form
  the pod NetworkPolicy source boundary. The listener is never exposed by browser Ingress and applies an
  authenticated request limit in addition to upstream NLB and security-group controls.
- Only execution kinds with a trusted issuer branch may request network access. Recon and CSPM are supported.
  CSPM authority reloads the original atomically enqueued job, binds each helper to one persisted scope, and derives
  the selected provider's HTTPS policy independently from API configuration. Production
  networked SCA/acquisition, authenticated DAST, and DAST verifier execution fail at startup or composition
  until each has an authoritative aggregate and independent policy-derivation branch. An execution-kind string
  carried by a worker is not authorization.

## Consequences

- Production Helm values disable the in-cluster worker. Development may retain it, but it is not production
  evidence for the exact runner.
- Releases must publish the worker package digest, AMI/kernel/release/tool/seccomp-policy digests, grant public
  key, and strict conformance result. Instance refresh rolls forward only after image tests pass and may
  automatically roll back.
- Operations require coordinated rotation of the worker machine token, grant signing key pair, private TLS
  certificate, DNS alias, and worker runtime secret. The signing seed remains only in the trusted control plane.
- Production acceptance must terminate a worker during execution and prove lease fencing, process-tree cleanup,
  ASG replacement, broker recovery, replay refusal, and a subsequent healthy run.
- This topology adds an EC2 and systemd operational surface, but keeps privileged namespace administration out of
  the worker and keeps untrusted execution out of the API and Kubernetes Pods.

## Amendment, 2026-11-29: execution role and host lifecycle contract (#1559)

The trust boundary above stands: capless worker, root-owned broker, signed grants, private authority
NLB. Issue #1559 narrows what a native host runs and adds a lifecycle contract. The text above is kept
as recorded; where it disagrees, this section wins.

- **Execution role only.** Native hosts run `SYNAPSE_WORKER_PROFILE=execution`. They claim only the
  tool-running kinds (`sca`, `recon`, `dast_run`, `cspm`, `agent`), run no singleton and campaign for no
  lease. The package's `worker.env` ships `execution` with `SYNAPSE_SINGLETON_OWNER=control`. The role
  in `bootstrap.env` (Terraform `worker_profile`) overrides it on every boot through `runtime.env`. `all`
  remains only for a staging stack without a control worker. Data-only work runs on the control worker
  on EKS (see the ADR 0005 amendment).
- **Launch gate.** Before its first claim the worker checks the required units, a broker probe (the
  broker answers only after replay recovery), the binary of every enabled engine against its pin, and
  `synapse-sandbox-check -mode=full -strict`. Production enforces the gate: a failed check exits with
  status 3 and the host never claims.
- **Drain.** SIGTERM stops claims at once. Runs keep their heartbeat for `D` = 60s, are then cancelled and
  released through their fence without spending an attempt, and get `C` = 20s to stop. The process exits
  by 85s; `TimeoutStopSec=90s` with `KillMode=mixed` backs that up.
- **Bounded restarts.** The worker unit allows 4 starts in 30 minutes and the broker 5 in 10 minutes. A
  persistent local failure marks the instance `Unhealthy` through `SetInstanceHealth`. A shared database or
  object-store outage holds claims with a jittered wait and exits with status 75, which cannot exhaust
  the start limit.
- **Auto Scaling lifecycle.** A launch hook (1920s, `ABANDON`) keeps a new instance in `Pending:Wait` until
  its launch gate passed. A termination hook (240s, `CONTINUE`) is completed only after the worker
  drained. Instance refresh and the maintenance policy run at 100% minimum and 200% maximum healthy, so a
  one-host group keeps its old claim-ready host until the replacement passed its gate.
  `T_hook > T_stop > D + C` holds as 240s > 90s > 80s; `deploy/aws/staging/tests/static.sh` checks it.

The Consequences entry "Production Helm values disable the in-cluster worker" now reads: production
Helm values render no tool-running worker, and they render the data-only control worker. The
acceptance drill named above (terminate a worker mid-run, then prove fencing, cleanup, replacement,
broker recovery and replay refusal) has not run on real AWS yet. The cutover runbook is
[Topology cutover](../guide/topology-cutover.md).
