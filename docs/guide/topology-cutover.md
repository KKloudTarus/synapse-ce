# Topology cutover

[Documentation home](README.md) · Related: [Deployment](deployment.md) · [Background ownership](background-ownership.md) · [Backup, restore, and upgrade](backup-restore-upgrade.md)

This runbook moves a production install from the legacy layout to the final topology of #1559: a
dispatch-only API and a control-background worker on Kubernetes, and execution workers on native EC2
hosts. It gives the preconditions, the canary order, the operator commands, what to watch, when to
abort, how far back a rollback may go, and how to recover. The decisions behind it are in
[ADR 0005](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0005-production-helm-eks-topology.md),
[ADR 0007](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0007-paired-backup-and-forward-only-upgrades.md)
and [ADR 0008](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0008-native-ec2-execution-tier.md),
each with a 2026-11-29 amendment.

`docs/docs_topology_cutover_drift_test.go` checks this page against the repository. Every
`SYNAPSE_*` variable must be read by code, a script, a template or Terraform. Every metric name must be
registered by a collector. Every Helm value key must exist in `values.yaml`. Every Terraform variable must
be declared and used, and every output declared. Every systemd unit must ship in `packaging/systemd`.
Every command flag must be defined by a flag call, and every grepped log line must be a message passed
to a logger or written by a packaged script. Label values in the queries below are not checked.

## Target topology

| Process group | Runs on | Artifact | Role and owner | Database credential |
| --- | --- | --- | --- | --- |
| API | EKS, `<release>-synapse-api` Deployment, two or more replicas | control image (`controlImage.digest`) | dispatch-only; startup barriers and per-replica loops only, plus the periodic response loop while `SYNAPSE_RESPONSE_EXECUTION_ENABLED=true` | runtime DSN, halt-writer DSN |
| Control worker | EKS, `<release>-synapse-worker` Deployment, two replicas | control image | `SYNAPSE_WORKER_PROFILE=control`, `SYNAPSE_SINGLETON_OWNER=control`; claims every data-only kind, its leader runs every singleton | runtime DSN |
| Migration Job | EKS, `<release>-synapse-migrate` hook | control image | `synapse-migrate`, before any Deployment changes | runtime, owner, and halt-writer DSN |
| Execution worker | native EC2 Auto Scaling group | `synapse-worker` package (rpm or deb) | `SYNAPSE_WORKER_PROFILE=execution`; claims `sca`, `recon`, `dast_run`, `cspm`, `agent`; no singleton, no lease | runtime DSN from the worker secret |

`<release>-synapse` is the chart's full name for a release that sets no `fullnameOverride`. The commands
below select workloads by label so they do not depend on it.

## Where each identity comes from

Read names and settings from these inputs. Do not copy them between scripts by hand.

| Identity | Authoritative input | How to read it |
| --- | --- | --- |
| Lease names | `SYNAPSE_LEADER_RESOURCE` (default `scheduler`) | the control lease is `<resource>-worker-control-owner` under the control owner and `<resource>-worker-control-maintenance` under the legacy owner; the legacy leases are `<resource>`, `<resource>-worker-maintenance`, `<resource>-worker-integrations-maintenance`, `<resource>-worker-lifecycle-maintenance` and `<resource>-worker-notification-maintenance` |
| Execution Auto Scaling group | Terraform output `worker_autoscaling_group_name` | `terraform -chdir=deploy/aws/staging output -raw worker_autoscaling_group_name` |
| Lifecycle hook names | the group itself | `aws autoscaling describe-lifecycle-hooks --auto-scaling-group-name "$ASG"` |
| Host role | `worker_profile` in Terraform, written to `/etc/synapse-worker/bootstrap.env` | the runtime renderer writes the role and its owner into `/etc/synapse-worker/runtime.env` |
| Kubernetes workloads | Helm labels `app.kubernetes.io/instance` and `app.kubernetes.io/component` | `kubectl get deploy -l app.kubernetes.io/instance=$RELEASE` |
| Control image | `controlImage.digest`, published with the same release as `image.digest` | `helm get values "$RELEASE" -n "$NS" --all` |

Set these once per shell:

```bash
RELEASE=synapse
NS=synapse
ASG=$(terraform -chdir=deploy/aws/staging output -raw worker_autoscaling_group_name)
API_SEL="app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=api"
WORKER_SEL="app.kubernetes.io/instance=$RELEASE,app.kubernetes.io/component=worker"
```

Two settings still have no single input and must be set in two places:

- `SYNAPSE_PROJECT_SOURCE_STORE`. The chart has no value for it, so the API takes it through `extraEnv`.
  An execution host takes it from the Terraform variable `worker_project_source_store`, which the user
  data writes into `bootstrap.env` and the runtime renderer accepts only as `object` or `local`. Empty
  (the default) leaves it to `worker.env` in the AMI. A host left at `local` records worker-scan source
  as not retained.
- Settings the control worker reads beside the API (judgment, fleet, response, evidence signing). The
  chart renders them for both from the same values. A site that passes them through `extraEnv` must
  keep them equal; [background ownership](background-ownership.md#reading-the-gap) lists them.

## Preconditions

Check every line before step 1, except the backfill, which runs after it. Each line has a command or a value to read.

| Precondition | Check |
| --- | --- |
| One release for every artifact, at or above the [rollback floor](#rollback-floor) | compare the digests the pods run with the release's published digests: `kubectl get deploy -n "$NS" -l app.kubernetes.io/instance=$RELEASE -o jsonpath='{range .items[*]}{.metadata.name}={.spec.template.spec.containers[0].image}{"\n"}{end}'`; on a host, `rpm -q synapse-worker` against the release version |
| Digests in the site file | `image.digest`, and from step 3 on `controlImage.digest`, are set in `site-values.yaml`. A `helm upgrade` with a values file does not keep an earlier `--set`, and `values-production.yaml` carries an all-zero `controlImage.digest` placeholder that the site file must override |
| Site file does not disable the worker | `site-values.yaml` sets neither `worker.enabled: false` nor an execution-node `worker.nodeSelector`; it comes last, so it would win over the overlay and drop the control worker |
| Migrations applied before any binary changes | the migration Job is a `pre-install,pre-upgrade` hook; after it, `/readyz` on every API pod returns `200` |
| `synapse-control` published for the release | `controlImage.digest` resolves: `docker manifest inspect ghcr.io/kkloudtarus/synapse-control@<digest>` |
| No runtime workload holds the owner DSN | the render refuses `extraEnv` that names `SYNAPSE_DB_MIGRATION_DSN`; the native renderer refuses any secret key outside its allowlist |
| Captured source backfill planned | the backfill runs after step 1, because the command ships with the release (see below) |
| Leader election on everywhere | the chart sets `SYNAPSE_LEADER_ENABLED=true` on every worker and on the API under `singletonOwner: control`; the native `worker.env` sets it |
| No API vulnerability scheduler | no `extraEnv` sets `SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED=true`; the control owner refuses it on the API |
| Same `SYNAPSE_LEADER_RESOURCE` and `SYNAPSE_AGENT_APPROVAL_TIMEOUT` on every process | unset everywhere (defaults `scheduler` and `30m`), or the same value in `extraEnv` and in the host `worker.env` |
| Metrics scraped | `api.metrics.enabled=true` and `worker.metrics.enabled=true`; on hosts, `SYNAPSE_METRICS_ENABLED=true` with a loopback `SYNAPSE_METRICS_ADDR` and a local scrape agent |
| Paired backup taken | a quiesced pair per [backup, restore, and upgrade](backup-restore-upgrade.md), including the local capture volume while it still holds source |
| Headroom for the refresh | `worker_max_size` greater than `worker_desired_size` (the Terraform validation refuses otherwise) |
| Lifecycle hooks exist | `aws autoscaling describe-lifecycle-hooks --auto-scaling-group-name "$ASG"` lists one `autoscaling:EC2_INSTANCE_LAUNCHING` and one `autoscaling:EC2_INSTANCE_TERMINATING` hook; a stack created before them gets them from its next apply ([deployment](deployment.md#native-host-lifecycle-launch-refresh-and-termination)) |

### Captured source backfill

Run it after step 1: v0.4.0 has no `synapse-source-backfill`, and an API below the rollback floor
cannot read an analysis the backfill moved. First set `SYNAPSE_PROJECT_SOURCE_STORE=object` on the API
(`extraEnv`) and on every host (`worker.env`), so no new capture lands on the local volume after the
inventory. On the hosts, `worker_project_source_store = "object"` changes the launch template, so apply it
with the package inputs of step 2 to share that instance refresh. Then run the backfill from an API pod, which already has the database, object store and
capture volume settings it needs. The image ships `/opt/synapse/synapse-source-backfill`.

```bash
API_POD=$(kubectl get pod -n "$NS" -l "$API_SEL" -o jsonpath='{.items[0].metadata.name}')
kubectl exec -n "$NS" "$API_POD" -- /opt/synapse/synapse-source-backfill -dry-run
kubectl exec -n "$NS" "$API_POD" -- /opt/synapse/synapse-source-backfill -actor "<operator>"
kubectl exec -n "$NS" "$API_POD" -- /opt/synapse/synapse-source-backfill -dry-run | jq -c 'select(.summary) | .summary.counts'
```

Rerun the real pass until it exits `0`. Exit `2` means analyses remain to move; each item line of a
real pass names one with a reason such as `local_missing`, `integrity` or `transient`. A dry run reads
no file: it lists every analysis still on the local backend as `pending`, with no reason. `expired` and
`skipped` items stay where they are and do not block. Use `-tenants` and `-resume-after` to resume one
tenant, and `-timeout` (default 6h) for a large inventory.

An analysis whose local capture is gone fails every real pass with `local_missing` (or `integrity` when
only some blobs are gone) and stays `pending` in every dry run, so the dry run never exits `0` while one
exists. Restore its capture from the paired backup and rerun. When no backup holds it, retire its source
with the tenant and analysis IDs the item line printed: the first command reads the local capture and
reports `would_retire`, the second marks the source `not_retained` with a `project.source.retire_lost`
audit entry that keeps the reason. It refuses a capture that reads back intact. Finish the backfill
before step 7.

```bash
kubectl exec -n "$NS" "$API_POD" -- /opt/synapse/synapse-source-backfill retire-lost -tenant "<tenant>" -analysis "<analysis>" -actor "<operator>" -reason "<why>"
kubectl exec -n "$NS" "$API_POD" -- /opt/synapse/synapse-source-backfill retire-lost -tenant "<tenant>" -analysis "<analysis>" -actor "<operator>" -reason "<why>" -apply
```

## Canary order

Each step is safe to stop after. Run the checks under each step before the next one. The abort
conditions are in [abort conditions](#abort-conditions).

### Step 1. Upgrade the release with current values

Set `image.digest` to the release digest in `site-values.yaml`, then:

```bash
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" -f site-values.yaml --wait --timeout 30m
```

The migration Job runs first with the owner credential. Helm deletes it when it succeeds; a failed Job
stays, fails the upgrade, and changes no Deployment. API and worker pods restart without it. The
roles and the owner do not change. With `responseExecution.enabled`, no API older than this release may
stay in service.

### Step 2. Roll the native package with the legacy role

Keep `worker_profile = "all"` and change only the package inputs: `worker_package_s3_key`,
`worker_package_sha256`, and a new `worker_image_definition_version` (Image Builder does not overwrite a
published component version). The apply builds the AMI and publishes a new launch template version; it
replaces no host. `refresh-workers.sh` starts the instance refresh to that version.

```bash
terraform -chdir=deploy/aws/staging apply -var worker_profile=all
deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh
aws autoscaling describe-instance-refreshes --auto-scaling-group-name "$ASG" --max-records 1
```

On each new host, through SSM:

```bash
journalctl -u synapse-worker | grep 'launch gate check'
journalctl -u synapse-asg-lifecycle | grep 'launch gate passed; completed'
```

If a new host stays `Pending` for 21 minutes, the stalled-refresh alarm (output
`worker_refresh_alarm_name`) fails the refresh, and it rolls back to the previous launch template version
by itself; this path has not run on AWS. To
stop sooner (a new host held in `Pending:Wait` or `Unhealthy`), roll it back by hand with
`aws autoscaling rollback-instance-refresh --auto-scaling-group-name "$ASG"`. Either way, revert the
Terraform inputs and apply before the next refresh: the latest launch template version still holds the
failed change, and `refresh-workers.sh` deploys the latest version.

A new host leaves `Pending:Wait` only after its gate passed. The refresh terminates an old host only after
its replacement is `InService`, and the old worker drains through the termination hook first.

### Step 3. Move the control workloads to the control image

Add `controlImage.digest` (the `synapse-control` digest of the same release) to `site-values.yaml`,
then:

```bash
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" -f site-values.yaml --wait --timeout 30m
```

The API, any data-only worker and the migration Job now run without broker, sandbox or scanner
binaries. `/readyz` returns `200` on every API pod.

### Step 4. Move the native hosts to the execution role

```bash
terraform -chdir=deploy/aws/staging apply -var worker_profile=execution
deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh
```

The renderer writes `SYNAPSE_WORKER_PROFILE=execution` and `SYNAPSE_SINGLETON_OWNER=control` into
`runtime.env`, which overrides `worker.env`. Check on a new host:

```bash
sudo grep -E '^SYNAPSE_(WORKER_PROFILE|SINGLETON_OWNER)=' /etc/synapse-worker/runtime.env
journalctl -u synapse-worker | grep 'launch gate passed; the worker may claim'
```

From the first `execution` host until step 5, data-only jobs wait in the queue as soon as the last
`all` host is gone, and the worker singletons stop. The API still runs its own periodic work. Keep this
gap short: start step 5 when the refresh reports `Successful`.

### Step 5. Canary one control worker under the legacy owner

```bash
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" \
  -f deploy/helm/synapse/values-production.yaml -f site-values.yaml \
  --set singletonOwner=legacy --set worker.replicaCount=1 --wait --timeout 30m
```

One control worker starts. It claims the data-only kinds and campaigns for
`<resource>-worker-control-maintenance`. The API keeps every periodic owner it had. No other worker
runs singletons at this point, because the hosts run `execution`.

```bash
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'worker maintenance leader election ENABLED'
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'singleton group started'
```

Proceed when `synapse_worker_singleton_leader{role="control"}` is `1`, the control worker's
`synapse_worker_jobs_claimed_total` rises for the data-only kinds that were queued, and no run ends
`unsupported`.

### Step 6. Move the owner to control

```bash
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" \
  -f deploy/helm/synapse/values-production.yaml -f site-values.yaml --wait --timeout 30m
```

The API pods restart under `SYNAPSE_SINGLETON_OWNER=control` and stop their global periodic work. The
control workers restart under the same owner and wait until every legacy lease has ended before they
campaign for `<resource>-worker-control-owner`. The wait covers leases only. An API that runs without
`SYNAPSE_LEADER_ENABLED` holds none, so old API pods keep running the moved loops beside the control
leader until the API rollout ends; [background ownership](background-ownership.md) records that every
moved task tolerates the overlap.

```bash
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'waiting for legacy singleton owners to stop before campaigning'
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'control owns the API singletons'
kubectl logs -n "$NS" -l "$API_SEL" --tail=-1 | grep 'control worker holds the singleton lease'
```

Read the leases directly with the runtime credential (`leader_leases` is global and not under RLS):

```bash
psql "$RUNTIME_DSN" -c "SELECT resource, holder <> '' AND term_expires > now() AS held, fence, term_expires FROM leader_leases WHERE resource LIKE 'scheduler%' ORDER BY resource"
```

Done when exactly one row is held and it is `scheduler-worker-control-owner` (with the default
resource), every legacy row reads `held = f`, and the API logs no
`no control worker holds the singleton lease` error after its two-term grace.

### Step 7. Soak, then retire the legacy surfaces

Keep the local capture volume and its backups for the rollback window. The chart still requires a
`ReadWriteMany` claim, or `api.persistence.acknowledgeEphemeral`, for two or more API replicas, so the
claim stays in this release. Retire `all`, `integrations`, `lifecycle` and `notifications` from site
values; the control owner refuses them anyway.

## Observable progress

Worker series carry a constant `role` label. Configuration lists them all under
[observability](configuration.md#observability).

| Signal | Healthy reading |
| --- | --- |
| `sum(synapse_worker_singleton_leader{role="control"})` | `1` once step 5 or 6 settles |
| `synapse_worker_singleton_group_running{role="control"}` | `1` on the leader only |
| `increase(synapse_worker_singleton_task_ends_total{role="control"}[15m])` | `0`; `escalated` or `quarantined` means a task keeps failing |
| `rate(synapse_worker_jobs_claimed_total{role="control"}[5m])` | above `0` while data-only jobs are queued |
| `increase(synapse_worker_runs_total{result="unsupported"}[10m])` | `0` on every role |
| `increase(synapse_worker_transition_errors_total[10m])` | `0`; `complete` errors mean publication failed after a run |
| `synapse_worker_ready{role="execution"}` | `1` on every in-service host |
| `synapse_worker_launch_gate_check{status="fail"}` | absent; an enforced failure exits with status 3 and shows only in the journal |
| `synapse_worker_runs_by_phase{phase="cleanup"}` | `0`; above `0` means a run outlived `SYNAPSE_WORKER_CLEANUP_TIMEOUT` |
| `synapse_job_queue_oldest_active_age_seconds` | falls after step 5; the gauge mixes every kind, so a long scan holds it up legitimately |

| Log line | Process | Meaning |
| --- | --- | --- |
| `launch gate check` | execution worker | one line per check with its status |
| `launch gate passed; the worker may claim` | execution worker | the host starts claiming |
| `launch gate passed; completed` | `synapse-asg-lifecycle` | the launch hook was completed with `CONTINUE` |
| `acknowledging the termination hook` | `synapse-asg-lifecycle` | the worker stopped; the agent is about to complete the hook |
| `with CONTINUE` | `synapse-asg-lifecycle` | a hook was completed |
| `draining in-flight job` | any worker | SIGTERM stopped claims; a run drains for up to `D` |
| `waiting for legacy singleton owners to stop before campaigning` | control worker | a legacy lease is still held; the line names it |
| `waiting for the control singleton owner to stop before campaigning` | worker under `legacy` | the control owner lease is still held |
| `waiting for the control singleton owner to stop before starting the API singletons` | API under `legacy` | the control owner lease is still held; the periodic loops and the elector have not started |
| `a legacy singleton owner took its lease; stopping the worker singletons until it stops` | control worker | a legacy lease became held, or unreadable twice, while this replica's wait was open; its group stops and it waits again |
| `the control singleton owner took its lease; stopping the worker singletons until it stops` | worker under `legacy` | the control owner lease became held, or unreadable twice, while this replica's wait was open; its group stops and it waits again |
| `the control singleton owner took its lease; stopping the API singletons until it stops` | API under `legacy` | the control owner lease became held, or unreadable twice; the periodic loops and the elector stop and wait again |
| `singleton group started` | control worker | this replica leads |
| `control owns the API singletons` | control worker | the moved singletons are composed |
| `control worker holds the singleton lease` | API | the control lease has a holder |
| `no control worker holds the singleton lease` | API | the moved work has no owner |

## Abort conditions

The thresholds derive from the defaults: lease term 15s (`SYNAPSE_LEADER_TERM`), drain 60s, cleanup 20s,
launch hook 1920s. They are starting values; the workload model of #1559 section 6 has not measured
them.

| Condition | Threshold | Action |
| --- | --- | --- |
| Missing owner | `sum(synapse_worker_singleton_leader{role="control"}) == 0`, or the API logs `no control worker holds the singleton lease`, for 2 minutes (8 lease terms) after every legacy holder stopped | roll back the owner ([rollback](#rollback), step A) |
| Duplicate owner | `sum(synapse_worker_singleton_leader{role="control"}) > 1` for more than 15s, or a legacy lease row held after step 6 | roll back the owner; check that no `all`, `integrations`, `lifecycle` or `notifications` worker runs |
| Misrouted kind | any `synapse_worker_runs_total{result="unsupported"}` increase | stop the step; a role claims a kind it has no handler for |
| Failing singleton | any `synapse_worker_singleton_task_ends_total{outcome="escalated"}` increase | the log names the task by position (`maintenance-N`) and carries its error; roll back the owner |
| Data-only work stalled | queued data-only jobs and no `synapse_worker_jobs_claimed_total{role="control"}` increase for 10 minutes | roll back the owner |
| Failed conformance | any `launch gate check` line with `"status":"fail"` (the logs are JSON), or a refresh instance `Pending` for 21 minutes, when the stalled-refresh alarm fails the refresh and it rolls back by itself | `aws autoscaling rollback-instance-refresh --auto-scaling-group-name "$ASG"` if it has not, then revert the Terraform input and apply; `cancel-instance-refresh` only stops further replacement |
| Stuck drain | `synapse_worker_runs_by_phase{phase="cleanup"} > 0`, or a `cleanup_timeout` result | let lease recovery finish the claim; stop the refresh until the cause is known |
| Publication failure | any `synapse_worker_transition_errors_total{transition="complete"}` increase, or a backfill `integrity` reason | stop; do not switch more writers to the object store |
| Integrity failure | `synapse-verify-restore` or the evidence chain check fails on a drill pair | stop; ADR 0007 blocks the release |
| Resource bound | a control worker pod `OOMKilled` or restarting, or PostgreSQL connections above 90% of `max_connections` | stop; raise `worker.resources` or lower `worker.database.maxConns` and `api.database.maxConns` |

## Rollback

### Rollback floor

The rollback floor is v0.5.0. Never roll a binary back below it: v0.5.0 is the first release that reads
both source backends and understands `SYNAPSE_SINGLETON_OWNER` (#1752 and #1755), whose control worker
runs promotion, detection and response reconciliation (#1760 and #1761), which a current API under
`control` no longer runs, and whose API runs without the owner DSN (#1768). v0.4.0 is below the floor: it cannot read an analysis whose source is in the object
store, and it ignores the owner setting, so it would run the API singletons beside the control leader. Below the floor, restore the pre-cutover pair under
[ADR 0007](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0007-paired-backup-and-forward-only-upgrades.md).
Migrations are forward-only either way.

### Steps

Never enable a legacy owner and the control owner at the same time.

A. **Owner back to legacy.** Stop the control worker first. Upgrade with the worker off, wait until no
worker pod is left, then upgrade again with it on. The API takes back its periodic work, and the control
worker campaigns for `<resource>-worker-control-maintenance`. Data-only jobs wait in the queue between
the two upgrades. The execution hosts need no change: they run no singleton under either owner.

Under `legacy`, a worker that runs singletons and the API's periodic loops and elector wait until no pod holds
`<resource>-worker-control-owner`, as the control worker waits for the legacy leases in step 6. An API
or worker pod that rolls to `legacy` while an old control leader still runs therefore starts its
singletons only after that leader resigned or its term lapsed, whichever of the two rolls first. The
wait checks the lease once per lease term and opens only after two consecutive checks find it free.
With two control replicas, the standby takes the lease within one `SYNAPSE_LEADER_RENEW` (plus its
lease queries) after the leader resigns; a check that lands in that gap is followed, one term later,
by a check that sees the standby's lease, so the wait stays shut. The wait keeps checking after it
opens. A control leader that takes the lease later stops the legacy singletons again: the worker's
supervisor stops its group within `SYNAPSE_LEADER_STOP_BOUND` and then resigns its lease, the API
cancels its periodic loops and its elector, and each logs the yield once. A worker without election
or an API whose cancelled work outlives `SYNAPSE_LEADER_STOP_BOUND` exits. The overlap is then at most
one lease term plus that stop. The protection needs this release on both sides of the change. The two
upgrades stay the recommended order, because they avoid that churn.

```bash
kubectl logs -n "$NS" -l "$API_SEL" --tail=-1 | grep 'waiting for the control singleton owner to stop before starting the API singletons'
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'waiting for the control singleton owner to stop before campaigning'
kubectl logs -n "$NS" -l "$API_SEL" --tail=-1 | grep 'the control singleton owner took its lease; stopping the API singletons until it stops'
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'the control singleton owner took its lease; stopping the worker singletons until it stops'
```

```bash
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" -f deploy/helm/synapse/values-production.yaml \
  -f site-values.yaml --set singletonOwner=legacy --set worker.enabled=false --wait --timeout 30m
kubectl get pod -n "$NS" -l "$WORKER_SEL"
helm upgrade "$RELEASE" deploy/helm/synapse -n "$NS" -f deploy/helm/synapse/values-production.yaml \
  -f site-values.yaml --set singletonOwner=legacy --wait --timeout 30m
```

B. **Hosts back to `all`.** Only after step A, and only with no control worker: upgrade with
`--set worker.enabled=false` (or without the overlay), check that no pod matches `$WORKER_SEL`, then apply
`worker_profile = "all"`. The renderer pairs `all` with the legacy owner. An `all` host beside a control
worker runs every worker singleton twice.

```bash
kubectl get pod -n "$NS" -l "$WORKER_SEL"
terraform -chdir=deploy/aws/staging apply -var worker_profile=all
deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh
```

C. **Images.** Clear `controlImage.digest` to return every workload to `image`. Source in the object store
stays readable at or above the floor.

## Recovery

**Stranded claims.** A host that dies holds its claims until their lease ends. The claim query takes a
`claimed` job whose `claimed_until` has passed, bumps its fence, and the old holder can no longer
complete it (`CompleteLeased` requires the current fence and an unexpired lease). The control leader's
stale sweepers reclaim scan jobs older than `ScanTimeout` + 5m and recon runs older than `ReconTimeout` +
5m every 5 minutes. No operator action is needed; watch `synapse_job_queue_in_flight` fall.

**Leader handoff.** Deleting the leader pod resigns its lease after its singleton group stopped. A hard
failure lets the lease lapse within one term (15s), and the standby replica takes it.

```bash
kubectl delete pod -n "$NS" <leader pod>
kubectl logs -n "$NS" -l "$WORKER_SEL" --tail=-1 | grep 'singleton group started'
```

A leader whose task fails three times in ten minutes relinquishes the lease on its own. A second
escalation of the same task on the same instance within an hour quarantines it (`singleton task
quarantined` in the log).

**Stuck host.** A host with a persistent local failure marks itself `Unhealthy` and is replaced. To
replace one by hand:

```bash
aws autoscaling set-instance-health --instance-id <id> --health-status Unhealthy --no-should-respect-grace-period
```

**Failed refresh.** `aws autoscaling cancel-instance-refresh --auto-scaling-group-name "$ASG"` stops it;
`aws autoscaling rollback-instance-refresh --auto-scaling-group-name "$ASG"` returns to the previous
launch template, which the group keeps until a refresh that `refresh-workers.sh` started succeeds.

**Restore a pair.** Restore the database and the object store together into an isolated environment with
the wrappers in `deploy/operations/recovery/` ([backup, restore, and upgrade](backup-restore-upgrade.md)),
plus the local capture volume while analyses still use it. Before traffic:

```bash
/opt/synapse/synapse-verify-restore --expected-state <manifest>
/opt/synapse/synapse-source-backfill verify-objects
/opt/synapse/synapse-source-backfill -dry-run
```

The first checks the evidence and audit chains against an independently captured manifest. It needs a
database role that reads past row-level security (`BYPASSRLS` or a superuser), which the runtime role is
not. The second reads every object-backed capture back through the API's reader with the runtime role,
tenant by tenant, and exits `2` when any manifest or blob is missing (`missing`) or differs from what the
analysis records (`mismatched`); each item line names the analysis. The third lists the analyses still on
the local backend; it reads no file, so a real pass is what reports a missing capture (`local_missing`).
Start the API and
the control worker before the execution hosts, and start the control worker with
`SYNAPSE_SINGLETON_OWNER` equal to the restored deployment's value.

## Not covered yet

- The canary, abort and rollback sequence above has not been exercised on real AWS, and neither has the
  drill of ADR 0008. The host lifecycle under it was: the instance metadata state during `Pending:Wait`,
  the launch-first refresh, the drain, and the IAM-scoped lifecycle and health calls ran on AWS on
  2026-12-01, and the staging stack with the real worker package, its launch gate, a database outage and
  a refresh rollback ran on 2026-12-02 (see [verified on AWS](deployment.md#verified-on-aws)). The
  rollback was started by hand; an auto rollback that AWS triggers by itself was not observed. The
  stalled-refresh alarm and `refresh-workers.sh`, which now start and fail a refresh, have not run on
  AWS.
- The abort thresholds are not measured; #1559 section 6 records the resource model as open.
- Per-kind queue depth is not exported. The aggregate `synapse_job_queue_*` gauges mix every kind.
