# Deployment

[Documentation home](README.md) · Previous: [Architecture](architecture.md) · Next: [Security model](security.md)

Synapse ships as a set of Go binaries plus a web dashboard. The provided Compose stack is the quickest local-development deployment. It is not the recommended production topology: it publishes development service ports and runs the API sandbox-off.

## Full stack with Docker Compose

The `deploy/docker-compose.full.yml` stack runs everything: PostgreSQL, an S3-compatible object
store, the API server, and the web dashboard. The image also carries Syft and Grype for the opt-in
cross-check; neither is used by a default scan.

The stack requires explicit database credentials and complete runtime, migration, and halt-writer DSNs. There are no defaults for them, and that is the point: a database password committed to a public repository is a password every reader of the repository has. Generate them once. From the repository root:

```bash
umask 077
DB_ADMIN_PASSWORD="$(openssl rand -hex 16)"
DB_APP_PASSWORD="$(openssl rand -hex 16)"
DB_HALT_PASSWORD="$(openssl rand -hex 16)"
BLOB_PASSWORD="$(openssl rand -hex 16)"
cat > deploy/.env.local <<EOF
DB_ADMIN_PASSWORD=$DB_ADMIN_PASSWORD
DB_APP_PASSWORD=$DB_APP_PASSWORD
DB_HALT_PASSWORD=$DB_HALT_PASSWORD
BLOB_PASSWORD=$BLOB_PASSWORD
SYNAPSE_API_TOKEN=$(openssl rand -hex 32)
SYNAPSE_DB_DSN=postgres://synapse_app:$DB_APP_PASSWORD@postgres:5432/synapse?sslmode=disable
SYNAPSE_DB_MIGRATION_DSN=postgres://synapse_admin:$DB_ADMIN_PASSWORD@postgres:5432/synapse?sslmode=disable
SYNAPSE_DB_HALT_WRITER_DSN=postgres://synapse_halt:$DB_HALT_PASSWORD@postgres:5432/synapse?sslmode=disable
EOF

docker compose --env-file deploy/.env.local \
  -f deploy/docker-compose.full.yml up -d --build --wait
```

Then check both surfaces:

```bash
curl localhost:8080/readyz                                  # {"status":"ready",...}
curl -s -o /dev/null -w '%{http_code}\n' localhost:5173/    # 200
```

`--env-file` is intentional: Compose does not infer `deploy/.env.local` merely because the Compose file lives in `deploy/`. Keep the file out of version control; `.gitignore` already covers `.env.local`. Hex passwords are URL-safe; percent-encode reserved characters in any complete DSN you write by hand. PostgreSQL stores its initial credentials in the `pgdata` volume; changing the env file does not rewrite an existing role password. Keep the original credentials, rotate them in PostgreSQL, or reset disposable local state with `down -v`.

The three database roles are not interchangeable. `synapse_admin` owns the schema, runs migrations, and grants the other two roles their table privileges. `synapse_app` is `NOSUPERUSER NOBYPASSRLS` and is the only role the API will serve under: `SYNAPSE_DB_DSN` pointed at a superuser stops startup with `rls: runtime DB role cannot enforce isolation: role is SUPERUSER`, because row level security is silently a no-op for a role that bypasses it. `synapse_halt` is the response halt writer. The API opens a pool as that user whenever `SYNAPSE_DB_DSN` is set, so a stack without `SYNAPSE_DB_HALT_WRITER_DSN` exits with `halt-writer database connect failed`. `postgres-init` creates both login roles from `DB_APP_PASSWORD` and `DB_HALT_PASSWORD`. An env file written before this role existed needs those two lines added; over an existing `pgdata` volume, rerun `postgres-init`, which creates only what is missing.

The two Compose files declare distinct project names, `synapse-dev` for `deploy/docker-compose.yml` and `synapse-full` for `deploy/docker-compose.full.yml`. Without them Compose derives the project name from the `deploy/` directory, both stacks share the volume `deploy_pgdata`, and the second one to run inherits the first one's superuser and fails with `password authentication failed`. Each stack now owns `synapse-dev_pgdata` or `synapse-full_pgdata`, so they can be started and stopped independently. They still both publish 5432, so run one at a time.

Treat this profile as local development only. Its ports bind beyond loopback by default, the API holds the object store's root credentials, and `SYNAPSE_SANDBOX_ENABLED=false` means source-acquisition and tool processes lack Synapse's required production containment. Restrict it with host firewall rules and use only trusted fixture targets. A production deployment must enable the fail-closed Linux sandbox, keep data services private, terminate TLS, and follow the checklist below.

| Service | Port | Purpose |
| --- | --- | --- |
| `synapse-api` | 8080 | HTTP API |
| `web` | 5173 | Web dashboard |
| `postgres` | 5432 | Database |
| `s3` | 9000 | S3-compatible object store (versitygw, POSIX backend) |

Init containers (`postgres-init`, `project-source-artifacts-init`) prepare the database and the
source-artifact volume before the API starts. The API creates the evidence bucket itself on startup.

The object store is [versitygw](https://github.com/versity/versitygw) with its POSIX backend, pinned by
digest. It replaced `minio/minio` and `minio/mc`, whose images were archived upstream and no longer pull.
Synapse still reaches it through the minio-go S3 client, so production keeps pointing
`SYNAPSE_BLOB_ENDPOINT` at AWS S3 or any other S3-compatible service. An existing `miniodata` volume is not
readable by versitygw and is no longer mounted; remove it with `docker volume rm` once you no longer need
its objects, and run `up` with `--remove-orphans` to drop the old `minio` container.

`web` serves the built dashboard from nginx (`deploy/Dockerfile.web` target `compose`) and reverse-proxies `/api`, `/healthz`, and `/readyz` to `synapse-api`, which is the routing a Kubernetes ingress performs in production. Editing `web/` therefore does not hot-reload here; run `make dev` for that.

## Beyond a single API

The Compose stack is the smallest useful deployment. Three components run separately in a real
installation:

**`synapse-worker`** is required for durable recon, scheduled vulnerability-intelligence work, CSPM runs,
and fleet dispatch. It is lease-based, so enable `SYNAPSE_LEADER_ENABLED` and run it alongside the API
rather than inside it.

**Fleet agents** run on the hosts being defended, not on the control plane. `synapse-agent` needs Linux
with eBPF for runtime detections; `synapse-cluster-agent` runs in-cluster or with a kubeconfig. Both enroll
with a one-time token and then authenticate with a client certificate. See
[Fleet and runtime defense](fleet-blue-team.md) and
[Fleet agent packaging](fleet-agent-packaging.md).

**Sandboxed helpers** (`synapse-callgraph`, `synapse-ast`, `synapse-cspm`, `synapse-dast-helper`) are
executed by the server as pinned binaries. They need to be present on the host or image, and in production
should be referenced by absolute path with hashes pinned in `SYNAPSE_TOOL_HASHES`.

The stack reads its settings from environment variables with dev defaults. Change them for
anything but local development. Put real values in a `.env` file next to the Compose file, or
export them in your shell.

## Image targets

`deploy/Dockerfile` has four buildable targets. `build` and `ast-build` are internal compile stages
and are not meant to be built directly.

- **control**: the control-plane image, published as `synapse-control`. Debian trixie with tini and
  CA certificates, `synapse-api`, `synapse-worker` (for its `control` role), `synapse-migrate`, and the
  trusted operator utilities that run against the same database: the assessment, snapshot,
  comparison, finding-lineage, identity and source backfills, the rollout gate, the integrity check
  and `synapse-verify-restore`. It carries no egress broker, sandbox helper, conformance check,
  bubblewrap, git or scanner, because no control process runs a tool. The Helm chart runs the API,
  the control worker and the migration Job from it once `controlImage.digest` is set.
  `deploy/control_image_test.go` fails when the target copies a binary outside that allowlist.
- **production**: the all-in-one runtime. Debian trixie with bubblewrap, tini, git, every server-side
  binary, and pinned Syft and Grype. The in-cluster execution worker (`execution.mode=inClusterBroker`)
  runs from it, and so does every chart workload while `controlImage` is unset. It stays the last
  stage, so a build without `--target` produces it.
- **api**: a distroless image carrying `synapse-api`, `synapse-cli`, `synapse-dast-helper`, Syft, and
  Grype. Smallest and most locked-down; it has no shell and no bubblewrap, so sandboxed execution
  fails closed there.
- **full**: the local-development image `deploy/docker-compose.full.yml` builds. Debian bookworm with
  a JDK 17, Maven, and a Gradle distribution on top of the API and CLI binaries, so
  `synapse-cli scan --mode full` can resolve JVM dependency trees from source. See
  [Analysis helpers in the `full` image](#analysis-helpers-in-the-full-image) for the AST, Helm and
  Kustomize helpers it ships.

```bash
docker build -t synapse-api:latest --target api -f deploy/Dockerfile .
docker build -t synapse:full --target full -f deploy/Dockerfile .
docker build -t synapse-control:local --target control -f deploy/Dockerfile .
docker build -t synapse:production --target production -f deploy/Dockerfile .
```

The build is cgo-free, so the distroless image works with a pure-Go SQLite driver and no
system libraries. The one exception is `synapse-ast`, which is tree-sitter-linked and is therefore
compiled in a separate Debian stage against glibc for the `production` image.

### The `full` image is large

`full` measures roughly 940 MB against roughly 320 MB for `api`. The JVM toolchain is the
difference, and it is load-bearing: JVM software composition analysis shells out to `mvn` and
`gradle` to resolve transitive dependency trees, so removing the toolchain removes that capability.
When you do not need JVM-from-source SCA, build `--target api` and get the same HTTP server in a
third of the size.

That toolchain layer caches independently of your Go code. In the `full` stage the
`RUN apt-get install ... && curl gradle` line is the first instruction after
`FROM debian:bookworm-slim`, and the compiled binaries arrive afterwards through
`COPY --from=build`. BuildKit keys that `RUN` on the base image and the command text alone, so a
change under `cmd/` or `internal/` rebuilds only the Go compile stage. A measured rebuild after
editing `cmd/synapse-api/main.go`:

```
#16 [build 6/6] RUN CGO_ENABLED=0 go build ...          DONE 70.5s
#17 [full 2/7]  RUN apt-get update && apt-get install   CACHED
```

Keep it that way. Moving `COPY --from=build` above the toolchain `RUN`, or inserting an `ARG` or a
`COPY` of repository content before it, would put every JVM install back on the critical path of
every rebuild.

Only the first build pays for the toolchain, about a minute of apt plus the Gradle download from
`services.gradle.org`. If your Docker daemon has restricted egress, that download fails with
`curl` exit 35 and the layer never caches; `docker build --network=host` runs the build in the
daemon's network namespace and gets past it.

### Analysis helpers in the `full` image

The `full` image carries the three helpers the code-quality and IaC engines shell out to, so a scan
inside it needs no host-mounted binaries:

| Helper | Path | Version | Used for |
|---|---|---|---|
| `synapse-ast` | `/usr/local/bin/synapse-ast` (`SYNAPSE_AST_BIN`) | built from this repository | complexity and AST-based quality rules for Java, JavaScript and Python |
| `helm` | `/usr/local/bin/helm` | v4.3.3 | rendering Helm charts before the Kubernetes rules run |
| `kustomize` | `/usr/local/bin/kustomize` | v5.8.3 | rendering Kustomize overlays before the Kubernetes rules run |

`synapse-ast` is cgo-linked, so the `full` image builds it in its own bookworm stage
(`ast-build-full`) against the glibc it runs on. The `production` image keeps its separate trixie
build. Helm and Kustomize come from the `iac-render` stage, which downloads the release archives for
the stage's own architecture and checks each against its published SHA-256 before unpacking it. A
mismatch fails the build. `deploy/iac-render-arch.sh` reads that architecture from the stage
(`dpkg --print-architecture`), which runs on the same target platform as the `full` image, so a
builder that supplies no `TARGETARCH` still gets binaries for the CPU the image runs on. When
`TARGETARCH` is set it must match, and any architecture other than amd64 or arm64 fails the build
because no checksum is pinned for it. `deploy/full_image_test.go` fails when a helper is missing,
unpinned, unverified or built for a different Debian release, and runs the architecture selection for
an absent, matching and mismatching `TARGETARCH`.

Which engine uses the helpers depends on how the scan runs:

- **`synapse-cli` inside the image** runs as the `synapse` user and executes the helpers directly,
  the trusted-local posture it also uses for Maven and Gradle. Run `synapse-cli doctor <path>` in the
  container to see each helper's resolved path, and whether it runs, before scanning.
- **The API server in the full Compose stack** runs with `SYNAPSE_SANDBOX_ENABLED=false`. Rendering a
  chart or overlay executes untrusted templates, so the API leaves Helm and Kustomize rendering off
  without a sandbox runner, even though the binaries are present. A chart is reported as not
  rendered with the reason "helm rendering is not enabled for this scan", and an overlay falls back
  to the raw manifests with "kustomization rendering is not enabled for this scan". Findings for the
  inputs that were scanned are kept. The API's code-quality engine reports behavioral hotspots (AST
  complexity and Git history) unavailable with the reason `confined_tool_runner_unavailable`. Python
  taint analysis is on by default and this stack enables the judgment lifecycle, so the API runs
  `synapse-ast` unsandboxed here for every scan, and also for JavaScript or Java taint and Python or
  JavaScript tier-2 reachability when those are enabled. It logs a warning saying so; the helper
  parses target source and never executes it. Set `SYNAPSE_PYTAINT_ENABLED=false` to keep it off. A host
  with bubblewrap and the sandbox enabled renders charts and overlays confined, with egress denied.
  `GET /api/v1/capabilities` lists the helpers as `synapse_ast`, `helm` and `kustomize`. In this stack the
  two renderers report `enabled: false`, although the CLI in the same image can use them. See
  [Reading the enabled set back](configuration.md#reading-the-enabled-set-back).

## Execution modes: one product, three placements

Synapse ships one artifact set. The Helm value `execution.mode` selects where the untrusted-tool execution
tier runs. The security model is identical everywhere: the API signs per-run egress grants, the worker
executes capless, and a root-owned broker enforces per-run kernel egress.

| `execution.mode` | What runs | What works | Where it fits |
| --- | --- | --- | --- |
| `controlPlaneOnly` (default) | API (in-process) + web + migration. No worker, no broker. Non-production, sandbox off. | The OFFLINE product: SCA, SAST, secrets, IaC, SBOM import, code quality, connectors management, CI push, fleet host-CVE. | Any node, including standard managed EKS/GKE and `kind`. The portable, boots-anywhere posture and the local smoke target. |
| `externalNative` | Production control plane on k8s (API `dispatch-only` + web + migration). Execution tier (`synapse-worker` + root `synapse-egress-broker`) runs on NATIVE EC2/VM hosts. | Everything, including DAST, live recon, CSPM, and remote git-clone / image-pull, executed on the native tier under kernel-enforced egress. | The recommended production topology (ADR 0008). Requires `api.grantAuthority.enabled=true`. |
| `inClusterBroker` | Everything in `externalNative` plus the worker and a privileged `synapse-egress-broker` DaemonSet IN-cluster, on tainted/labelled execution nodes. | Same as `externalNative`, entirely in k8s. | Self-managed clusters or Karpenter/EC2NodeClass custom AMIs whose nodes permit unprivileged user namespaces. Opt-in; a chart guard requires the broker to be enabled and node-pinned. |

The dividing line is the node, not the chart. **Standard managed EKS/GKE nodes deny the nested unprivileged
user namespaces bubblewrap needs**, so they cannot run the sandboxed execution tier in a Pod. On those, use
`externalNative` with native EC2 workers; the offline `controlPlaneOnly` product still runs in-cluster. Only
`inClusterBroker` on a demonstrably capable node pool runs the full product inside k8s. The egress broker is
the ONE privileged component (NET_ADMIN + SYS_ADMIN); the worker and API stay capless.

Single host (one EC2/VM): the offline product runs from `deploy/docker-compose.full.yml` (sandbox off, dev).
The full product on one box runs the three native roles co-located, `synapse-api` (dispatch-only),
`synapse-worker`, and root `synapse-egress-broker`, keeping the same privilege split; the API never holds
NET_ADMIN/SYS_ADMIN.

### The runtime database role must be non-superuser

Synapse enforces tenant isolation with PostgreSQL Row Level Security and **refuses to serve if its runtime DB
role is a SUPERUSER** (superusers bypass RLS). `synapse-api`, `synapse-worker` and `synapse-mcp` each run this
check at startup and also refuse a `BYPASSRLS` role. Run migrations with an owner role and serve with a distinct
`NOSUPERUSER NOBYPASSRLS` runtime role. The bundled `deploy/docker-compose*.yml` and `deploy/kind/deps.yaml`
create such a role; a managed database must be configured the same way (the runtime DSN's role is not the
database owner and is not a superuser).

The migration role needs two grants beyond owning the schema, because after applying the schema it hardens the
runtime role: it runs `ALTER ROLE <runtime> NOINHERIT`, revokes `CREATE`, and grants the table and sequence
privileges. PostgreSQL 16 permits a non-superuser to alter another role only when it holds **both `CREATEROLE`
and `ADMIN OPTION` on that role**, and creating both roles as the superuser leaves admin with the superuser, not
with the migration role. Grant them once, as the superuser:

```sql
ALTER ROLE synapse_migration CREATEROLE;
GRANT synapse_runtime TO synapse_migration WITH ADMIN OPTION;
-- The halt writer, which the API always uses for the kill switch:
GRANT synapse_halt_writer TO synapse_migration WITH ADMIN OPTION;
```

Without them the migration Job applies every migration and *then* exits with
`permission denied to alter role (SQLSTATE 42501)`, which looks like a schema failure and is not one. The
migrator names these grants in that error.

### Local Kubernetes smoke (kind)

`make kind-smoke` (or `deploy/kind/kind-smoke.sh`) installs `execution.mode=controlPlaneOnly` into a local
`kind` cluster with in-cluster Postgres + versitygw (S3) and asserts the control plane serves `/readyz`. It proves the
chart deploys and the offline product runs; it does not exercise the sandbox/egress tier, which needs a
capable node. `make helm-render-test` validates the chart renders and lints across all three modes, including
the kind overlay.

The smoke mirrors the production network and TLS posture instead of relaxing it:

- Postgres and S3 run in the `synapse-deps` namespace. The chart installs a namespace-wide default-deny
  NetworkPolicy, and kind's CNI enforces it; with the dependencies in the release namespace the API could not
  reach Postgres, hung in its database connect, and was restarted by its liveness probe before it listened.
  The API reaches them through `networkPolicy.runtimeEgress` (the kind pod CIDR) on 5432 and 443.
- S3 serves TLS on 443, because the schema pins `objectStore.useSSL` to `true` in every mode. The script signs
  its certificate with a throwaway CA, stores the CA in `synapse-database-ca` (unused for the database, whose
  kind DSN is `sslmode=disable`), and `deploy/kind/values-kind.yaml` sets `SSL_CERT_DIR` to that mount.
- The script creates the `synapse-db-halt-writer` Secret for the `synapse_halt` role, which the API connects
  as at startup.

`KIND_CLUSTER` names the cluster (default `synapse-local`) and `KIND_IMAGE_TAG` the tag of the `synapse` and
`synapse-web` images to load (default `local`). A cluster built by an earlier version of the script keeps
its Postgres and S3 in the release namespace; delete the cluster, or those two Deployments, before rerunning.

## Production EKS control plane and EC2 execution tier

The production reference topology keeps `synapse-api`, web, the control-background worker
(`worker.profile: control`) and the ordered migration Job on Amazon EKS. Run at least two ready API replicas
behind a TLS-terminating ingress. PostgreSQL and S3-compatible evidence
storage are private, externally operated dependencies rather than Helm-managed StatefulSets.

Production untrusted-tool execution does **not** run in an EKS Pod. Set `execution.mode=externalNative`
(the API becomes `dispatch-only`, and the only worker that renders in-cluster is a data-only one, `control` in
the final topology)
and run native non-root
`synapse-worker` + root `synapse-egress-broker` services in dedicated private EC2 worker subnets. [ADR 0008](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0008-native-ec2-execution-tier.md)
supersedes only ADR 0005's worker-placement decision; ADR 0005 still governs the control plane and migration
order. Both carry a 2026-11-29 amendment for the control and execution split, and the move itself follows
[topology cutover](topology-cutover.md).

Set `SYNAPSE_DB_AUTO_MIGRATE=false`. The Helm pre-install/pre-upgrade migration Job uses the owner identity
and must complete before API rollout. Back up PostgreSQL and the evidence object store as a quiesced pair and
use forward-only schema migration as specified by [ADR 0007](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0007-paired-backup-and-forward-only-upgrades.md).

## Kubernetes control plane

The chart is at [`deploy/helm/synapse`](https://github.com/KKloudTarus/synapse-ce/blob/main/deploy/helm/synapse/README.md).
It renders two or more APIs, web, and a migration hook while referring only to pre-existing Secrets. Production
values must keep the execution worker off the cluster, use digest-qualified images, set
`SYNAPSE_SANDBOX_ENABLED=true` as a fail-closed configuration invariant, and expose neither metrics nor the
machine grant listener through browser Ingress. In `externalNative` the chart renders a worker Deployment only for
a data-only profile (`control`), which is the control-background tier; see
[control image and role cutover](#control-image-and-role-cutover).

The grant authority is a separate machine-only API listener behind a private TLS-terminating NLB. Configure its
dedicated frontend security group, dedicated NLB subnets and fixed private addresses, ACM certificate, and
`networkPolicySourceCIDRs`. The frontend security group accepts only the native-worker security group. The pod
NetworkPolicy accepts only the dedicated NLB-subnet CIDRs on the authority backend port. Put the certificate
hostname in private Route 53 and never reuse the browser API token for this listener.

### `/var/lib/synapse` must be shared storage

Three paths in the control-plane image live under `/var/lib/synapse`: `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR`
(the source the Code view shows for an analysis), `SYNAPSE_PROJECT_UPLOAD_DIR` (archives uploaded for a scan),
and `SYNAPSE_ENGAGEMENT_SOURCE_DIR`. The schema requires at least two API replicas, so on a per-pod `emptyDir`
each replica holds only what it produced. The Code view then answers
`source artifact is missing from this server's storage` for every request the load balancer sends to a replica
that did not run the analysis, and a restart discards the lot.

Bind a `ReadWriteMany` claim (EFS on EKS, Filestore on GKE, Azure Files) so every replica reads the same
captures:

```yaml
api:
  persistence:
    enabled: true
    storageClass: efs-sc
    accessModes: [ReadWriteMany]
    size: 50Gi
    # or: existingClaim: synapse-data
```

The render refuses several replicas on pod-local storage rather than serving a console whose captured source
appears and disappears. An install that does not read captured source can say so with
`api.persistence.acknowledgeEphemeral=true`, which keeps the `emptyDir`.

#### Uploaded Project archives and workers on other hosts

An uploaded Project archive is written to the API's `SYNAPSE_PROJECT_UPLOAD_DIR`, and only its path reaches the
worker that analyses it. With `SYNAPSE_BLOB_ENDPOINT` set, the API also copies the archive to the object store,
keyed by tenant and Project. A worker that cannot find the path on its own disk then fetches the copy for the
job's tenant into its own `SYNAPSE_PROJECT_UPLOAD_DIR`, analyses it, and deletes it. Set the same endpoint and
bucket on the API and the workers. Deleting the Project deletes the local archive and the copy.

Without `SYNAPSE_BLOB_ENDPOINT`, mount `SYNAPSE_PROJECT_UPLOAD_DIR` from shared storage on the API and on every
worker. A worker that lacks the archive fails the analysis with an error naming both settings. Archives
uploaded before the API had an object store have no copy: upload them again, or keep the directory shared.

Run static validation before installation:

```bash
helm lint --strict deploy/helm/synapse -f deploy/helm/synapse/tests/production-values.yaml
helm template synapse deploy/helm/synapse -f deploy/helm/synapse/tests/production-values.yaml --kube-version 1.29.0
(cd deploy/helm/synapse && sh testdata/render_test.sh)
```

## Control image and role cutover

The final topology (#1559 section 6) has two artifact families. The control image runs on Kubernetes: the
dispatch-only API, the control-background worker (`SYNAPSE_WORKER_PROFILE=control`) and the one-shot
migration Job. The native worker package runs the execution tier on EC2: `synapse-worker` with the
`execution` profile, the egress broker, the sandbox check and the pinned tools.

What the chart renders for each role:

| Workload | Image | Database credentials | Signing keys | Readiness | NetworkPolicy |
| --- | --- | --- | --- | --- | --- |
| API | `controlImage` (else `image`) | runtime, halt writer | evidence seed; fleet signer with fleet on; response-command key with live response; egress-grant seed with the grant authority | `/readyz` | ingress controller on 8080, grant-authority NLB subnets, monitoring namespace; egress to DNS, PostgreSQL, object store, OIDC |
| Control worker | `controlImage` (else `image`) | runtime | evidence seed; fleet signer and response-command key under `singletonOwner: control` with live response | startupProbe on the ready file it writes once composed | no ingress except optional metrics; the API's egress plus `networkPolicy.controlWorkerEgress` on 443 and 587, never `allowInternetEgress` |
| Migration Job | `controlImage` (else `image`) | runtime, owner (DDL), halt writer | none | Job completion | egress to DNS and PostgreSQL only, once the policies exist (see below) |
| In-cluster execution worker (`inClusterBroker`) | `image` | runtime | evidence seed | startupProbe on the launch-gate ready file | the runtime egress, plus 80 and 443 anywhere with `allowInternetEgress` |

NetworkPolicies are ordinary release resources and the migration Job is a hook, so the Job's policy
applies from the second release on. On a first install the Job runs before any policy exists, and on the
first upgrade to this chart it runs under the previous release's broader runtime policy. Create a
namespace-wide default-deny policy before the first `helm install` if the owner credential must never
run with open egress.

Only the migration Job receives the owner DSN (`existingSecrets.database.migration`). It runs as a
`pre-install,pre-upgrade` hook, so Helm changes no Deployment before the schema is migrated, which keeps the
migrate-first order. The Job's environment is limited to what `synapse-migrate` reads: the runtime DSN (to grant
the runtime role), the owner DSN, the halt-writer DSN (to check the three roles
apart and grant the halt writer, which the API's kill switch uses with live response off too), and `migration.extraEnv`. The chart-wide `extraEnv` does not reach it. Migrations
stay append-only and backward-compatible; see [migration rollout](#migration-rollout).

Each role has its own replicas, resources and connection budget. `api.database.maxConns` and
`worker.database.maxConns` set `SYNAPSE_DB_MAX_CONNS` per pod; `0` keeps the binary default of 32. PostgreSQL
must admit `api.replicaCount x api.database.maxConns + 2 x api.replicaCount` (the halt-writer pool) `+
worker.replicaCount x worker.database.maxConns` plus every native host's pool. `values-production.yaml` starts at
64 connections for the control plane (2 x 20 + 2 x 2 + 2 x 10); these are starting budgets, not measured ones.

`values.yaml` keeps the defaults an existing install was rendered with. `deploy/helm/synapse/values-production.yaml`
states the final topology as an overlay: `execution.mode=externalNative`, `controlImage`, two API and two control
worker replicas with their budgets, and `singletonOwner: control`. Apply it before the site values file.

### Cutover order

[Topology cutover](topology-cutover.md) is the runbook: preconditions, the canary order, the operator
commands, the signals to watch, abort thresholds, the rollback floor and recovery. In short: upgrade the
release with current values (the migration Job runs first), roll the native package with the `all` role,
switch the control workloads to `controlImage`, move the native hosts to `execution`, canary one control
worker under `singletonOwner: legacy`, then apply `values-production.yaml` to move the owner to `control`.
Rollback runs backwards and never enables the legacy and control owners together.

### Native package role on install and upgrade

Older worker packages disable all three units during an upgrade. Their removal hook runs before
the new package can recover the previous choices. For the first upgrade from an affected version,
plan downtime and run the following command as root from the new checkout. Supply the verified
local DEB or RPM file.

Before running it, plan for configuration prompts. Both `/etc/synapse-worker/bootstrap.env` and
`/etc/synapse-worker/worker.env` are packaged as `config|noreplace` conffiles. On Debian, dpkg can
prompt for either or both when the local file was edited and the packaged default also changed; in
the observed transition `bootstrap.env` prompted first. Observed results:

| Local configuration and stdin | Result |
| --- | --- |
| Unedited files, stdin at EOF | Configured with the incoming defaults and no prompts. |
| Both files edited, explicit keep-local answers at both prompts | Configured; both edits remain and the incoming defaults are saved as `.dpkg-dist` files. |
| Both files edited, stdin at EOF | Exits 1 at the first prompt (`bootstrap.env`); package status is `install ok unpacked`, both edits remain, and the incoming defaults are left as `.dpkg-new` files. |

Run the transition attended from an interactive root shell so each prompt can be answered. For
automation, use a separately tested, explicit configuration policy that preserves local edits; do
not rely on closed stdin or EOF, and do not silently overwrite local edits. The script itself has
no conffile option: a policy that keeps local files unattended (such as Debian's `--force-confold`)
must be arranged and tested separately. Keep-local leaves the incoming defaults in `.dpkg-dist` for
merging; accepting the packaged version replaces the local file, so copy any needed local settings
first.

Then invoke the transition once and record its exit status:

```sh
sh packaging/scripts/upgrade-worker-package.sh /path/to/verified/synapse-worker.deb
upgrade_status=$?
printf 'upgrade-worker-package exit status: %s\n' "$upgrade_status"
```

The command records which units are enabled before invoking the package manager, restores lost
enablement, and exits with the package manager's status, or 1 when restoring enablement fails. It
passes no conffile flags to `dpkg` and leaves configuration choices to dpkg and the operator.
Inspect the printed exit status. If it is nonzero, investigate and resolve the failure before
starting services, even if the package appears installed (for example, restoring enablement failed
or the old version is still installed).

On Debian, check the installed package status as well:

```sh
dpkg-query -W -f='${Status}\n' synapse-worker
```

For a Debian package, `install ok installed` means the package is unpacked and configured,
including its configuration file choices. `install ok unpacked` means dpkg unpacked the files but
did not finish configuring them; the transaction is incomplete and services must not be started.
Complete Debian configuration under your approved procedure, then repeat the `dpkg-query` check
until it reports `install ok installed`. The script restores unit enablement even when the package
manager fails (the outgoing removal hook may already have run), so recovered enablement does not
prove configuration finished. Use the normal package manager for clean installs and later upgrades.
The prompt and package-status details above are Debian's; on RPM, check the script exit status and
inspect `/etc/synapse-worker` before starting services.

Before starting services, review retained settings against the incoming defaults. List
`/etc/synapse-worker` and diff each retained file against its `.dpkg-dist` (kept local) or
`.dpkg-new` (unfinished unpack) copy, and against the incoming checkout's
`packaging/worker-bootstrap.env.example` and `packaging/worker.env.example`. The native package
is the execution artifact: its `worker.env` ships `SYNAPSE_WORKER_PROFILE=execution` and
`SYNAPSE_SINGLETON_OWNER=control`, so a new host claims only tool-running kinds. An upgrade from a
release that shipped `all` can keep `all` (edited file) or move to `execution` (unedited file).
Make the role explicit before the upgrade instead of relying on either:

- Set `SYNAPSE_WORKER_PROFILE` in `bootstrap.env` (`worker_profile` in the staging Terraform).
  The runtime renderer writes the role and its matching owner into
  `/etc/synapse-worker/runtime.env`, which is read after `worker.env` and wins at boot, so the
  package default and the kept file stop mattering. `all` is the legacy single-tier role for a
  staging stack that runs no control worker; the staging variable accepts it and nothing else
  besides `execution`.
- Set `SYNAPSE_PROJECT_SOURCE_STORE` in `bootstrap.env` too (`worker_project_source_store` in the
  staging Terraform). The renderer accepts `object` or the legacy `local` and writes it into
  `runtime.env`; empty leaves it to `worker.env`. The worker secret refuses the role, owner, and
  source store keys.
- Review `SYNAPSE_WORKER_PROFILE`, `SYNAPSE_SINGLETON_OWNER`, and `SYNAPSE_PROJECT_SOURCE_STORE`
  in the retained `worker.env` and in any `bootstrap.env` override. Empty values in
  `bootstrap.env` leave those settings to `worker.env`.
- When an upgrade keeps an edited `worker.env`, merge the role lines from the new `worker.env.example` with the
  launch gate lines listed under [worker launch gate](#worker-launch-gate), or leave the role to `bootstrap.env`. Never run a control worker beside `all` workers with different
owners; [background ownership](background-ownership.md) has the lease rules.

Check enablement and running state independently, since neither implies the other and the script
restores enablement without starting units:

```sh
systemctl is-enabled synapse-worker.service synapse-egress-broker.service synapse-asg-lifecycle.service
systemctl is-active synapse-worker.service synapse-egress-broker.service synapse-asg-lifecycle.service
```

For a Debian package, start the services you need only after `dpkg-query` reports
`install ok installed` and the configuration review is complete. On RPM, start them only after the
script exited 0 and you have inspected the package and `/etc/synapse-worker`.

The chart refuses the render when `singletonOwner=control` has no control worker or a mode other than
`externalNative` (one release renders one worker, so `inClusterBroker` would lose either the control worker
or every tool-running worker), when `extraEnv` names `SYNAPSE_DB_MIGRATION_DSN`, when a data-only worker is placed
outside the API's governed region, and when `controlImage.digest` is malformed.

## Native worker image and rollout

`deploy/aws/staging` defines dedicated private worker subnets, an EC2 Image Builder recipe, encrypted Launch
Template, SSM-only instance role, and an Auto Scaling Group with rolling replacement and automatic rollback.
Supply governed values through ignored operator inputs: a pinned AL2023 parent image ARN, versioned RPM object
key and SHA-256 digest, worker runtime-secret ARN, private authority DNS/certificate inputs, and desired capacity.
Do not put secret payloads, AWS credentials, machine tokens, or private signing seeds in Terraform inputs or
state.

The AMI build checks the RPM digest, verifies the private CA digest before installing the certificate,
and validates the systemd units. It then runs `/opt/synapse/synapse-sandbox-check -mode=full -strict`
as the `synapse-worker` service identity with delegated cgroup v2 and an empty capability set. Do not
route claims to an image that fails this check. The worker service has no sudo or capabilities; only the separate
root broker has the narrowly bounded namespace/firewall capabilities required by its typed protocol.

`packaging/scripts/build-worker-package.sh` checks the requested native Linux Go target,
`nfpm` and the required tool files before it clears `dist/worker` or starts building.

Before a rollout:

1. Run `bash packaging/tests/static.sh`, Terraform formatting/validation/static checks, and inspect a saved plan.

   The packaging preflight runs temporary service and package stubs. If your default temporary
   directory is on a `noexec` mount, create a private test directory on a writable filesystem that
   permits execution. This example uses your home directory when it meets that requirement:

   ```bash
   (
       worker_test_tmp=$(mktemp -d "$HOME/synapse-worker-test.XXXXXXXX") || exit 1
       trap 'rmdir -- "$worker_test_tmp"' EXIT
       TMPDIR="$worker_test_tmp" bash packaging/tests/static.sh
   )
   ```

   `TMPDIR` applies only to the preflight command. The exit trap removes the test directory, and
   you can keep the existing mount settings.

2. Build the AMI and record the parent AMI, resulting AMI, kernel, release, worker RPM, helper/tool, seccomp, and
   grant-public-key digests.
3. Start one disposable instance, use SSM to inspect `systemctl status` and the strict conformance result, and
   verify the broker replay journal is root-owned mode `0600` on a root-owned state directory.
4. Prove worker-to-private-NLB TLS using the certificate hostname, and prove other VPC identities cannot connect.
5. Prove the authority Pod observes only dedicated NLB-subnet sources and that browser Ingress has no authority
   route.
6. After the apply, start the instance refresh with
   `deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh`; the apply alone replaces no host.
   Verify the replacement leaves `Pending:Wait` only after its launch gate passed, the old instance then
   drains before it terminates, a terminated worker cannot finalize through its stale fence, its entire
   tool process tree is gone, and the group never drops below its desired capacity. If a replacement
   never passes, the stalled-refresh alarm fails the refresh and automatic rollback returns the group to
   the previous launch template version and AMI.
   [Host lifecycle](#native-host-lifecycle-launch-refresh-and-termination) has the timings.

Use SSM Session Manager and `journalctl -u synapse-worker -u synapse-egress-broker`; do not add SSH ingress or a
key pair. Broker startup recovers stale namespace state before listening. Failed setup consumes its signed grant,
and replay after worker or broker restart is refused.

## Worker launch gate

A worker whose profile claims tool-running kinds (`execution` and `all`) runs a launch gate after
composition and before its first claim (#1559 section 5). Data-only profiles, `control` included, skip
it: they have no sandbox, broker or tools. The gate runs four checks and logs one `launch gate check`
line per check with its name, status and reason:

| Check | Passes when |
| --- | --- |
| `units` | Every unit in `SYNAPSE_WORKER_LAUNCH_UNITS` reports `ActiveState=active` through `systemctl show`, called with an argv array. An empty list is a `skip` on Kubernetes, which has no units; the broker check covers the DaemonSet. A production worker running as a systemd service fails the check when the list is empty. The gate decides that from facts the service environment cannot set: `/run/systemd/system` exists and the process's cgroup v2 path runs through a `.service` unit. It runs `/usr/bin/systemctl`, or `/bin/systemctl` when that is missing, never a PATH lookup. |
| `broker` | The egress broker answers a probe. The broker loads its grant replay journal before it is constructed, and it answers no request, the probe included, until it has recovered stale namespace state and probed enforcement. A probe answer therefore proves replay recovery finished. |
| `dependencies` | Every binary an enabled engine runs exists and matches its `SYNAPSE_TOOL_HASHES` pin when one exists. The gate takes each path from the same setting the worker hands the engine and resolves a bare name on PATH as the sandbox runner does, so it hashes the file the worker will execute: `SYNAPSE_SANDBOX_CHECK_BIN`; `synapse-ast` (`SYNAPSE_AST_BIN`, or the sidecar next to the worker), which code-quality complexity runs on every execution worker; `SYNAPSE_SYFT_BIN` when `SYNAPSE_SBOM_PRODUCER=syft`; `SYNAPSE_GRYPE_BIN` when `SYNAPSE_DETECTION_SOURCES` selects `grype`; `SYNAPSE_MVN_BIN`, `SYNAPSE_GRADLE_BIN` and `SYNAPSE_NPM_BIN` when their resolvers are enabled; the CSPM helper when `SYNAPSE_CSPM_ENABLED=true` (which also requires a pin); and each extra tool in `SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS`. A disabled engine adds nothing. The worker never runs the DAST helper or the taint call-graph builder, so neither is checked. In production with a non-empty pin set, the conformance helper must be pinned. |
| `sandbox` | `synapse-sandbox-check -mode=full -strict` reports exactly the full suite: strict, cgroup limits enforced, and every check of the suite ran once and passed. The gate never runs a helper that failed its own dependency check. |

The gate tests the sandbox in a separate process, so the worker also checks its own sandbox runners. At
startup it retries until they can apply the memory and PID limits, for up to 60 seconds in `enforce` mode
and 5 seconds in `report` mode. A runner that still has no limits refuses every tool, so the worker logs
`worker sandbox has no resource limits` with the reason and does not claim the job kinds that need it: in
`enforce` mode, or when no other kind is left, it stops with status 3, and otherwise those jobs stay
queued for another worker. Limits that become available later are used only after a restart. A scan or
recon run that no worker claims within its timeout plus five minutes
is marked failed. None of this applies to scans in development without a sandbox, or when both limits are
set to `0`.

In `enforce` mode a failed check stops the worker with status 3 before it claims anything, so the host
never enters service. The systemd unit restarts it within a bounded start limit, and a host whose worker
never passes is marked unhealthy for replacement (see
[bounded restarts](#worker-bounded-restarts-and-host-health)). `SYNAPSE_WORKER_LAUNCH_GATE` selects the mode. Production
always enforces, and `report` is a startup error there, as is any value other than `enforce` or
`report`. Development defaults to `report`, which logs the failures and claims anyway.

The native package's `/etc/synapse-worker/worker.env` declares the three units the worker unit requires and
the recon tools (`subfinder`, `httpx`, `naabu`), which have no enable switch and run by bare name.
`packaging/tests/static.sh` keeps those lists in step with the unit and the build script. The package
build writes a SHA-256 pin for every binary it installs under `/opt/synapse` to
`/usr/share/synapse/worker-tool-hashes`, and the runtime renderer merges those pins into
`SYNAPSE_TOOL_HASHES`; it refuses a secret that contradicts a packaged digest.

Helm execution workers get the same dependency check: the gate hashes the engine binaries the image
configures (`/opt/synapse/synapse-ast` always, and syft or grype when selected). The chart sets no
`SYNAPSE_TOOL_HASHES`, so on Helm the check proves presence and the helper pin rule does not apply; set
`SYNAPSE_TOOL_HASHES` in the worker environment to have the gate and the sandbox refuse a changed
binary. The recon tools are not in the image, so Helm does not declare them. The package installs `worker.env` as a config file that an upgrade
keeps, so on an upgraded host merge the `SYNAPSE_WORKER_LAUNCH_UNITS`, `SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS` and
`SYNAPSE_SANDBOX_CHECK_BIN` lines from the new `worker.env.example` into it; until then the unit check fails and the worker does not
claim. Merge the `SYNAPSE_WORKER_PROFILE` and `SYNAPSE_SINGLETON_OWNER` lines in the same pass, or set the role in
`bootstrap.env` ([native package role](#native-package-role-on-install-and-upgrade)). The worker has no readiness endpoint, so the journal is where the
result is read: `journalctl -u synapse-worker | grep 'launch gate'`.

On Helm the worker's startupProbe tests the file the gate writes once every check passed,
`worker.startupProbe.launchReadyFile` (default `/var/lib/synapse/launch-gate.ready`, on the
`synapse-data` emptyDir), passed to the worker as `SYNAPSE_WORKER_LAUNCH_READY_FILE`. The probe runs
`/usr/bin/test -f <file>` and no longer runs the conformance suite itself, so a rollout waits on the
same gate that decides whether the worker claims, and the suite runs once per start. The worker removes
the file at start, before it reaches the database, so a file left by an earlier container of the same
pod cannot pass the probe; `initialDelaySeconds` (default 5) covers the moment before that removal. A
failed check leaves no file, in `report` mode too, and a data-only role writes the file when it skips the
gate. The probe budget, `periodSeconds` x `failureThreshold` (default 1200s), must cover the database wait
(600s), one database attempt (120s), the gate (180s) and 120s for the rest of startup; the chart refuses
less than 1020s. A database outage longer than the wait exits the container with status 75 and the
kubelet restarts it with its CrashLoopBackOff delay, up to 5 minutes, so a pod can rejoin up to 5 minutes
after the database returns. Native hosts set `SYNAPSE_WORKER_LAUNCH_READY_FILE=/run/synapse/launch-ready`
in `worker.env`. `/run/synapse` is the worker unit's `RuntimeDirectory`, so the file goes away whenever
the worker stops, and the Auto Scaling launch hook waits on it (see
[host lifecycle](#native-host-lifecycle-launch-refresh-and-termination)).

## Worker bounded restarts and host health

The native units restart local failures a bounded number of times and then take the host out of the
Auto Scaling group; a shared dependency outage holds claims instead (#1559 section 5, AC14).

| Failure | Worker behaviour | Unit result |
| --- | --- | --- |
| Configuration error or a failed local startup step | exits with status 1 | restarted; counts toward the start limit |
| Launch gate check fails in `enforce` mode | exits with status 3 | restarted; counts toward the start limit |
| Database unreachable, migrations not current, or the RLS role check fails at startup | claims nothing and retries with jittered backoff (1s doubling to 30s, each delay between half and all of the step) for `SYNAPSE_WORKER_DB_WAIT_TIMEOUT` (default and production floor 10 minutes), then exits with status 75 | restarted; starts at least 10 minutes apart never reach the limit |
| Object store unreachable at startup (`SYNAPSE_BLOB_ENDPOINT` set) | the same wait, after the database, then status 75 | the same |
| Egress broker crashes | systemd restarts it | restarted; counts toward its own start limit |
| Sandbox conformance unit fails | the worker never starts | failed at once |

Every database error at startup waits, a bad password or an unparsable DSN included. The DSN, the role and
the password come from the runtime secret that every host renders, so such an error is fleet-wide: a fast
exit would hit every host's start limit together and replace the fleet. The wait logs each attempt; a DSN
parse error is logged as `SYNAPSE_DB_DSN could not be parsed` without its text.

`synapse-worker.service` sets `StartLimitIntervalSec=30min` and `StartLimitBurst=4` in `[Unit]`. A local
failure takes at most one database attempt (2 minutes) plus the wait for sandbox limits (2 minutes) plus
the gate (3 minutes) plus `RestartSec=5s`,
so the fifth start falls inside 30 minutes and systemd refuses it: the unit ends `failed/failed` with
`NRestarts=4`, or fewer when the boot start or a manual start or restart falls inside the same 30
minutes, since the limit counts those starts and `NRestarts` does not. systemd keeps the last run's `Result` (`exit-code`, `signal`), so `Result` alone does not
show the start limit. A database outage spaces starts by at least 10 minutes, so five starts span more
than 30 minutes and the limit is never reached, on any host. `synapse-egress-broker.service` allows 5
starts in 10 minutes. `cmd/synapse-worker/restart_contract_test.go` checks the worker's numbers against
the database wait, the attempt bound and the gate timeout.

The worker, broker and sandbox-check units name `OnFailure=synapse-host-unhealthy@%N.service`. systemd 257
starts it after every failed run, the runs `Restart=on-failure` retries included; systemd 252 on AL2023
starts it once, when the unit enters `failed`. That oneshot runs
`/usr/libexec/synapse/mark-host-unhealthy` as the `synapse-health` system user, which the package
creates, with no capabilities. It reads the failed unit's `ActiveState`, `SubState`, `NRestarts`,
`StartLimitBurst`, `Result`, `ExecMainStatus` and the exit and inactive timestamps through `systemctl show` and reports the host only when
the failure is local and persistent:

- the worker or broker is `failed/failed` after at least one automatic restart, it went inactive at
  least 1s after its last run exited (a start refused `RestartSec=5s` later; a failed stop goes inactive
  at once, and `NRestarts` keeps counting across start-limit windows; a stop during the `RestartSec`
  wait leaves `inactive/dead`), and the worker's last exit was not 75;
- or the sandbox-check unit is `failed/failed`.

A run being retried (`activating/auto-restart`), a stop that failed outside a restart loop, and a shared
outage report nothing. To report, the hook reads the instance id and region from IMDSv2 and runs
`aws autoscaling set-instance-health --health-status Unhealthy --no-should-respect-grace-period`, which
the ASG acts on even though its health check type stays `EC2`. The report runs only when
`/etc/synapse-worker/bootstrap.env` sets `SYNAPSE_HOST_HEALTH_REPORT=asg`; the package default is `off`,
which only logs. The staging Terraform sets `asg` in user data and grants the worker role
`autoscaling:SetInstanceHealth` on the worker group alone. IAM cannot tie the target instance to the
caller, so a process holding the worker role could mark a peer in the same group unhealthy. The same role
reads the runtime secret with the database credentials and the vault key, so that exposure adds
replacement of worker instances to what a stolen role already allows. Read the decision with
`journalctl -u 'synapse-host-unhealthy@*'`.

A configuration error carried by the shared runtime secret fails every host the same way and replaces
them in turn; roll such a change out through an instance refresh, whose auto rollback stops it. A failure
of `synapse-worker-runtime-env.service` (Secrets Manager unreachable) leaves the worker unstarted
without reporting the host, and it does not retry until the next boot.

## Worker shutdown and drain

`synapse-worker` separates stopping claims from stopping runs (#1559 section 5):

1. SIGTERM stops every claim loop at once. The process claims no new job after the signal. The unit sets
   `KillMode=mixed`, so the signal reaches the worker alone. The default `control-group` mode would also
   signal every tool in the delegated cgroup and kill it before any drain.
2. A job in flight keeps its run context, lease heartbeat, and handler limits for up to
   `SYNAPSE_WORKER_DRAIN_TIMEOUT` (`D`, default 60s). A job that finishes in time completes normally.
3. When `D` passes, the worker cancels the run with the cause `drain expired`. The tool runner kills the
   tool's process group. The worker releases the job through its fence without spending a delivery
   attempt, so another worker reruns it. A handler that reports success after the cancellation is not
   completed. Recon audits such a run as `drain_expired` and leaves it non-terminal.
4. Losing the lease at any point cancels the run at once and publishes nothing.
5. The worker waits at most `SYNAPSE_WORKER_CLEANUP_TIMEOUT` (`C`, default 20s) for a cancelled run to
   stop. Every queue transition after a run, such as complete, fail, or release, ends by the stop time
   plus `D + C`.
6. A run that outlives `C` publishes nothing and stops the whole process, even without SIGTERM. Every
   other claim loop drains under the same bounds, the shutdown steps run, and the process exits with
   status 1. The claim recovers through its lease.
7. The shutdown deadline is taken when the stop begins: 85s later, the 90s stop timeout minus a 5s exit
   margin. Steps after the claim loops, such as the agent recon pool, get what is left of it. A watchdog
   armed when the stop begins exits the process with status 1 at the deadline, so a blocked teardown
   step or a stop that no supervisor will kill still ends.
8. When the drain starts, the worker renews each claim at once so its lease ends exactly at the
   shutdown deadline, and every later renewal ends there too. A run that outlives `C` keeps its claim
   until the process exits, so no other worker can run it beside the stuck one. No heartbeat is sent
   after the deadline.

`T_stop` must exceed `D + C` plus the exit margin. `packaging/systemd/synapse-worker.service` sets
`TimeoutStopSec=90s`, the Helm chart sets `worker.terminationGracePeriodSeconds: 90`, and the Jenkins
integration compose file sets `stop_grace_period: 90s`. The worker refuses to start when `D + C` is 85s or
more, the chart schema refuses a grace period below 90, and `cmd/synapse-worker/drain_contract_test.go`
checks the unit and the chart against the defaults. Raise the unit's `TimeoutStopSec` or the chart value
only together with a matching change to the worker's validation.

A rolling update replaces worker pods one at a time. Without spare node capacity a replacement waits for
the old pod to drain and terminate, so a rollout of N workers takes about N x (D + C + T_ready), where
T_ready is the time a new pod needs to pass readiness. At the defaults that is up to 80s plus T_ready per
replica. Set `helm upgrade --timeout` above that total, or the release is marked failed while pods are
still draining.

## Upgrading reachability judgments

A withdrawal records the exact earlier judgment IDs in `withdrawn_ids`. Older binaries reject this
field when reading stored claims. Use a coordinated upgrade for every service that shares the database.

1. Pause scheduled and interactive scans. Drain jobs and traffic. Stop all old readers and writers,
   including any scanner clients that access the database directly.
2. Replace all judgment readers and writers, including API replicas, workers and MCP. Verify that the new readers
   can list existing judgments before reopening traffic. Reload open dashboard tabs before using the results.
3. Resume scans. Check a rescan that loses coverage against the finding panel, OpenVEX and the
   `judgment.verdict` audit entry. The entry identifies each withdrawn judgment.

Before a new claim is written, you can restore the previous binaries. After the first proposal containing
`withdrawn_ids`, use a compatible release or roll forward. Keep the original judgments and audit chain intact.

A scan withdraws only negative judgments already observed by the same prover for a finding in that scan.
A disabled prover and a finding absent from a scan leave earlier judgments unchanged. The API serializes
observations for the same engagement and prover. Overlapping scans take effect in the order that
the prover processes their observations.

## Upgrading with pending correlation work

Keep the previous application version running until `synapse-migrate` succeeds. Migration 0295 installs
triggers that track new detections, assignments and retention deletes. Migration 0296 scans retained
history in primary-key order. Each transaction commits at most 1,000 detections with its checkpoint.
Budget the upgrade against the size of the retained history and check database disk space and WAL growth
during a rehearsal. The backfill can outlast the migration command's two-minute deadline.

The Helm migration Job retries once. If the Job exhausts its retries during backfill, keep the rollout
paused. Run the same migration image with its existing private configuration as a pre-upgrade job.
The following shell loop retries only while the checkpoint advances. It requires a private libpq service
named `synapse_migration` for the schema owner on the same database. It prints no tenant or detection IDs.

```sh
set -eu
previous=
until synapse-migrate; do
    current=$(PGSERVICE=synapse_migration psql -XAtq -v ON_ERROR_STOP=1 -c \
        'SELECT row(tenant_id, engagement_id, signal_id)::text
           FROM public.correlation_pending_backfill_progress WHERE singleton')
    if [ -z "$current" ] || [ "$current" = "$previous" ]; then
        exit 1
    fi
    previous=$current
    sleep 5
done
```

If the checkpoint stops moving, inspect the migration error, database locks and capacity before retrying.
A missing progress table means the backfill has not started or has already finished. Check migration
status and runtime grants before resuming the rollout. Never drop the checkpoint to clear a timeout.

A concurrent delete or assignment can leave a stale marker during backfill. Both reads recheck the
detection and assignment, so stale markers cannot cause duplicate assignments. If markers remain
after the engagement has finished processing, pause writes to that engagement before cleanup. In
`psql` as the schema owner, set the `tenant` and `engagement` variables to the affected IDs. Run the
following transaction until it reports `DELETE 0`, then resume writes. Each transaction removes at
most 1,000 markers and leaves unassigned detections in place.

```sql
BEGIN;
SELECT set_config('app.current_tenant', :'tenant', true);
WITH stale AS (
    SELECT p.tenant_id, p.engagement_id, p.signal_id
    FROM correlation_pending_detections p
    WHERE p.tenant_id = :'tenant' AND p.engagement_id = :'engagement'
      AND (EXISTS (
          SELECT 1 FROM correlation_assignments a
          WHERE (a.tenant_id, a.engagement_id, a.signal_id) =
                (p.tenant_id, p.engagement_id, p.signal_id)
      ) OR NOT EXISTS (
          SELECT 1 FROM detections d
          WHERE (d.tenant_id, d.engagement_id, d.id) =
                (p.tenant_id, p.engagement_id, p.signal_id)
      ))
    ORDER BY p.signal_id
    LIMIT 1000
)
DELETE FROM correlation_pending_detections p USING stale s
WHERE (p.tenant_id, p.engagement_id, p.signal_id) =
      (s.tenant_id, s.engagement_id, s.signal_id);
COMMIT;
```

## Upgrading with pending imported SBOM license jobs

A license-only scan of an imported SBOM is admitted with the digest of the document active when it was
queued. Since #1889 (commit 8daa08d7, in no release tag) the queued job carries that digest; a build
without #1889 queues none. The worker only processes a document it can identify, so a job whose
document it cannot confirm fails with the recorded error
`conflict: admitted SBOM is no longer available for this scan`.

The check is not specific to license mode. A scan with an empty target against the import in `full`
or `vulnerabilities` mode is queued the same way and is refused the same way, so record and reconcile
those jobs too, and resubmit each in its original mode.

An upgrade replaces such a build. An imported SBOM job still queued when the old workers stop
fails this way when the new worker claims it. A job already claimed by an old worker either
finishes under the old build's checks or is redelivered. Its outcome is recorded under its job ID like
any other; if the new worker refuses it, reconcile it the same way. A job that finished before the
upgrade needs nothing. No supported interface reports the digest a queued job was admitted with, so
record the intended document before upgrading. The refusal of queued work before claim has been
reproduced; in-flight jobs, the standalone worker's recovery timing and production recovery windows
under load have not been tested.

### Before the upgrade

1. Stop the clients and pipelines that submit scans, including CI jobs that run `synapse-cli` with
   `--push-sbom`, and keep them stopped until every recorded job is reconciled after the upgrade (see
   [Resume submitters](#resume-submitters)). There is no supported admission switch. Stopping the API
   stops new submissions too, but workers claim queued jobs from the durable queue directly.
2. Leave the workers running and wait for the jobs that are already running to reach a terminal
   status where you can. A job that is only queued also shows the status `running`: the status covers
   both queued and claimed jobs, so it cannot tell a queued job from a claimed one.
3. For each engagement with an active imported SBOM, record every job that is still not terminal:
   - the engagement ID;
   - the job ID and mode of every non-terminal imported SBOM job, from your submission record,
     verified on `GET /api/v1/sca/scans/{id}` (`GET /api/v1/engagements/{id}/scan-status` shows only the latest
     job);
   - the SHA-256 of the intended document, computed from the artifact file itself with `sha256sum`,
     not read back from the server. A later import replaces the active document, so compute the
     digest from your artifact.
4. Stop or drain the workers and run the upgrade.

### After the upgrade

Reconcile each recorded job ID through `GET /api/v1/sca/scans/{id}`:

- `running` is not evidence of progress. After the upgrade, a job still queued is claimed by the new
  worker, whose refusal is recorded as `failed` once it processes the payload. Poll until the status
  is terminal.
- `failed` with `admitted SBOM is no longer available for this scan` is the recorded refusal this
  note exists for. The job keeps its ID and its failure; it never resumes.
- `failed` with any other reason, such as the stale-job sweeper's reclaim or a dead letter, did not
  finish either. Read the reason in [troubleshooting](troubleshooting.md), then check the document and
  resubmit the same way.
- `succeeded` needs no action.

Three states are easy to confuse and are not interchangeable:

- a **sealed native run** is the evidence record a license job writes under its job ID before
  publishing results (`SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED=true` on the worker). A sealed run is
  readable on `GET /api/v1/engagements/{id}/scan-runs`, but a sealed run under a failed job is
  recorded evidence of an interrupted publication, not a completed scan;
- a **terminal job** is a job whose `status` is `succeeded` or `failed` on
  `GET /api/v1/sca/scans/{id}`. Only a terminal status settles what happened to the request;
- a **finalized snapshot** is the assessment-lifecycle record a completed scan (or the lifecycle
  shadow coordinator) writes. A snapshot can exist for any sealed run; a resumed delivery can
  project a snapshot after finishing publication, so a snapshot alone does not prove that the
  original request finished.

### Check the document, then resubmit

For each engagement, compare the active import with the intended document:

1. `GET /api/v1/engagements/{id}/sbom` and read its `sha256`.
2. Compare with the digest you recorded from the artifact. If the document is unknown or differs,
   stop: re-import the intended document (which becomes the new active import) or resolve which
   document should be scanned before submitting anything.

When the digests match, submit a new license-only scan with an empty target through
`POST /api/v1/sca/scans` (`engagement_id` set, `mode` set to `licenses`, or to the recorded job's
original mode); the server uses the active import. Keep the old and new job IDs together: the failed job is the record that the original request
existed, and the new job is the one to wait on. Poll `GET /api/v1/sca/scans/{id}` (the new job's ID)
until the status is terminal, then read `engine_coverage` on the job before claiming license
coverage.

With the assessment lifecycle enabled for the tenant (the assessment cycle, snapshot and lifecycle
read settings in [configuration](configuration.md#finding-ownership-and-assessment-lifecycle)) and
the engagement in an open assessment cycle, an explicit record can be finalized. Read the default version first with
`GET /api/v1/engagements/{id}/snapshots` (its `default_version`, echoed in the `ETag` header), then
finalize with `POST /api/v1/engagements/{id}/snapshots/finalize`, a body naming the runs to include
(`{"selected_runs":[{"run_id":"<run-id>"}]}`; a license job's run ID is its job ID, so name the new
job once it has succeeded, never a run under a failed job), an `Idempotency-Key` header and that
version in an `If-Match` header, so a finalize nobody expected is refused instead of superseding a snapshot another
reviewer chose. A scan in a lifecycle-enabled deployment can already add a snapshot on completion, so
send the version the read returns. Without the lifecycle the engagement has no cycle, and the
snapshot routes are absent or disabled.

Never: edit queue rows by hand (the queued payload is the admission record the worker checks the
document against), forge or "correct" a digest
to make an old job runnable, or submit a scan against whichever import is newest without checking it
against the intended document. See [an imported license scan fails after an
interruption](troubleshooting.md#an-imported-license-scan-fails-after-an-interruption) for what the
other imported-license failure reasons mean.

### Resume submitters

Keep every submitter paused, including CI jobs that push SBOMs with `--push-sbom`, until each recorded
job is reconciled: the old job is terminal and, where it needed a resubmission, the new job has
reached a terminal status. Resume them only after that. A pipeline that pushes an SBOM imports a new
active document, which replaces the one you compared. If it runs between the digest check and the
resubmission, the new job is admitted against that pipeline's document instead of the intended one, and
no supported interface shows a job's admitted digest afterwards, so the mix-up is not visible.

## Native host lifecycle: launch, refresh and termination

The staging Terraform gives the worker Auto Scaling group two lifecycle hooks, and the package ships an
agent that answers them (#1559 section 5, AC13, AC14). `synapse-asg-lifecycle.service` runs
`/usr/libexec/synapse/asg-lifecycle` as the `synapse-lifecycle` system user with no capabilities. It reads
the instance id, region and `autoscaling/target-lifecycle-state` from IMDSv2 every 5 seconds and calls
`aws autoscaling complete-lifecycle-action` with argv only. It runs when `bootstrap.env` sets
`SYNAPSE_ASG_LIFECYCLE=asg` together with `SYNAPSE_ASG_NAME`, `SYNAPSE_ASG_LAUNCH_HOOK` and
`SYNAPSE_ASG_TERMINATE_HOOK`; the package default is `off`, and the staging user data sets all four. The
worker role gets `autoscaling:CompleteLifecycleAction` on the worker group alone and no
`RecordLifecycleActionHeartbeat`.

**Launch.** A new instance waits in `Pending:Wait` under the launch hook (`heartbeat_timeout` 1920s,
default result `ABANDON`). The agent completes the hook with `CONTINUE` once the worker wrote
`/run/synapse/launch-ready`, which it does only after every launch gate check passed. The timeout covers
one worker start at its slowest: the 600s database wait with a 120s attempt, the same for the object
store, the 180s gate, and 300s for boot, the runtime secret and the sandbox conformance unit. A host whose
gate never passes is terminated at the timeout; a worker that exits with status 75 and starts again is
not covered. The target lifecycle state reads `InService` both in `Pending:Wait` and after it. The agent
retries a failed acknowledgement at every 5s poll until it succeeds or AWS answers `ValidationError` (no
action waiting, for example on a host that was in service before the hook existed, or a misnamed hook,
whose error text it logs). The worker claims as soon as its gate passes, a few seconds before the hook
completes. The group's `wait_for_capacity_timeout` is 35m so `terraform apply` outlasts the hook.
The group creates both hooks before its first instance (`initial_lifecycle_hook`). An apply that
creates the group with serving capacity waits for its first host to pass the gate. With minimum and
desired capacity set to zero, creation completes with an empty group. The later capacity update
starts the first host after the database and runtime secret are ready.
The worker role's runtime, health and lifecycle policies exist before the group: the last two name it by
its name rather than by its ARN, which holds an id that exists only once the group does.

**Refresh and replacement.** `instance_maintenance_policy` and the refresh preferences both keep 100
percent of the desired capacity healthy and allow 200 percent, so a refresh and a health replacement
launch the new instance first and terminate the old one only after the new one is `InService`, which the
launch hook holds back until the gate passed. At a one-host baseline the old claim-ready host keeps
working until then. The refresh waits a 60s warmup on top of that. `worker_max_size` must exceed
`worker_desired_size` so the group has room for the surge; the variable validation refuses otherwise.

`terraform apply` publishes a new launch template version and leaves the group on the version it runs
(`ignore_changes = [launch_template[0].version]`). `deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh`
then starts the refresh from the Terraform outputs: `worker_refresh_desired_configuration` names the
latest version, and `worker_refresh_preferences` sets auto rollback, skip matching and the alarm
`worker_refresh_alarm_name`. Auto Scaling saves the new version on the group only when the refresh
succeeds, so a rollback, automatic or by hand, returns to the previous version (#1816). A refresh that
Terraform starts cannot do that: AWS provider 6.61.0 saves the new version on the group before it calls
`StartInstanceRefresh` ([terraform-provider-aws#34189](https://github.com/hashicorp/terraform-provider-aws/issues/34189)),
and a rollback returns to the configuration saved before the refresh began.

A replacement whose gate never passes stays in `Pending:Wait` until the launch hook times out, and
`Unhealthy` once its health hook ran. The alarm `<prefix>-worker-refresh-stalled` goes to `ALARM` once a
worker host has been `Pending` for 21 consecutive one-minute periods of `GroupPendingInstances`. That is
longer than a start that waits out one shared dependency (600 + 120 + 180 + 300 = 1200s), and 11 minutes
before the 1920s launch hook abandons the host. The refresh then fails and rolls back by itself. Without
the alarm, AWS retries a refresh whose new instances do not pass for one hour before it fails; the drill
below stopped after 16 minutes. To act sooner, `aws autoscaling rollback-instance-refresh
--auto-scaling-group-name <group>` rolled back in 61s in the drill and kept the old host in service.
Auto Scaling refuses to start a refresh while its alarm is `ALARM` or `INSUFFICIENT_DATA`, and the script
checks the state first. The alarm path has not run on AWS. The group's health check type stays `EC2`. The host's own signals supplement it: the launch
hook keeps a host that never passes its gate out of service, and
[`synapse-host-unhealthy@`](#worker-bounded-restarts-and-host-health) sets a host with a persistent local
failure `Unhealthy`. An ELB health check does not apply: the worker serves no traffic.

**Termination.** Scale-in, refresh and health replacement terminate through the termination hook
(`heartbeat_timeout` 240s, default result `CONTINUE`). When the target lifecycle state turns `Terminated`,
the agent creates `/run/synapse-lifecycle/drain-requested`. The root-managed `synapse-worker-drain.path`
starts `synapse-worker-drain.service`, a oneshot that runs `/usr/bin/true` and declares
`Conflicts=synapse-worker.service`, so systemd stops the worker first. The stop runs the
[drain contract](#worker-shutdown-and-drain): claims stop at once, runs drain for up to `D`, cleanup takes
at most `C`, the worker exits by its 85s deadline, and `TimeoutStopSec=90s` kills whatever is left. The
drain unit becomes active only after that stop finished. The agent completes the hook with `CONTINUE` once
the drain unit is active and the worker unit is `inactive` or `failed` (killed at `TimeoutStopSec`).
systemd ends the stop when the unit's cgroup is empty, or one more `TimeoutStopSec` after the final
SIGKILL when a process cannot die; that second case falls past the agent's 105s wait, so the agent does
not acknowledge it. Claims are then completed, released through
their fence, or held by a lease that ends at the worker's shutdown deadline and recovers.

The agent never records a heartbeat, so the hook cannot keep a run alive past its deadline. If the worker
is still stopping after 105s, the agent acknowledges nothing and the 240s timeout lets the termination
proceed; lease expiry and control recovery handle what the host left behind.

| Bound | Value | Source |
| --- | --- | --- |
| `D` drain | 60s | `SYNAPSE_WORKER_DRAIN_TIMEOUT` default |
| `C` cleanup | 20s | `SYNAPSE_WORKER_CLEANUP_TIMEOUT` default |
| Worker shutdown deadline | 85s | `T_stop` minus the 5s exit margin; the worker refuses `D + C` of 85s or more |
| `T_stop` | 90s | `TimeoutStopSec` in `synapse-worker.service` |
| Agent wait for the stop | 105s | `drain_wait_seconds` in `asg-lifecycle` |
| Agent worst case | 180s | 5s poll + two 2s metadata requests + 105s wait + 3 acknowledgement attempts of at most 22s each (20s bound, 1s kill grace, 1s pause) |
| `T_hook` | 240s | termination hook `heartbeat_timeout` in `deploy/aws/staging/worker.tf` |
| Launch hook | 1920s | launch hook `heartbeat_timeout`; covers 2 x (600 + 120) + 180 + 300s |

`T_hook > T_stop > D + C` holds as 240s > 90s > 80s, inside the provider's 30s to 7200s range.
`deploy/aws/staging/tests/static.sh` reads every number in this table from the Go constants, the unit, the
agent and the Terraform and fails when the chain breaks.

The agent cannot stop units by itself. It holds no capability, sudo entry or polkit rule; the one action
it can cause is the fixed drain, through a file in its own `0700` runtime directory that the worker user
cannot write. A polkit rule scoped to `stop` on `synapse-worker.service` would also work, but it adds
`polkitd` to the image and a JavaScript policy to review. A root oneshot that calls `systemctl stop`
would run a privileged process where the conflict needs none.

A stack created before the hooks gets them from its next apply. The apply starts no refresh, so no
replacement launches before the launch hook exists, and `PutLifecycleHook` creates or updates a hook, so
no import is needed. Run `refresh-workers.sh` only after that apply. The old hosts run no agent, so each
of their terminations waits out the 240s hook; the worker still drains when the instance shuts down.

A new stack creates the group at size zero, installs both hooks and then sets the requested capacity.
If group creation with positive capacity times out, Terraform can mark the new group as tainted.
Correct the failed prerequisite and review the next plan for a replacement before applying it.
During activation of an existing empty group, a failed update can leave Auto Scaling attempting
to meet the new desired capacity. Inspect the scaling activities and launch-gate logs, correct the
failed prerequisite, and verify that the desired instances reach `InService`. A change to
`initial_lifecycle_hook` would replace the group with every host at once, so the group ignores later
changes to it and the two `aws_autoscaling_lifecycle_hook` resources carry them. On a stack that exists,
the apply that brings this change leaves the group and its hooks as they are and updates the two
policies in place.

`autoscaling:CompleteLifecycleAction` has no condition key for the instance id, the hook or the result,
so a process holding the worker role can complete a peer's pending action with either result. `ABANDON`
terminates a peer still in `Pending:Wait`; `CONTINUE` puts a peer whose gate failed in service, where its
worker still claims nothing, or cuts a terminating peer's drain short, and lease expiry recovers its
runs. Every effect is on worker availability, and the same role already reads the runtime secret. Read
the agent with
`journalctl -u synapse-asg-lifecycle -u synapse-worker-drain`.

### Verified on AWS

A drill on 2026-12-01 ran the lifecycle on real AWS in `ap-southeast-1`: Amazon Linux 2023 on `t3.small`
(systemd 252.23), IMDSv2 required, an Auto Scaling group with this module's hooks (launch 1920s
`ABANDON`, termination 240s `CONTINUE`), maintenance policy and refresh preferences (100 and 200 percent,
warmup 60s), and a role holding only `AmazonSSMManagedInstanceCore` plus the two scoped policies of
`worker-iam.tf`. The packaged agent, health hook, drain path and drain unit ran unchanged with
`SYNAPSE_ASG_LIFECYCLE=asg` and `SYNAPSE_HOST_HEALTH_REPORT=asg`. The worker was a stub under the real
unit's `TimeoutStopSec`, `KillMode=mixed`, start limit and `OnFailure=` settings, without the runtime-env,
broker and sandbox-check dependencies; it wrote the ready file after 90s and drained for 20s on SIGTERM.
The drill used the default VPC with public addresses and the AWS-managed EBS key, and shortened the
launch hook to 300s for the `ABANDON` case only. CloudTrail recorded every lifecycle and health call.

| Case | Observed |
| --- | --- |
| Launch | `target-lifecycle-state` read `InService` for the whole `Pending:Wait` (98s). The agent completed the launch hook 2.8s after the ready file appeared, and the launch activity ended 0.5s later. |
| Gate never passes | At the hook timeout the activity was cancelled ("abandoned: Heartbeat Timeout") and the instance entered `Terminating:Wait`: the termination hook runs. The agent saw `Terminated`, drained the worker and completed the hook with `CONTINUE`. The group then launched another instance ("launch failure"), so a gate that never passes repeats every hook timeout. |
| Scale-in drain | `terminate-instance-in-auto-scaling-group`: the agent saw `Terminated` 12s to 13s after the request (one 5s poll included), the worker got SIGTERM within 1s of the drain request, and `CompleteLifecycleAction CONTINUE` succeeded 20s after SIGTERM, 34s after the request. |
| Worker ignores SIGTERM | SIGKILL at `TimeoutStopSec=90s`; the agent completed the hook 91s after SIGTERM, 103s after the request, inside the 240s `T_hook`. |
| Refresh, desired 1, max 2 | The replacement launched first; the old host stayed `InService` until the new one completed its launch hook, then through the 60s warmup, then drained (hook completed 22s after `Terminating:Wait`). With `max_size` lowered to 1 the refresh still launched the replacement first and ran two instances, one above `max_size`. |
| Health replacement | After `SetInstanceHealth Unhealthy` the group launched the replacement 7s later and terminated the unhealthy host about 85s after the replacement was `InService`; the agent completed its termination hook 3s after `Terminating:Wait`, since the worker was already `failed`. |
| Manual terminate without decrement | The replacement launched only after the old host entered `Terminating:Wait`; only a refresh and a health replacement launch first. |
| Scoped IAM | From the host: `CompleteLifecycleAction` on another group, and on a group name that does not exist, and `SetInstanceHealth` on an instance of another group returned `AccessDenied`; `RecordLifecycleActionHeartbeat` on the worker group returned `AccessDenied`; `CompleteLifecycleAction` on the worker group with no pending action returned `ValidationError`. |

The health hook marked a host after a clean exit-3 loop (`NRestarts=4`) and left it in service after an
exit-75 loop. systemd 252 started `synapse-host-unhealthy@` once per loop, when the unit entered `failed`.
The drill also found that a loop beginning within 30 minutes of the boot start or a manual restart hit
the start limit with `NRestarts` below the burst, which the hook then ignored; the hook now requires one
automatic restart instead (see [bounded restarts](#worker-bounded-restarts-and-host-health)).

A second drill on 2026-12-01 and 2026-12-02 applied this module's staging stack in `ap-southeast-1`, with
the region validations changed for that region and a local state backend: private worker subnets behind
the NAT gateway, the customer-managed key on RDS (Multi-AZ PostgreSQL 18.3), S3, ECR and the worker
volumes, a private-only EKS 1.35 endpoint, and the worker AMI built by Image Builder from the package of
`main` (`t3.medium` hosts, `SYNAPSE_WORKER_PROFILE=execution`). The runtime secret carried a runtime-role
DSN with `sslmode=verify-full`, the evidence bucket and the S3 endpoint; the schema was migrated with
`synapse-migrate` as the migration role. The first apply needs the order in
`deploy/aws/staging/README.md`. CloudTrail recorded every lifecycle, health and refresh call below.

| Case | Observed |
| --- | --- |
| First host of a new stack | `InService` 5s after launch: the group exists before its hooks (fixed: the group now creates both hooks before its first instance; not yet run on AWS). With `net.ipv4.ip_forward=0` the broker reached its start limit 25s after boot, the worker exited 1 before its gate and the health hook set the host `Unhealthy` (fixed: the package now sets it). |
| Replacement whose broker fails | Marked `Unhealthy` in `Pending:Wait`; the group left it there until the 1920s launch hook abandoned it, and kept the old `Unhealthy` host `InService`. A refresh started meanwhile waited 14 minutes for that instance, then replaced the old host with a working one in 4 minutes. |
| Real gate, refresh | The replacement passed units, broker, dependencies and the 12 strict sandbox checks in `enforce` mode 39s after launch; the agent completed the launch hook 5s later and the instance was `InService` 7s after that. The old host drained and completed its termination hook 3s after `Terminating:Wait`; the refresh ended 2m41s after launch. |
| Database unreachable | With the worker-to-PostgreSQL rule revoked, a scale-out host waited in `Pending:Wait`. The worker retried every 2 minutes (the attempt timeout), exited 75 after 10m10s and restarted (`NRestarts=1`); no health call was made and the launch hook stayed pending. After the rule came back, the attempt in flight connected, the gate passed 8s later and the hook completed 1s after that, 12 minutes after launch. The host already in service logged no error. |
| Refresh to a template whose gate fails | Refresh with `AutoRollback=true` to a launch template version that declared a missing tool. The worker exited 3 on each of its five starts, the unit failed and the health hook set the host `Unhealthy`; the instance stayed in `Pending:Wait` and the refresh reported 0 percent for 16 minutes without failing. `rollback-instance-refresh` terminated the replacement through its termination hook, returned the group to the previous launch template version and reported `RollbackSuccessful` 61s later. The old host stayed `InService` with its ready file throughout. |
| AMI encryption | The AMI snapshot was unencrypted although the distribution sets `kms_key_id`. With the recipe's encrypted build volume, the rebuilt AMI's snapshot reports `Encrypted=true` with the stack key. |

Not exercised: an auto rollback that AWS triggers by itself (the drill was stopped and rolled back by
hand after 16 minutes, and the stalled-refresh alarm that now triggers it came later), the grant
authority and a claimed job, since no API ran on the EKS cluster.

## Secret, key, DNS, and certificate rotation

- Rotate the dedicated worker authority bearer token independently from `SYNAPSE_API_TOKEN`. Update the governed
  worker runtime secret, roll the ASG, verify all new instances, then retire the old authority token.
- Rotate the Ed25519 grant key by adding the new public key to the AMI/broker configuration, deploying the new
  API signing seed, waiting longer than the five-minute maximum grant lifetime, and then removing the old public
  key in a second worker rollout. The private seed never enters worker secrets or Terraform state.
- Renew the ACM certificate before expiry while retaining the same private hostname, verify NLB TLS from a worker,
  and only then remove the old certificate. For a hostname change, publish and verify the private Route 53 alias
  before updating the worker authority URL.
- Rotate database, object-store, vault, and evidence credentials according to their own dual-read/dual-write
  procedures; do not bundle them into the broker environment. The broker receives only its grant public key.

## Host prerequisites for the execution tier

The execution tier is the only part with kernel requirements, and every one of them fails closed
rather than degrading, so a host that is missing one refuses the work instead of running it
unprotected. Provision these before deploying, not after a scan blames the target.

| Requirement | Why | Check |
| --- | --- | --- |
| `bubblewrap`, and permission to create a mount namespace | every tool runs confined; a host that cannot create the namespace runs nothing | `synapse-sandbox-check -mode full` |
| on Ubuntu 24.04, an AppArmor profile that grants `userns` to `bwrap` | the default `kernel.apparmor_restrict_unprivileged_userns=1` denies bubblewrap the capabilities it needs inside its namespace, and the worker refuses to start with `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted` | `sudo aa-status \| grep synapse-bwrap`; profile in [troubleshooting](troubleshooting.md#the-worker-refuses-to-start-on-ubuntu-2404-bwrap-loopback-failed-rtm_newaddr-operation-not-permitted) |
| `net.ipv4.ip_forward = 1` | the egress namespace routes through a veth pair; with forwarding off the kernel drops every packet crossing it, so an allowed destination is as unreachable as a denied one, and the broker refuses to start | `cat /proc/sys/net/ipv4/ip_forward`; the worker package sets it in `/usr/lib/sysctl.d/90-synapse-worker.conf` |
| `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` on the broker | building the namespace, the veth pair and the filter rules needs them; only the root broker holds them, never the worker | `getpcaps` on the broker process |
| a delegated cgroup v2 subtree | the per-run memory and pid limits are applied through it; without one they have nothing to act on | run the tier as a systemd unit, or under `systemd-run --user` |
| the tool binaries inside the curated read-only root | the sandbox binds `/usr`, `/bin`, `/sbin`, `/lib` and `/lib64` and deliberately omits `/home`, `/root`, `/opt` and `/var`, so a binary under a home directory cannot be reached | `/usr/local/bin` is inside it |

The probe refuses and names the setting when one of these is missing, so the composition root
degrades to an isolated sandbox rather than pretending to enforce egress. See
[troubleshooting](troubleshooting.md#recon-and-the-sandbox) for each failure as it appears.

## Supported network execution posture

Recon, CSPM and durable DAST verifier probes have authoritative signed-grant issuers. CSPM grants bind one scope from the original persisted
job to the running execution and current engagement authority; provider HTTPS hosts come from API-owned configuration.
They require the private issuer, root-owned broker, and capless sandboxed worker. With PostgreSQL,
`SYNAPSE_JUDGMENTS_ENABLED` and the private issuer configured, the dispatch-only API exposes verifier
proposal, decision and enqueue routes. The worker commits admission, approval ownership and consumption
custody together before requesting a grant for that run. The issuer reads the original queued probe,
checks the human decision and sealed custody, independently resolves its public destination and
rechecks engagement authority. Grant issuance commits once per run; a lost response or failed broker
setup requires a new approval rather than another grant. Migrate before starting the new binaries.
Existing approvals using the older probe digest must be proposed and approved again.
Rollback binaries with the expanded schema retained. Once a verifier has recorded ownership or
grant issuance, migration 0270 Down refuses to erase that authority; use a forward migration for
schema recovery, never clear those markers to force a downgrade. External evidence anchoring runs
only after custody commits, outside the audit, approval and run locks.

The trusted verifier workflow enforces the approved GET/HEAD configuration and URL; the broker enforces
the signed process and destination IP/port. It does not enforce an HTTPS path against a compromised worker.
Authenticated DAST sessions and networked SCA/acquisition still lack authoritative issuer branches and
remain unavailable in production. Do not bypass
these refusals with host networking, a local privileged egress applier, a worker-supplied policy, or a broadly
reachable proxy.

## Production checklist

Required, by variable name. Any `SYNAPSE_ENV` value other than `development`, `dev`, `local`, `test`, or
`ci` is treated as production and activates the fail-closed gates:

| Variable | Requirement |
| --- | --- |
| `SYNAPSE_ENV` | Left at its production value, so the strict gates stay on |
| `SYNAPSE_API_TOKEN` | A strong random value; the server refuses to start without it |
| `SYNAPSE_DB_DSN` | Managed PostgreSQL with TLS |
| `SYNAPSE_VAULT_MASTER_KEY` | Credential-vault master key. Without it, stored secrets do not survive a restart |
| `SYNAPSE_EVIDENCE_SIGNING_SEED` | Ed25519 seed giving the evidence and audit chain a stable key ID |
| `SYNAPSE_MEASURE_CURSOR_SECRET` | HMAC key signing measure pagination cursors |
| `SYNAPSE_SANDBOX_ENABLED` | `true` on a Linux host. If set and bubblewrap is missing, startup fails closed |
| `SYNAPSE_BLOB_ENDPOINT` | Shared object store for evidence artifacts and immutable uploaded source; API and workers use the same endpoint and bucket |

Recommended hardening:

- Give migrations a separate owner-level identity with `SYNAPSE_DB_MIGRATION_DSN`, keeping the runtime DSN
  least-privileged.
- Pin tool hashes with `SYNAPSE_TOOL_HASHES` so the sandbox refuses an unexpected binary. Empty means
  trust-on-first-use.
- Set `SYNAPSE_TSA_URL` to anchor the evidence chain externally, making it tamper-proof rather than only
  tamper-evident.
- Enable `SYNAPSE_LEADER_ENABLED` when running more than one API or worker, so scheduled dispatch runs
  exactly once.
- Terminate TLS at your load balancer or reverse proxy in front of the API.
- Back up the database and artifact store together, including uploaded-source archives; reports and
  reproducible source scans depend on their retained objects and metadata.

In local deployments without S3/MinIO, uploaded source uses the persistent
`SYNAPSE_ENGAGEMENT_SOURCE_DIR` filesystem fallback. API and workers must share its mounted volume;
matching path strings in separate containers are insufficient. Keep this directory outside source
checkouts and temporary scan workspaces. An in-memory database still loses source associations on
restart, so use PostgreSQL for durable local deployments too. Before rollout, verify that a restart
preserves the original archive's filename, SHA-256 and attribution, and that the worker can read it.
Changing a root or bucket does not transfer existing archives. Follow the
[uploaded-source upgrade and recovery steps](assessment-lifecycle-operations.md#storage-upgrades-and-unavailable-archives)
for migrations `0159`/`0160` and missing legacy data.

`GET /healthz` and `GET /readyz` are unauthenticated by design. Every other API route requires the bearer token.

## Migration rollout

In production, set `SYNAPSE_DB_AUTO_MIGRATE=false` and run `synapse-migrate` with the owner
credential before deploying API, worker, or MCP binaries. The Helm chart does this with its migration Job,
the only workload it gives the owner credential. Design migrations as backward-compatible,
phased changes: expand first, deploy consumers second, then remove obsolete schema only after all
older consumers are gone. This migrate-first sequence permits an older API to remain serving a
forward schema only when every additional database migration is applied and has a version strictly
above that binary's embedded maximum. Missing, down, or divergent required migrations remain
unready.

For the Jira sync and report delivery upgrade, drain traffic and stop every API,
worker, MCP and scanner database client before migration `0260`, because its
`scan_jobs` schema change takes an access-exclusive table lock. Migration `0261`
also builds its active-link queue index transactionally, so it can wait behind a
conflicting table lock; it is not an online-migration guarantee. Migration `0251`
does not scan retained ticket intents during deployment. It creates a forced-RLS
per-tenant cursor; the matching runtime advances that cursor in bounded keyset
batches and records only eligible completed creates. New eligible writes are
captured by the migration trigger, so a restart resumes rather than skipping old
intents.

Set a bounded PostgreSQL `lock_timeout` on the migration connection (for example,
`5s`) so unexpected contention aborts instead of waiting behind a live client.
Rehearse `0260` against a representative restored database to determine the
maintenance window; no fixed outage duration is assumed. The CI PostgreSQL test
budget is 90 minutes and is unrelated to `synapse-migrate`'s two-minute command
deadline. If the rehearsal cannot complete within that command deadline, stop and
use a reviewed deployment plan. After success, verify the applied migration version,
enabled and forced RLS on affected tenant tables, and readiness before starting
matching consumers and restoring traffic. On failure, keep traffic drained, inspect
applied versions, and retry only after resolving the cause; do not down-migrate
retained command or evidence history. The coordinated Jira and source-worker rollout
requirements still apply.

Migration `0285` builds `detection_provenance_current_pending_idx` with
`CREATE INDEX CONCURRENTLY`, so detection writes continue during the build. The build
reads the whole `detection_provenance_current` table, which keeps every detection, and
waits for transactions older than it. Both must finish within the two-minute command
deadline. On a
large table, run the `CREATE INDEX CONCURRENTLY` statement from
`migrations/0285_detection_provenance_pending_index.sql` before the upgrade: the
migration keeps a valid index of that name and only records it. An invalid index left
by an interrupted build is dropped and built again on the next run.

Migration `0297` replaces an index of the `evidence` table in the same way. The build reads the whole table and
waits for transactions older than it, so do not run it beside a backup. On a large table, run the
`CREATE INDEX CONCURRENTLY` statement from `migrations/0297_evidence_chain_head_index.sql` before the upgrade and
let it finish. Allow about 100 bytes of disk space per evidence link. Check `pg_index.indisvalid` and
`pg_get_indexdef` for `evidence_tenant_engagement_seq_idx`. It must be a valid non-unique B-tree on
`evidence (tenant_id, engagement_id, seq)`. If either index name conflicts, inspect its table and definition
before retrying. Leave indexes belonging to other tables intact.

Removing an invalid index can queue writes for up to 5 seconds while waiting for the table lock. If the
lock times out, retry after the blocking transaction finishes. A downgrade restores the non-unique index on
`evidence (engagement_id)` before removing the new index.

The distinction is intentional: an API with a stale schema stays running but reports `503` from
`/readyz`, allowing the orchestrator to remove it from traffic. `synapse-worker` and `synapse-mcp`
have no equivalent HTTP readiness endpoint, so they refuse startup until migrations are ready.

### Raw telemetry retention (0290)

Rehearse the upgrade on a restored copy. If the index build on `telemetry_batch_events`
could exceed the two-minute deadline shared by all migrations and grants, stage it
before rollout. Keep retention workers stopped and run only one migration or build
at a time. Use the migration owner and the Up statements in
`migrations/0290_telemetry_batch_retention.sql`.

1. Run the `ALTER TABLE` with a bounded lock timeout. It briefly needs an exclusive
   table lock. Existing events start aging when `received_at` is added. Older writers
   can keep inserting with the server default.
2. Run `CREATE INDEX CONCURRENTLY` in autocommit with enough time for the scan and
   waits for old transactions. Check the index before and after any retry.

```sql
SELECT indisvalid, pg_get_indexdef(indexrelid)
FROM pg_index
WHERE indexrelid = to_regclass('telemetry_batch_events_retention_idx');
```

Require `indisvalid = true` and a definition matching the migration. Stop on a
conflicting definition because `IF NOT EXISTS` checks only the name. Migration
`0290` runs outside a transaction, so a timeout can leave a partial upgrade.
Once the build has stopped, repeat it if the index is missing. For an invalid
index left by that build, run the migration's `DO` block to drop it under a
brief exclusive table lock, then rebuild and recheck.

Run or retry `synapse-migrate` normally. It reuses the valid index and installs
`telemetry_reference_retention_lock` on `detection_provenance_transitions`.
Verify that `0290` is applied and the trigger is enabled (`pg_trigger.tgenabled = 'O'`),
then roll out new writers. The trigger coordinates both old and new reference
writers with expiry through a per-tenant lock. Start retention last, after
checking the [retention window](fleet-blue-team.md#where-delivered-telemetry-is-stored).
A long staging period can make existing events eligible immediately.

Before rolling back binaries, stop retention and leave the schema in place.
Set `SYNAPSE_TELEMETRY_BATCH_RETENTION=0` on any `control` or `all` workers
that support expiry before restarting them. A rollback cannot restore deleted
events. Recover them from a [pre-deletion backup](backup-restore-upgrade.md)
on an isolated target.

### Recon observed counts (0291)

Migration `0291` adds the nullable `recon_runs.observed_count` column. It needs no backfill, and
older binaries never write it, so roll back binaries with the schema retained. Its Down step drops
the column, and applying `0291` again cannot restore the dropped values: every run stored before
the downgrade then reads as "outcome not recorded" in the Recon tab. Keep a
[backup](backup-restore-upgrade.md) taken before any schema downgrade if those counts matter.

### Recon run tenant enforcement (0301)

Deploy the release carrying migration `0289` to every instance before applying `0301`.
Earlier binaries access `recon_runs` without binding a tenant. Forced row-level security
will hide their reads and refuse their writes.

Take a [backup](backup-restore-upgrade.md) and schedule a maintenance window. Migration
`0301` locks engagements and recon runs exclusively while checking ownership. The migration
owner temporarily lifts forced row-level security on engagements within the transaction
and restores it before commit. The migration validates the composite
foreign key, restores missing engagement links and requires a tenant on every run. If existing
ownership conflicts with the engagement or its bridge, the transaction rolls back. Reconcile
the conflicting records against the engagement history before retrying.

The migration logs how many runs it deletes from engagements verified to belong to the
legacy empty tenant. Downgrading removes the forced policy and allows null tenants again.
It retains validated ownership and repaired links. Only the backup can restore deleted runs.

## Metrics and access logging

`SYNAPSE_METRICS_ENABLED` (default `false`) exposes Prometheus metrics, HTTP RED
(rate/errors/duration), aggregate durable-job queue depth, and SCA scan outcomes, on a
SEPARATE listener bound by `SYNAPSE_METRICS_ADDR` (default `127.0.0.1:9090`). That
listener is intentionally uninstrumented and never bearer-protected: keep it loopback-only
or on a private scrape network, and never put it behind the same public path as the API.
See [Configuration](configuration.md#observability) for metric names and the label/privacy
policy.

`SYNAPSE_ACCESS_LOG_ENABLED` (default `true`) emits one structured `http access` log event
per request with only bounded, non-sensitive fields (method, matched route, status,
latency, request id, and (once authenticated) the resolved principal id). It never logs
raw paths, query strings, headers, bodies, tenant ids, remote addresses, user agents, or
secrets.

## Liveness and readiness probes

`GET /healthz` is a constant liveness probe: `200` means the process and HTTP listener are alive. It
does not inspect dependencies. `GET /readyz` runs the configured PostgreSQL, migration, and evidence
object-store checks concurrently with a short timeout. It returns `200` only when every check passes,
or `503` with per-check pass/fail states; dependency errors and credentials are never exposed.

In in-memory development mode no external checks are configured, so readiness follows process health.
The full Compose stack uses `/readyz` for its service health condition. Kubernetes should keep the two
signals separate:

```bash
curl -s http://localhost:8080/healthz
curl -s http://localhost:8080/readyz
```

```yaml
livenessProbe:
  httpGet: {path: /healthz, port: 8080}
readinessProbe:
  httpGet: {path: /readyz, port: 8080}
```

Next: [Security model](security.md)
