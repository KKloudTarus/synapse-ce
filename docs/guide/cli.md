# Command line (synapse-cli)

[Documentation home](README.md) · Previous: [Configuration](configuration.md) · Next: [Architecture](architecture.md)

`synapse-cli` runs the same SCA pipeline as the server, from the command line. It is built for
CI gating. It creates an ephemeral, scope-checked engagement covering the target path, so scope
enforcement is exercised, not bypassed. Nothing is persisted.

Build it with `make build`. The binary lands at `./bin/synapse-cli`.

The benchmark-only operator binaries `synapse-sca-bench`, `synapse-sca-cycle`, and
`synapse-sca-prepare` are intentionally outside product composition. The cycle
binary runs the fixed same-SBOM accuracy workflow; the prepare binary validates
pinned inputs before capture. Their input and artifact contracts are documented
in [SCA accuracy benchmark](sca-accuracy-benchmark.md).

`synapse-reachability-cycle current-go-binary-scorecard` assembles the hosted
Go-binary regression result from the API and worker binding reports. It requires
Linux/amd64 and `SYNAPSE_GOBIN_BINDING_REPORT_DIR` pointing to a directory with
`api.json` and `worker.json` from the binding tests. It writes a sanitized scorecard
under the process temp directory; missing, mismatched, or stale report identities
and a failed ratchet exit nonzero. The fixture uses the root `go.mod` and `go.sum`
pins, so prepare dependencies with `go mod download` before an offline local run.
The hosted workflow uploads the scorecard as an artifact when generated and fails
the gate unless it passes.

## Notification capture administration

`synapse-migrate` applies schema migrations before API and worker startup. It uses
`SYNAPSE_DB_MIGRATION_DSN` when configured; development can fall back to
`SYNAPSE_DB_DSN`. Production requires separate migration and runtime credentials.
The optional
`--notification-capture-mode identity|legacy` flag switches capture mode after
migrations succeed; omitting it keeps the current mode. A mode change with pending
identity records is refused without committing the change. Pass `--allow-pending`
only for a controlled drain with capable workers still running. Invalid modes, an
unpaired `--allow-pending`, or a failed migration or mode switch exit with code 1.

Only the migration credential can change capture policy. Deploy capable
notification workers before enabling `identity`; to restore older workers, switch
to `legacy` and drain pending identity records with a capable worker first. The
command reports the pending identity count and shares a two-minute deadline
across migration and mode switching. See [Notification content and capture rollout](notification-content.md)
for the migration maintenance window, cutover checks, and webhook rollback limits.
The webhook runtime guard blocks old workers before they can make an outbound send;
disable or pause webhook channels, drain started and pending work, then replace
workers. Existing `detail` webhook receivers will receive finding titles after this
release, so review receiver authorization before cutover.

## Assessment lifecycle administration

These are separate operator binaries, not `synapse-cli` subcommands. `make build`
places them in `bin/`; the production image includes them in `/opt/synapse/`.
Follow [Assessment lifecycle rollout operations](assessment-lifecycle-operations.md)
for migration order, dry-run examples, checkpoints, approval and rollback gates.

| Binary | Purpose |
| --- | --- |
| `synapse-assessment-backfill` | Create historical singleton Cycles with durable checkpoints. |
| `synapse-assessment-snapshot-backfill` | Append immutable legacy Snapshots after Cycle backfill. |
| `synapse-finding-lineage-backfill` | Project source Findings into Identities, Observations, review candidates or explicit skips. |
| `synapse-identity-backfill` | Project legacy users into persons, memberships and credentials, check shadow parity, rehearse rollback, and deliver person-audit obligations. See [Identity foundation rollout](identity-foundation-rollout.md). The `prepare`, `canary`, `declare`, `contract`, and `abort` modes govern shared authentication rollout; see [Identity cutover](identity-cutover.md) for flags, prerequisites, and rollback limits. |
| `synapse-assessment-integrity` | Verify membership, boundaries and source reconciliation without repairing source data. |
| `synapse-assessment-comparison-backfill` | Queue root-to-selected-head comparisons and optionally repair failed artifacts. |
| `synapse-assessment-rollout-gate` | Evaluate supplied JSON rollout evidence; it does not enable feature flags or collect metrics. |

The first five commands require `SYNAPSE_DB_DSN` and a non-superuser role that
cannot bypass RLS. They do not run schema migrations. Integrity verification
persists its run/checkpoints/findings but never changes the assessed source data.

| Flag | Applies to / behavior |
| --- | --- |
| `--tenants` | All database commands; required comma-separated list of one to four unique tenant IDs. |
| `--actor` | All database commands; audit actor, 1–256 characters, defaults to the command-specific service actor. |
| `--dry-run` | All backfills; default `false`, so pass it explicitly to preview. Integrity defaults to `true` and rejects `false`. |
| `--batch-size` | All database commands; 1–2000 rows/items per batch. Default 500, except comparison uses `SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE`. |
| `--timeout` | All database commands; positive duration. Default `30m`, or `2h` for comparison backfill. |
| `--lease-duration` | Cycle/Snapshot/Lineage backfill and integrity; positive per-tenant lease, default `10m`. |
| `--resume-after` | Cycle/Snapshot backfill: initial Assessment ID; Lineage: initial Finding ID. Exactly one tenant required. Durable existing runs resume their own checkpoint. |
| `--producers` | Lineage only; optional comma-separated producer filter. See the operations guide for supported names and deferred matcher skips. |
| `--repair-failed` | Comparison only; default `false`. Repair one deterministic failed batch before queueing missing comparisons. |
| `--backlog-warning` | Comparison only; default from configuration (500), allowed 1–500. |
| `--backlog-hard-limit` | Comparison only; default from configuration (1000), between the warning threshold and 1000. |
| `--oldest-active-limit` | Comparison only; positive age gate for queued/generating artifacts, default `15m`. |
| `--after-updated-at`, `--after-cycle-id` | Comparison only; paired RFC3339 timestamp / Cycle ID checkpoint, exactly one tenant required. |
| `--phase` | Rollout gate only; required `internal_canary`, `opt_in_canary`, `read_cutover`, `ui_default` or `rollback_drill`. |
| `--input` | Rollout gate only; JSON file or `-` for stdin (default), at most 1 MiB, exactly one object with no unknown fields. |

Successful runs exit `0`; invalid input, runtime errors, integrity findings or a
rejected rollout gate exit `1` and explain the failure on stderr. The rollout gate
also emits the evaluated decision JSON on stdout when policy rejects valid input.
Do not use process success alone as production approval: the operations guide
requires retained evidence and explicit operator/security sign-off.

### Project source backfill

`synapse-source-backfill` moves retained Project source from the local capture volume to the object
store, verified and audited per analysis. It needs the API's environment, including the local capture
volume and, without `SYNAPSE_BLOB_ENDPOINT`, an explicit `SYNAPSE_ENGAGEMENT_SOURCE_DIR`, and a database
role that cannot bypass RLS. See
[Moving retained source to the object store](configuration.md#moving-retained-source-to-the-object-store).

| Flag | Behavior |
| --- | --- |
| `--tenants` | Optional comma-separated tenant IDs; empty runs every tenant, in ID order. |
| `--actor` | Audit actor of each relocation; required unless `--dry-run`. |
| `--dry-run` | Report what would move without copying or switching anything. |
| `--batch-size` | Analyses scanned per page, 1–1000, default 100. |
| `--concurrency` | Blobs copied or verified at once within an analysis, 1–64, default 16. |
| `--resume-after` | Skip analyses up to and including this analysis ID; exactly one tenant required. |
| `--timeout` | Positive duration, default `6h`. |

It writes one JSON line per analysis to stdout as it goes (`{"item": ...}` with an `outcome` of
`relocated`, `pending`, `expired`, `deleted`, `skipped`, `failed`, `changed`, or `uncertain`), then one
`{"summary": ...}` line per tenant with counts and the last analysis ID. It exits `0` when no listed
analysis is left to move, `2` when some are (a dry run's `pending` ones, or a run's `failed`,
`changed`, or `uncertain` ones), and `1` on any other error. A `skipped` analysis cannot be moved by
any rerun (an undecodable payload, or one written before tenants were recorded in it) and does not
affect the exit status.

`synapse-source-backfill verify-objects` reads every analysis whose source is in the object store back
through the reader the API uses, after a restore. It takes `--tenants`, `--resume-after`, `--batch-size`,
`--concurrency` (objects read at once) and `--timeout` as above, writes nothing, and needs no local
volume. Each item has an `outcome` of `verified`, `expired`, or `failed` with a `reason` of `missing`,
`mismatched`, `invalid`, `tenant_mismatch`, or a read failure such as `transient`, and `checked`,
`missing` and `mismatched` object counts. It exits `0` when every analysis verified or expired, `2` when
any failed, and `1` on any other error.

`synapse-source-backfill retire-lost` retires the source of one analysis whose local capture is lost, so
the backfill can exit `0`. It is a dry run unless `--apply` is given.

| Flag | Behavior |
| --- | --- |
| `--tenant` | Required tenant ID of the analysis, as a backfill item prints it. |
| `--analysis` | Required analysis ID. |
| `--actor` | Required audit actor, one line of at most 128 characters. |
| `--reason` | Required one-line reason, at most 500 characters, recorded in the audit entry. |
| `--apply` | Retire the source; without it the command only checks and reports. |
| `--timeout` | Positive duration, default `10m`. |

It prints one `{"item": ...}` line. The outcome is `would_retire` (dry run) or `retired` with the loss it
found (`local_missing` or `integrity`), `retired` with `already_unavailable` on a rerun, or `refused` with
`intact`, `transient`, `not_local`, `changed`, `deleted` or `invalid`. It exits `0` for `would_retire` and
`retired`, and `1` for `refused` or any other error. An `uncertain` outcome means the commit's result is
unknown; it exits `1`, and a rerun settles it (`retired` with `already_unavailable`, or a new retirement). See
[Moving retained source to the object store](configuration.md#moving-retained-source-to-the-object-store).

## RulePack release commands

The `rulepack` command group verifies signed detection-content artifacts, replays their deterministic
fixtures, and evaluates attested release evidence. The RulePack content-signing key and gate-evidence
producer key are supplied independently as standard-base64 text containing raw 32-byte Ed25519 public
keys; neither artifact is allowed to self-authorize an embedded trust key.

```bash
synapse-cli rulepack verify \
  --artifact rulepack.signed.json \
  --public-key rulepack-release.pub

synapse-cli rulepack replay \
  --artifact rulepack.signed.json \
  --public-key rulepack-release.pub

synapse-cli rulepack gate \
  --artifact rulepack.signed.json \
  --public-key rulepack-release.pub \
  --evidence rulepack-gate-evidence.json \
  --evidence-public-key rulepack-evidence.pub \
  --phase promotion
```

| Subcommand / flag | Description |
| --- | --- |
| `rulepack verify` | Recompute the canonical digest and verify the RulePack signature against `--public-key`. Prints the verified pack identity as JSON. |
| `rulepack replay` | Verify the artifact, then run positive fixtures before negative fixtures in deterministic order. Prints replay results as JSON and exits non-zero on any mismatch. |
| `rulepack gate` | Verify both the RulePack and the attested gate-evidence envelope, emit the deterministic gate report, and exit non-zero when the selected lifecycle phase is not eligible. |
| `--artifact <file>` | Signed RulePack JSON. Required by all three RulePack subcommands. |
| `--public-key <file>` | Externally trusted RulePack Ed25519 public key. Required by all three subcommands. |
| `--evidence <file>` | Attested `SignedGateEvidence` JSON. Required by `rulepack gate`. Raw/unattested gate input is rejected. |
| `--evidence-public-key <file>` | Externally trusted Ed25519 key for the evidence producer. Required by `rulepack gate` and intentionally separate from the RulePack content key. |
| `--phase pre-canary\|canary\|promotion` | Which lifecycle threshold to enforce. Default: `promotion`. `pre-canary` requires deployment state `candidate`; `canary` and `promotion` require state `canary`. |

Successful verification/replay/gating exits `0`; a signature, provenance, replay, lifecycle-state, or gate
failure exits non-zero and prints the reason on stderr. `rulepack gate` writes its deterministic report to
stdout after provenance verification even when the requested gate subsequently fails, so CI can retain the
failure evidence. See [RulePack release lifecycle](rulepack.md) for the signed artifact schema, retro-hunt
selector provenance, release-stage ordering, metrics, and rollback semantics.

## Doctor

```
synapse-cli doctor [path] [--json]
```

`doctor` is an offline pre-scan readiness check. It does not run a scan, install tools, or
call the network. It reports optional toolchain availability, dependency markers found in the
target tree, and whether SCA, SAST, secret, misconfig, and code-quality coverage is full,
partial, or unavailable.

Misconfig readiness checks for Helm charts and Kustomize inputs where the misconfig scanner
reads them. It skips the same directories: `.git`, `node_modules`, `vendor`, `.idea`, `.venv`,
`venv`, `bin` and the build output the scanner skips (`dist`, `build`, `target`, `.gradle`,
`__pycache__`). It looks in `coverage`, `.next`, `.vscode`, `.hg` and `.svn` for render inputs.
A missing or unusable CLI-host renderer makes readiness partial. Discovery alone
does not imply readiness: a required renderer's bounded version command must succeed.
An inventory truncated before it reached every directory the scanner reads is also partial,
because it may omit render inputs. Truncation inside build output the scanner skips leaves
misconfig readiness as reported.

Code-quality readiness runs the [`synapse-ast` helper](#the-synapse-ast-helper) once on an empty temporary
directory, for about 2 seconds at most. It is partial when the helper is missing, fails the check (for
example, because it was built for another CPU), does not answer in time, was built without its parser, or
could not be checked because no temporary directory is writable. The reason says which.

Doctor walks build output (`dist`, `build`, `target`, `coverage`, `.next`, `.gradle`,
`__pycache__`) after the rest of the tree, for the lockfiles the scan reads there.

- If the inventory is truncated in the source tree, SCA readiness is partial, because a
  dependency manifest may be undiscovered.
- If only build output was cut off and doctor found a dependency marker, SCA readiness keeps
  its status and its reason says build output was not searched for dependency markers. Doctor
  can then report full while a manifest in the unsearched build output has a gap the scan
  reports. With no marker found, any truncation makes SCA readiness partial.
- Doctor checks whether the current user can search each directory and open regular files.
  The inventory lists the first 20 unreadable paths and their total (`unreadable` and
  `unreadable_total` in `--json`). A directory that cannot be searched hides its entire subtree.
  Each affected scanner shows partial readiness. An unreadable dependency marker under
  `dist` affects SCA, while an unreadable Python source file usually affects SAST, secrets
  and code quality. In `.vscode`, `.hg` and `.svn`, doctor checks the files the SAST, secret
  and misconfig scanners read. The target directory itself
  must be readable and searchable. See [Paths the scan cannot read](#paths-the-scan-cannot-read).

Plain manifests and native Terraform do not require those renderers. This is a local prerequisite check,
not proof that a chart or overlay will render successfully, or that an API or worker host
is ready. Doctor does not render charts or fetch dependencies.

```bash
# preview what Synapse can analyze before scanning the current tree
synapse-cli doctor .

# emit structured output for CI or wrapper scripts
synapse-cli doctor . --json
```

## Scan

```
synapse-cli scan <path|image-ref> [flags]
```

| Flag | Description |
| --- | --- |
| `--mode full\|vulnerabilities\|licenses` | What to scan. Default is full. `licenses` matches no vulnerability, so it needs no detection source or advisory database, `--offline` included. |
| `--fail-on critical\|high\|medium\|low\|info` | Exit non-zero if a finding at or above this severity is present. Default is high. |
| `--fail-on-unknown` | Also exit non-zero if a finding without a severity is present. A finding whose advisory carries no severity (common for Go advisories read offline) ranks below every `--fail-on` threshold, `info` included, so by default it is reported but not judged: stderr prints `N finding(s) without a severity reported but not judged by --fail-on <level>`, and the `--json` document's `gate.unrated_not_judged` and the SARIF run property `synapse.gate.unrated_not_judged` carry the same count. With this flag those findings fail the run and are counted in `gate.unrated_judged`. Findings accepted by `.synapseignore` or VEX, needs-verify findings, and test-scope findings without `--include-test` are exempt either way; the test-scope ones are counted in `gate.background_exempt` and named on stderr. |
| `--require-complete` | After the report is written, exit non-zero unless every required scan engine completed with complete coverage. This is opt-in; it does not change the existing finding-severity gate. |
| `--image` | Treat the argument as a container image reference, pulled daemonlessly in-process, instead of a local path. |
| `--platform os/arch[/variant]\|all` | With `--image`, choose the platform of a multi-platform image (an OCI image index or Docker manifest list), such as `linux/arm64` or `linux/arm/v7`. Default is `linux/amd64`. A bare `linux/arm64` also matches an index entry that carries a variant (`linux/arm64/v8`); a requested variant must match exactly. `all` lists the runnable platforms of the index and scans each one in turn, with one report and one `--fail-on` gate per platform; BuildKit attestation manifests (`unknown/unknown`) are not platforms and are skipped. See [Multi-platform images](#multi-platform-images). |
| `--offline` | Make the scan run without network egress. Detection uses the local sources only, the owned advisory store, plus Grype's pre-synced database when `SYNAPSE_DETECTION_SOURCES` names it (Grype is not in the default set), and every network-capable resolver and enricher is switched off: npm, composer, poetry, Bundler, Maven, Gradle, the Maven Central JAR SHA-1 lookup, KEV/EPSS, online NVD CVSS backfill, deps.dev and PyPI license metadata, and AI false-positive triage. `SYNAPSE_OFFLINE=true` does the same. Recall drops in exchange; the run makes no outbound request. The owned advisory store is read from Postgres, so an offline scan needs `SYNAPSE_DB_DSN` pointing at a corpus loaded with `sync-advisories`, or Grype listed in `SYNAPSE_DETECTION_SOURCES` with its database pre-synced. With neither, a `full` or `vulnerabilities` scan stops with exit code 3 and `no detection sources resolved` rather than report a dependency scan that matched nothing; `--mode licenses` needs neither. Target acquisition is the one step outside the flag: a registry `--image` reference or a remote git URL is still fetched, so on an air-gapped runner point the scan at a local path or a local OCI layout. |
| `--ignore-unfixed` | Ignore vulnerabilities that have no fix available. |
| `--min-confidence low\|medium\|high\|very_high` | Drop findings below this confidence. Findings that carry no confidence (SAST/misconfig) are kept. Useful to cut lower-signal secret matches. |
| `--base <ref>` | Scope line-anchored findings (SAST, secret, misconfig) to code changed vs this git ref (Clean-as-You-Code), so a repo with a backlog gates the pipeline only on what a change introduces. Dependency/license findings are not line-attributable and are kept, baseline those with `.synapseignore`. Local git repos only (not `--image`). The report, the `--json` document and the SARIF run name the base and the number of findings left out; see [Filtered results](#filtered-results). With `--project`, the server records the result as partial; see [Changed-lines results in a Project](#changed-lines-results-in-a-project). |
| `--detection-priority comprehensive\|precise` | `comprehensive` (default) reports every match. `precise` moves single-source, non-KEV findings into a needs-verify queue that does not trip `--fail-on`. |
| `--include-test` | Also gate on findings in test, fixture, and example paths, and on dependencies a manifest declares test-only (a Maven `<scope>test</scope>` dependency, a Gradle dependency used only by test configurations). They are reported but gate-exempt by default. |
| `--verify-secrets` | Actively confirm each detected credential is live by making one minimal read-only API call to its provider's public host (GitHub, GitLab, OpenAI), stamping the finding verified/unverified/unknown. Opt-in and off by default, and IGNORED under `--offline` (which forbids network egress). It sends the raw leaked secret over the network to the public provider host, so use it only against credentials you are authorized to test; a self-managed-instance token is still sent to the public host and yields `unknown`. The secret is never logged or written to output; a verified live credential is raised to `very_high` confidence, and an unverified or unknown verdict never removes a finding. |
| `--json` | Print the full scan result as JSON to stdout, for machine consumption in CI. When the scan finishes, stderr gets a short engine-coverage summary (how many required engines completed, each one that did not with its execution and reason, and the engines excluded on purpose) followed by every source warning in full, so a partial scan is visible without reading the document. The document's `result_accounting` array says, for each engine whose output is capped (static analysis keeps at most 500 findings), how many files were retained, evaluated and not evaluated, how many findings were retained and omitted, and whether the result is complete; see [Capped results](#capped-results). The `gate` object records the `--fail-on` decision: `fail_on`, `fail_on_unknown`, `at_or_above` (findings at or above the threshold that gate), `unrated_judged` and `unrated_not_judged` (findings without a severity, judged only with `--fail-on-unknown`), `background_exempt` (test-scope findings at or above the threshold or without a severity) and `ai_exempt`. The `filters` object counts the findings that `--base`, `--min-confidence` and `.synapseignore` left out; see [Filtered results](#filtered-results). |
| `--sarif` | Print a SARIF 2.1.0 report to stdout, ready to upload to GitHub code scanning. Covers every finding kind; SAST, secret and misconfig findings carry a file and line so the platform annotates the exact source line, and a dependency finding points at the manifest that declares it, by a path relative to the scanned directory (a manifest outside it gets no location rather than an absolute path). Every result carries `partialFingerprints["synapseFindingKey/v1"]`, the SHA-256 of the finding's dedup key: the same finding gets the same value in every run and on every runner, so an importer can de-duplicate across runs. Two results that would share a value get none. Findings exempted from the CI gate by verified AI consensus remain present and carry an external suppression with the policy version and reason. If the scan is incomplete or leaves results out, the run says so in `invocations[0].toolExecutionNotifications`, and the run properties `synapse.resultAccounting` and `synapse.filters` hold the same counts as `--json`; stderr gets the same summary as with `--json`. `--fail-on` still sets the exit code. |
| `--sarif-out <file>` | Write the same SARIF report to `<file>` and keep the human report on stdout. Prefer this in a pipeline: `--sarif` owns stdout, so redirecting it to a file leaves the job log with nothing but the exit code. |
| `--sbom` | Print the generated CycloneDX SBOM to stdout instead of a findings report. The document has no field for a failed step, so when a required engine did not complete (for example a lockfile that does not parse) stderr gets the same engine-coverage summary as `--json`, naming each step that failed or did not run. A complete export prints no summary. The decision comes from the recorded engine outcomes, never from the component count, so an empty project stays quiet. The exit code is unchanged: only `--require-complete` turns incomplete coverage into exit `1`. |
| `--server <url> --project <key>` | Record the result on a Synapse server as that project's next analysis. The token comes from `SYNAPSE_API_TOKEN`. `https` is required unless the host is loopback. See [Push results to the console](#push-results-to-the-console). |
| `--engagement <id>` | Record the scan's security findings on that engagement, through the server's own SARIF ingest, so a pipeline scan reaches the console the way a code-quality analysis does. Independent of `--project`: give either, or both to record one run in both places. The server deduplicates against existing first-party findings and reports what it refused. |
| `--asset <id>` | Bind the findings ingested by `--engagement` to a business asset. Needs `--engagement`. |
| `--coverage <file>` | Record test coverage with the project analysis. lcov, cobertura and jacoco are auto-detected, by the same parser `synapse-cli coverage` and `gate --coverage` use. The analysis payload has always carried a `line_coverage` field and the scan had no way to fill it, so a pushed analysis showed no coverage and a managed gate could not evaluate a coverage condition. Needs `--project`. |
| `--push-sbom` | Import the generated CycloneDX SBOM into the engagement, which is how an image scan's component inventory becomes visible on the console beside its findings. The server keeps one active imported SBOM per engagement, so this replaces any SBOM imported by hand. A scan against the active import is admitted with the document's digest, so a job still queued when the server is upgraded from a build that did not record it is refused afterwards; see [Upgrading with pending imported SBOM license jobs](deployment.md#upgrading-with-pending-imported-sbom-license-jobs). Needs `--engagement`. |
| `--push-source` | Upload the scanned tree for the analysis `--project` creates, so the console's Code view can show the source. Without it a CI-pushed analysis reports source as unavailable with the reason `not_retained`, because the CLI pushes results and not files. Best-effort: a failed upload warns and names the `publish-source` command that retries it, and never fails the build. Needs `--project`. |
| `--insecure-http` | Accept a plain-`http` `--server` that is not loopback. The API token then travels in the clear; use it only on a network you trust. |
| `--branch <ref>`, `--run-url <url>`, `--ci-provider <name>` | What the pipeline says about itself, shown on the analysis in the console. On GitHub Actions, GitLab CI, Bitbucket Pipelines, Jenkins and Azure Pipelines these are read from provider variables when not given. |

`--json`, `--sarif`, and `--sbom` each take over stdout completely, so they are mutually exclusive.
Passing more than one exits `2` rather than silently honoring the last flag. `--sarif-out <file>` writes a
file instead, so it combines with `--json` or `--sbom`: one scan prints the JSON result or the SBOM and writes
the SARIF for a code-scanning upload. While one of them owns stdout,
the `--server` push status lines (engagement ingest, SBOM import, source publication) go to stderr, so stdout
stays exactly one document.

When the scan cannot read the CISA KEV catalogue (a blocked network, an HTTP error, an unparseable answer) it
still finishes and exits as before, but it says so. A source warning names the cause class, for example
`http 403`, `timeout` or `network error`, and the JSON document carries it as `risk_unavailable`
(`{"kev": "http 403"}`). While that field is present, `kev: false` on a vulnerability and
`risk_matches.kev: 0` mean the catalogue was not consulted, not that nothing is known to be exploited.
Point `SYNAPSE_KEV_URL` at a mirror the pipeline can reach. The outage does not lower engine coverage, so
`--require-complete` is unaffected, and `--offline` skips the catalogue by design and reports nothing. A
scan with no CVE-identified vulnerability reports nothing either, because there was nothing for the
catalogue to flag.

### Capped results

Static analysis keeps at most 500 findings per scan. Each file also has a share per finding class: at most
50 security findings and 50 quality findings, so one large file cannot flood the report. A share refuses a
match once it already holds 50. A quality share that refuses a match drops it and the rules keep evaluating
the file; a security share that refuses a match stops the file. A file whose share holds exactly 50 and
refused nothing has lost nothing and is not counted below. A scan that reaches a cap still finishes, and
the JSON document says what the cap left out in `result_accounting`:

| Field | Meaning |
| --- | --- |
| `inputs_retained` | Source files held for the rules. |
| `inputs_evaluated` | Retained files the rules ran over. |
| `inputs_not_evaluated` | Retained files the rules never reached because the 500-finding limit was already full. |
| `inputs_at_input_limit` | Evaluated files where a per-file class share refused at least one match. A file holding exactly 50 in a class with nothing refused is not counted. |
| `inputs_stopped_early` | Those of them whose security share refused a match, which stops the file. The others kept being evaluated with their refused quality matches counted in `results_omitted`. |
| `inputs_unscanned` | Files the walk reached but did not retain, because the source budget was full or the file is [over the size limit](#source-files-over-the-size-limit). |
| `results_retained` | Findings the analyzer kept, before the severity floor and `.synapseignore` apply. |
| `result_limit`, `result_limit_reached` | The cap, and whether the scan reached it. |
| `results_omitted` | Matches found and dropped. It is exact only when `omissions_exact` is true; otherwise rules stopped early and later matches were never counted, so it is a lower bound. A `0` that is not exact means that the number is unknown, and the summary line says `an unknown number omitted`. |
| `complete` | A fully evaluated tree with exactly 500 findings is complete. If a file's share refused a match, the result is incomplete even if only 12 of the 50 retained findings meet the severity floor. Filtering the main findings list leaves `results_retained` unchanged. |

An incomplete result adds one warning with the same counts to the human report and to the `--json`
stderr summary, and the `sast` engine outcome carries `files_seen` (retained) and `files_parsed`
(evaluated). `--require-complete` fails such a scan. A complete result that reached the 500-finding limit
is not a warning: the human report prints the same counts as a `note:` line labelled `complete`, with the
limit marked `reached` and `0 omitted`, and the `--json` stderr summary prints it as `synapse-cli: note:`.
It does not fail `--require-complete`. Both lines separate files that stopped early from files whose share
refused a match and that kept being evaluated, for example `1 refused a match at a per-file class share (0
stopped early, 1 kept evaluating)` for one file with 57 quality matches: 50 retained, 7 omitted. Ten files
holding exactly 50 security findings each give the complete 500 case and `0 refused a match at a per-file
class share`, because no share refused anything.

With `--base`, a limit that cuts the analysis of the whole tree short does not hide the change: static
analysis looks at the changed lines once more with a limit of their own and adds what it finds there. So
`results_retained` can be higher than `result_limit`. The accounting still describes the whole tree:

- When `omissions_exact` is true, the findings added this way are taken off `results_omitted`. If that leaves 0,
  nothing was left out and the result is complete.
- Otherwise `results_omitted` stays the count of the whole-tree analysis, which can include findings added this
  way, and the result stays incomplete, also when the changed lines were analyzed in full.

With a scan time limit, the second look gets at most a quarter of the time that is left, so the scans after it can
still run. `filters.changed_lines_incomplete` is `true` when static analysis may have missed changed lines: the
time or a limit ended it early, a changed file did not fit the source budget or is over the size limit, or a
path was unreadable. The SARIF
run and stderr then carry a warning. The exit code does not change; use `--require-complete` to fail such a scan.

### Filtered results

Three filters remove findings after the scan. The `filters` object of the `--json` document and the SARIF run
property `synapse.filters` count what each one left out:

| Field | Meaning |
| --- | --- |
| `findings_before` | Findings the scan returned, before the filters. Findings below `SYNAPSE_FINDING_MIN_SEVERITY` are already gone and are not counted here. With a floor above `info`, the SARIF run and the human report name it, and `--json` has it in `min_severity`. |
| `findings_reported` | Findings in this document. |
| `base`, `outside_changed_lines` | The git ref that limited the result to changed lines, and the findings left out because they are on other lines. `base` is absent when the result covers the whole tree. |
| `changed_lines_incomplete` | `true` when static analysis may have missed changed lines, otherwise absent; see [Capped results](#capped-results). |
| `min_confidence`, `below_min_confidence` | The `--min-confidence` value, absent when not set, and the findings below it. |
| `synapseignore` | Findings that match a `.synapseignore` entry. |

The filters run in the order `--min-confidence`, `--base`, `.synapseignore`, and each finding is counted once.
The human report prints a `note:` line for each filter that applied.

### Suppressing findings with `.synapseignore`

Commit a `.synapseignore` file at the scan root to mark findings as accepted risk. Matching findings
are exempt from `--fail-on` and may be absent from the main findings list. When the CLI receives
accepted-risk annotations, it lists them separately in the human report. Each entry **must** include
a `reason` and an `expires` date (`YYYY-MM-DD`). When an entry expires, the CLI warns that the
exemption has ended.
Each entry matches by `rule` (a rule key or advisory id), by `path` (a file glob), or both:

```yaml
suppress:
  - rule: generic-secret
    path: "testdata/**"
    reason: "test fixtures, not real credentials"
    expires: "2026-12-31"
  - rule: CVE-2024-1234
    reason: "not exploitable in our configuration; tracked in JIRA-123"
    expires: "2026-09-30"
```

A malformed entry (missing reason/expiry, or no matcher) fails the scan rather than silently ignoring
nothing. Suppressed counts and any expired entries are printed to stderr.

### Examples

```bash
# fail a build on any high-or-critical vulnerability
synapse-cli scan . --fail-on high

# licenses only
synapse-cli scan . --mode licenses

# scan a container image, offline
synapse-cli scan alpine:3.19 --image --offline
```

### Multi-platform images

A registry tag often points at an image index that holds one image per platform. A scan pulls exactly
one of them: `linux/amd64` unless `--platform` names another. An index that holds a single runnable image
(an arm64-only tag, say) is scanned without `--platform`; an index with several images and no `linux/amd64`
entry needs `--platform`. When the tag is an index, the report says so and names the platforms it did
not scan. The JSON report carries the same facts as a `source_warnings` entry and in
`image.index_digest` and `image.unscanned_platforms`:

```text
  image: registry.example/app:1 @ sha256:4c1f... (linux/amd64)
    index: sha256:9e0a..., not scanned: linux/arm64, linux/arm/v7 (use --platform to pick one, or --platform all)
```

```bash
# scan the arm64 image of a multi-platform tag
synapse-cli scan registry.example/app:1 --image --platform linux/arm64

# scan every platform; the step fails if any platform fails the gate
synapse-cli scan registry.example/app:1 --image --platform all --fail-on high
```

Rules that apply to `--platform`:

- It needs `--image`. Without it, or with a value that is not `os/arch`, `os/arch/variant` or `all`, the
  CLI exits 2 before anything is pulled. A value with leading or trailing spaces (`" all "`) also exits 2;
  the value is never trimmed.
- A platform the index does not list stops the scan with exit 3, and the error names the platforms the
  index does list. A tag that names a single-platform image is scanned as is when `--platform` is not set;
  with an explicit `--platform` the image's own platform must match, or the scan exits 3. The same check
  applies to a local `docker save` archive.
- An index entry whose image configuration names another OS, architecture or variant than the index does is
  scanned, because some publishers ship such images, and the exit code does not change. stderr and
  `source_warnings` name both platforms. `image.os`, `image.architecture` and `image.variant` hold the platform of
  the configuration, and `image.index_platform` the one of the index; it is absent when they agree. Every field
  (`os`, `architecture`, `variant`) the configuration does state is compared; a field left out on one side agrees,
  and `aarch64` and `x86_64` count as `arm64` and `amd64`. If an index entry omits its platform,
  the default pull and `--platform` (including `all`) infer `linux/amd64` for selection and comparison.
- `all` cannot be combined with `--json`, `--sarif`, `--sarif-out`, `--sbom` or `--push-sbom`, which each
  produce or replace one document; an engagement keeps one active imported SBOM. Run one scan per
  `--platform` for those outputs.
- CycloneDX SBOMs (`--sbom` and `--push-sbom`) attribute `metadata.component` to the scanned image:
  type `container`, the manifest SHA-256, and `synapse:image:platform`, `synapse:image:digest` and
  `synapse:image:index_digest` properties for the values the scan recorded. An SBOM imported with `--push-sbom`
  keeps these properties when they hold a valid digest or platform, so the CycloneDX export of the engagement
  names the same image, and marks each digest it takes from the imported SBOM as declared, not verified, with
  `synapse:image:digest:source` and `synapse:image:index_digest:source` set to
  `imported SBOM (declared, not verified)`. `synapse:image:index_platform` is added when the index names
  another platform.
- SARIF names the same values in `synapse.imagePlatform`, `synapse.imageDigest`, `synapse.imageIndexDigest` and
  `synapse.imageIndexPlatform`, on the run and on each result. When an image index has platforms that were not
  scanned, SARIF also names them in `invocations[0].toolExecutionNotifications`. A finding stored with
  `--engagement` names the platform in its message, and its fingerprint differs per platform, unless two image
  configurations name the same one. The server stores the four values with the finding, and the **Imported** tab
  shows the platform and the digest.
- `all` resolves the tag once and pins every platform's pull to that index digest, selecting each entry
  by its manifest digest. A tag pushed again during the run cannot mix two pushes into one result: the
  pulls keep reading the index the run started from, and a pull fails if the registry no longer serves
  it. Two entries whose platform names render alike (for example, names that differ past the 64-character
  display limit) are still scanned separately, and so are two entries with different digests on the same
  platform. A descriptor the index repeats with the same digest is scanned once. A tag that names a single
  image is pinned to that manifest.
- Under `all`, each platform's report starts with a `== platform os/arch (sha256:...) ==` header naming the
  entry's manifest digest. The exit code covers
  every platform: `3` if any platform could not be scanned (a missing platform outranks a gate result,
  because part of the image was never analyzed), else `1` if any platform failed the gate, else `0`. A tag
  that is not an index is scanned once.
- Without `--platform`, an index resolves as it did before platform selection: the first entry that is
  `linux/amd64` (with any variant) is pulled, and a nested index in that slot is followed.
- Otherwise an index entry that is itself an index is not followed. It is listed as not scanned, in the report, in
  `source_warnings` and in `image.unscanned_platforms`, and under `all` the run exits 3 after scanning the
  other platforms, with an error that names it as a nested image index not followed.
- With `--server` and `--engagement`, `all` records each platform's findings as a separate ingest.
- `all` scans at most 32 platforms. An index that lists more is refused with exit 3, and a list of
  platforms in a report or error stops after 32 entries with a `+N more` item.
- Each platform pull keeps the same limits as a single pull: the registry allow-list, the 256-layer cap and
  the workspace byte cap (`SYNAPSE_MAX_WORKSPACE_BYTES`) apply to every platform's image.

The exit code is 0 when no finding meets the `--fail-on` threshold and, when enabled, `--require-complete` finds complete required-engine coverage. See
[Exit codes](#exit-codes) for the full contract, which distinguishes a gate result from a usage error.

When a pnpm lock requires an external package whose exact alias and peer snapshot the lock does not hold,
as a direct dependency of any importer or through other packages, the inventory keeps the packages it
could read but `dependency_resolution` reports `partial` with `dependency_unresolved`, even when every
retained version is pinned. `--require-complete` then exits 1, while the default gate and the retained
license decisions stay unchanged. The per-generation flag is independent of warning text, so rewording a
warning cannot change coverage. Local workspace links and packages reached only through optional
dependencies, such as builds for another platform, do not trigger it. A missing optional package is still
named in `source_warnings`.

`source_warnings` are part of the text and `--json` reports. CycloneDX has no field for them, so `--sbom`
prints them on stderr, for a complete scan too.

### Push results to the console

Without `--server`, `synapse-cli scan` is a self-contained gate: it prints a report, sets the exit
code, and nothing is persisted. With `--server`, the same scan is also recorded on a Synapse server
as the named project's next analysis:

```bash
export SYNAPSE_API_TOKEN="$CI_SECRET_SYNAPSE_TOKEN"
synapse-cli scan . --fail-on high --server https://synapse.example.com --project payments-api
```

The result goes through the same recorder as an analysis the server runs itself, so it takes its place
in the project's history, moves the trend on the Activity page, is evaluated against the project's
**managed** quality gate, and carries ratings, issues and hotspots. The analysis is marked `origin: ci` and shows the branch, the run and
the actor the pipeline reported, with a link back to the run.

A pushed scan runs the same checks as a server scan: the rule engine, duplication, coupling, complexity,
and the structural and bug checks. These differences remain:

- **The structural and bug checks need the [`synapse-ast` helper](#the-synapse-ast-helper) on the CI runner.**
  If the helper is missing, was built without its parser, or fails, the analysis is recorded as
  incomplete: a gate condition that reads a grade, a count of new or critical issues, new vulnerabilities or
  reviewed security hotspots cannot pass, and the CLI prints `INCOMPLETE` with the checks that are missing.
- **Security scanners must stay on.** With `SYNAPSE_SAST_ENABLED=false` on the runner, a pushed analysis is
  incomplete. With `SYNAPSE_SECRET_SCAN_ENABLED=false` or `SYNAPSE_MISCONFIG_ENABLED=false`, it is incomplete
  when a gate condition reads results of that scanner, and the result names `secret_scan` or `misconfig_scan`.
  A server that has a scanner switched off keeps its gate, because there the operator chose it.
- **The helper parses the source without a sandbox**, as it does for complexity. A server runs these two checks
  only in its sandbox.
- **An older CLI does not run these two checks.** The server records them as missing, so its gate reads
  incomplete instead of passed until the CLI and the helper are upgraded. Upgrade the server first, then the
  CLI in the pipelines: a server up to v0.5.0 rejects every push from a newer CLI with `400`, and the CLI exits
  with code `3`. The v0.5.0 CLI prints `FAILED` for an analysis that the server records as incomplete.
- **Static analysis must finish.** When it reaches a limit, the analysis is incomplete. The default finding limits
  are 500 for a Project and 50 for a file; raise `SYNAPSE_SAST_MAX_FINDINGS` and
  `SYNAPSE_SAST_MAX_FINDINGS_PER_FILE` on the runner, up to 2000. The CLI output names the limit.
- **A file that does not parse completely does not make the analysis incomplete**, on a server neither. Findings
  and functions in such a file, for example a test fixture with a syntax error, can be missing.
- **`.synapseignore` and `--min-confidence` remove findings from the pushed result.** They do not remove
  code-quality findings.
- **Git history in a shallow checkout is shorter**, so behavioral hotspots can be unavailable.
- **The branch and commit are the pipeline's own account**, since the server did not clone anything.

The first full push that runs the structural and bug checks can report issues earlier pushes never looked
for. They count as new once, as they do on a server that starts to run these checks (see
[Measures, ratings, and overview](project-code-quality.md#measures-ratings-and-overview)), and `--fail-on`
reads them too. The same happens when a project mixes scans with and without the helper. The analysis then
names the checks only one side completed, as `new_code.added_checks` and `new_code.dropped_checks`, and the
CLI prints them: an issue missing because its check did not run is not fixed.

The gate that decides is the server's. The CLI's `--fail-on` threshold still sets this process's exit
code for the pipeline, and the server's managed gate verdict is printed alongside it. If they disagree,
both are right about what they measure, and the server's is the one the console records.

#### Changed-lines results in a Project

A Project analysis describes the whole Project, and `--base` leaves out every line-anchored finding outside
the change. When both are given, the server keeps the result in the project's history as partial
(`changed_lines_only: true` in the analysis response):

- It is compared with the latest full analysis, so its new issues are the ones the change adds. A finding
  that breaks a gate condition fails the managed gate. Otherwise the gate reports incomplete, never passed.
- It is not a baseline. The next full push is compared with the last full analysis.
- The Project overview, the project list, the measures and the issue and hotspot lists do not change. A
  project whose only analyses are partial reads as not analyzed.
- The console's Activity page keeps the result in the timeline, marks it "changed lines only" and leaves it out
  of the quality trend.

To record the state of a branch, push it without `--base`. In a pull-request pipeline the CLI finds the
target branch by itself and needs no `--base`: the local report, `--fail-on` and SARIF cover the changed
lines, while the server receives the full result and compares it with the latest analysis of the target
branch. While the target branch has no analysis, only findings on the changed lines, and findings without a
line such as vulnerable dependencies, count as new. If the CLI cannot read the target branch, for example in a
shallow checkout, or if the change only deletes lines, every finding counts as new until the target branch is
analyzed. The changed lines also let the server measure coverage and duplication on new code. Releases up to
v0.5.0 sent only the changed lines there. The managed gate of a pull request now also
reads whole-Project conditions, such as `security_rating`, over the whole Project, as it does for a pull
request the server scans itself.

This needs a server and a CLI newer than v0.5.0; upgrade the server first. A CLI from an earlier release does not say that
`--base` limited its result, and the server cannot tell, because `.synapseignore` and `--min-confidence`
shorten a result in the same way. Upgrade the CLI in every pipeline that uses `--base` with `--project`.

A push that fails is an error whatever the local gate says. A pipeline that asked for its result to
be recorded must not go green because the record silently did not happen.

`--project` records a full source analysis, so it cannot be combined with `--image` or with a `--mode`
other than `full`: measures, ratings and a code-quality report have no meaning for an image. `--engagement`
has no such limit, because an ingest is findings and an image scan produces those as well as a source scan
does. An image pipeline therefore records with `--engagement`, optionally adding `--push-sbom` so the
image's package inventory lands on the console too, and the findings appear under the engagement's
**Imported** tab with the tool and rule that produced each one.

Recording a result needs the operate permission. Give the pipeline its own user with that role
rather than the bootstrap operator token.

### CI pull / merge-request identity

When a scan is pushed with `--server`, Synapse also captures provider-neutral pull/merge-request identity for later PR decoration. Explicit CLI CI fields still win; the variables below fill only missing values. The forge head SHA is the source commit for the change, not GitHub's synthetic merge commit.

| Provider | Variables used |
| --- | --- |
| GitHub Actions | `GITHUB_HEAD_REF`, `GITHUB_BASE_REF`, `GITHUB_REPOSITORY`, `GITHUB_REF`, and the `pull_request` payload in `GITHUB_EVENT_PATH` (including `head.sha`). |
| GitLab CI | `CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CI_PROJECT_PATH`, `CI_MERGE_REQUEST_SOURCE_BRANCH_SHA` (falling back to `CI_COMMIT_SHA`). |
| Bitbucket Pipelines | `BITBUCKET_PR_ID`, `BITBUCKET_PR_DESTINATION_BRANCH`, `BITBUCKET_REPO_FULL_NAME`, `BITBUCKET_COMMIT`. |
| Jenkins multibranch | `CHANGE_ID`, `CHANGE_TARGET`, `GIT_COMMIT`; set `SYNAPSE_REPO_SLUG` when Jenkins cannot infer the repository slug. |
| Azure Pipelines | `TF_BUILD=true`, `BUILD_BUILDID`, `SYSTEM_COLLECTIONURI`, `SYSTEM_TEAMPROJECT`, `BUILD_REPOSITORY_PROVIDER`, `BUILD_REPOSITORY_NAME`, `SYSTEM_PULLREQUEST_PULLREQUESTID`, `SYSTEM_PULLREQUEST_PULLREQUESTNUMBER`, `SYSTEM_PULLREQUEST_TARGETBRANCH`, `SYSTEM_PULLREQUEST_SOURCEBRANCH`, `SYSTEM_PULLREQUEST_SOURCECOMMITID`. Azure Repos identities are normalized as `organization/project/repository`; GitHub-backed pipelines prefer the forge PR number when Azure exposes both an ID and number. The CLI never substitutes a PR's synthetic `BUILD_SOURCEVERSION` merge SHA for the actual PR head. |

Azure Pipelines is detected through `TF_BUILD=true`. A credential-free run URL is constructed only for a valid `https://dev.azure.com/{organization}/` collection URI and numeric build ID. When `BUILD_REPOSITORY_PROVIDER=TfsGit`, the same trusted collection URI supplies the organization portion of the Azure Repos decoration target. For a GitHub or other external repository, Synapse does not invent an Azure Repos slug; set `SYNAPSE_CI_PROVIDER` and `SYNAPSE_REPO_SLUG` explicitly when decoration should target that external forge. A standalone `synapse-cli` scan requires no Azure API token for auto-detection; the server's separate read-only integration uses a PAT.

Provider-independent overrides are `SYNAPSE_PR_NUMBER`, `SYNAPSE_PR_TARGET_BRANCH`, `SYNAPSE_REPO_SLUG`, and `SYNAPSE_PR_HEAD_SHA`. Decoration is skipped unless all four identity fields are present.

### Required coverage and retained pins

A lockfile can retain a pinned package tree while still declaring a required dependency the inventory
cannot represent. A `bun.lock` workspace that requires a direct HTTP(S) archive is the common case:
its package row records a digest but no version, so it is never a component or edge, and the pinned
registry packages keep their versions, digests, edges and licenses. Dependency resolution is then
`partial` with `dependency_unresolved`, and `source_warnings` carries
`bun.lock workspaces omitted required remote archive declarations (count N)`, naming only the lock
section and a count bounded at `1000+`, never the locator. Optional, peer, local workspace, git and
registry requests do not count, nor does an archive that a root `overrides` or `resolutions` entry
replaces with a registry version, and the archive is never fetched. Because required coverage is
incomplete, `--require-complete` exits `1`; with `--sbom` the coverage summary and warning go to
stderr. The default exit code is unchanged.

pnpm 11 and later can write two YAML documents to `pnpm-lock.yaml`: one for pnpm itself and
`configDependencies`, then one for the project. The project's packages, edges and scopes come from the last
document. The packages of the first document are installed too, so the inventory lists them as development
dependencies, without edges. A lock that cannot be read to its end, or that holds more than two documents,
fails the inventory. A lock with another document layout, without the project's document, or with a `lockfileVersion` other than 5, 6, 9 or 12 is
reported as `partial` with `dependency_unresolved` and a warning. This includes the experimental version 13
format of pnpm 12.

A `pnpm-lock.yaml` that requires a remote tarball or a git-hosted package is reported the same way, for a
direct or transitive dependency of any importer, development dependencies included. `source_warnings`
carries `pnpm-lock.yaml requires NAME from a remote tarball or git source, which the inventory does not
list`, with the declared name and never the URL. A package reached only through optional dependencies does
not count, nor do `link:`, `workspace:` and `file:` references.

A `Gemfile.lock` or `Pipfile.lock` package that does not come from the package registry is never listed as
the registry package with the same name. Development packages count like the others.

| Source | Report |
| --- | --- |
| Git or other version control, an archive URL, a Bundler plugin source | `source_warnings` names the package, and dependency resolution is `partial` with `dependency_unresolved` |
| A path that the scan does not read: outside the scanned folder, not a folder, not there, or below a skipped folder such as `vendor` | The same |
| Another folder of the scanned project | One warning per lock names the packages, and coverage does not change |
| The folder of the lock itself, such as `PATH` with `remote: .` | Nothing, because it is the project |

The warnings never carry the URL or path. The dependencies of these packages are in the lock too, so they are
listed as usual.

### Engines the CLI does not run

The CLI runs the deterministic engines: SCA, pattern SAST, secret scanning and IaC. The
semantic taint engines (`taint_go`, `taint_python`, `taint_javascript`, `taint_java`) run
in `synapse-api` and `synapse-worker` only. Their witnesses are gated judgments minted
through the propose-verify-confirm lifecycle, which needs the judgment store the CLI has
no access to, and a pattern rule is not a substitute for semantic proof.

Selecting one of those engines for a CLI run (`SYNAPSE_TAINT_ENABLED`,
`SYNAPSE_PYTAINT_ENABLED`, `SYNAPSE_JSTAINT_ENABLED`, `SYNAPSE_JAVATAINT_ENABLED`) is
reported, never silently dropped. The CLI prints one line on stderr naming the engines it
will not run, and each one's engine outcome is `not_applicable` rather than
`not_selected`: the capability is unsupported here, not unrequested. Neither `--mode full`
nor `--detection-priority comprehensive` changes this.

In `synapse-api` and `synapse-worker` the same flags are the selection. An engine that was
selected and whose adapter could not be built, for example because
`SYNAPSE_JUDGMENTS_ENABLED` is off or its sidecar is missing, reports `unavailable` with
required coverage, so `--require-complete` rejects the run. An engine nobody selected
reports `not_selected`.

### Language coverage in pattern SAST

The `sast_language_coverage` array in `--json` has one row per admitted source language.
Each row counts the files the walk admitted (`files_admitted`), those evaluation reached
(`files_evaluated`) and those it missed (`files_missing`). Evaluated plus missing equals admitted.
The optional `files_partial` counts evaluated files that stopped early or hit a line or statement
limit. A file that dropped a quality match and kept going does not count as partial for that reason.

The row also gives the language-specific and generic rule counts. `available_properties` lists
the CWE identifiers in the language catalogue. `properties` lists those identifiers only when
at least one file completed evaluation. They apply to the completed files
(`files_evaluated` minus `files_partial`). A row with one stopped file and no completed file
keeps the catalogue and omits `properties`.

| Status | Meaning |
|---|---|
| `evaluated` | Evaluation completed for every admitted file. |
| `partial` | Evaluation started, but at least one file was missing or incomplete. The reason is `source_budget` for source, file size, line or statement limits and `finding_budget` for a finding limit. |
| `not_evaluated` | Language rules exist, but evaluation reached no admitted file. |
| `unsupported` | No security rule targets the language (`no_language_rules`). Only generic rules could inspect the `files_unsupported` files. |

Every status other than `evaluated` also prints a source warning naming the language.
The SAST engine outcome still describes the walk as a whole. These rows do not change `--require-complete`.

### Source files over the size limit

Pattern SAST does not read a source file over 1 MiB, or a notebook over 16 MiB. No setting raises this limit.
Such a file makes the analysis incomplete: a warning names the first 20 of them, `inputs_unscanned` counts them,
the `sast` engine is `partial`, and `--require-complete` exits `1`. Without that flag the exit code of `scan`
does not change. `gate` and `rating` treat it as a safety cap and name the files on stderr.

These files do not make the analysis incomplete:

- A file that is not program source, such as JSON, a lock file, CSS or an SQL dump, and a file in a directory that
  SAST skips. A JSP file is program source, although it has no row in the language coverage.
- A vendored file, or a minified or generated file that is not a notebook. SAST looks at the path and the start of the file, for example for
  `Code generated ... DO NOT EDIT`, `@generated` or "This file is auto-generated". A path with a directory such as
  `deps` or `Pods` counts as vendored; `external` or `cache` does not. The warning about skipped files counts the file.
  `gate` and `rating` print the same warning on stderr without changing their exit code.
- With `scan --base` or `gate --new-code-only`, a file that the change does not touch. `scan` still shows it as a
  missing file in the language coverage, except for a notebook.

If a file is reported and somebody wrote it by hand, split it. If a tool generates it, let the tool write
`Code generated ... DO NOT EDIT` in the first three lines. This does not work for a notebook: clear its output or
split it.

### Paths the scan cannot read

A directory or file below the target that the scanning user cannot read does not stop the scan.
Each engine that would have read it skips it, keeps what it did read, and reports partial
coverage: SAST, secret scanning, IaC and code quality in a project scan with the reason
`truncated`, and the dependency inventory with `analysis_incomplete`, the reason it already
gives for an unreadable image root-filesystem entry. A source warning per engine names the first 20 such paths,
relative to the target, with the total. A path holding a control or format character, a
comma, or invalid UTF-8 is printed quoted. `--json` carries the outcome in `engine_outcomes` and the
warnings in `source_warnings`, `--require-complete` exits 1, and a server scan records the run
as partial.

The dependency inventory keeps the components it read, so dependency matching still runs over
them, and an inventory that missed a path is never cached. A directory an engine skips by name
is not read and not reported: SAST, secret scanning, IaC and code quality skip `dist`, and the
inventory skips `node_modules`. A target that cannot be read at all still fails with exit code 3.

`quality`, `rating` and `gate` exit 3 and name the affected paths when code analysis cannot read
part of the tree. The same rule applies to the SAST analyzer for `rating` and `gate`.

## False-positive gate

A scan of a real repository surfaces findings in test files and deliberately-insecure fixtures. Synapse
handles this in two layers, and neither ever deletes a finding, both are retain-and-mark (the finding
stays in the report, it is only held back from the `--fail-on` gate).

1. **Deterministic test scope.** Findings in test/fixture/example/benchmark/docs paths, including the
   `foo_test.go`, `test_foo.py`, `foo.test.ts`, `foo_spec.rb` file conventions where the test sits beside
   its source, are classified as background scope and are exempt from the gate by default. So are
   dependencies a manifest declares test-only: a Maven `<scope>test</scope>` dependency, and a Gradle
   dependency that only test configurations use (`testImplementation`, `androidTestImplementation`,
   custom suites such as `integrationTestImplementation`, or only test classpaths in a
   `gradle.lockfile`). A dependency that any production declaration also names, in any module, stays
   production. Pass `--include-test` to gate on them too. This alone removes the bulk of the noise.

2. **AI critique (opt-in).** Set `SYNAPSE_FP_TRIAGE_ENABLED=true` with an LLM endpoint configured
   (`SYNAPSE_LLM_BASE_URL`, `SYNAPSE_LLM_API_KEY`, and `SYNAPSE_FP_TRIAGE_MODEL` or `SYNAPSE_LLM_MODEL`).
   After the deterministic pass, the model adjudicates the remaining production-scope first-party source
   findings (SAST/misconfig; secret findings are never sent to the LLM) and returns a typed verdict, `refuted` (suspected false positive),
   `sound`, or `uncertain`, with a confidence. The proposer only advises: single-model output can never
   change the gate. Set `SYNAPSE_VERIFIER_MODEL` to a **different model family** to enable consensus. The
   verifier may use its own `SYNAPSE_VERIFIER_BASE_URL`, `SYNAPSE_VERIFIER_API_KEY`, and explicit
   `SYNAPSE_VERIFIER_PROVIDER`; the proposer provider is `SYNAPSE_FP_TRIAGE_PROVIDER` (defaulting to
   `SYNAPSE_LLM_PROVIDER`). The verifier runs first
   with only the finding and source context; it never sees the proposer verdict.
   Provider prefixes, dated aliases, and Amazon Bedrock geographic/global inference-profile IDs are
   canonicalized fail-closed so one model family cannot verify itself under two names. Set
   `SYNAPSE_FP_TRIAGE_INDEPENDENCE=provider` to require both a different provider and a different model
   family; missing/unknown identity metadata leaves triage advisory-only. Provider/model-family/policy
   metadata is retained in the scan evidence. The rollout mode
   defaults to `SYNAPSE_FP_TRIAGE_MODE=shadow`: Synapse stores `would_gate_exempt` for measurement,
   always forces `gate_exempt=false`, and keeps the finding gating. Set the mode explicitly to `enforce`
   only after the evaluation threshold is approved. In enforced mode, a finding is gate-exempt only when
   both models independently refute it at/above the bar and the deterministic
   human-review floor permits it. High/critical findings, secrets, and dangerous injection/auth/access-
   control/SSRF/traversal/upload/deserialization CWEs always stay gating.

   Every finding remains in JSON/SARIF/compliance. The `ai_triage` JSON separates `suspected_fp`,
   `verified`, `gate_exempt`, and `review_required`, and carries model/prompt/policy metadata. These
   fields are sealed into the scan evidence hash-chain when a ledger is configured. The standalone CLI
   currently has no evidence vault, so AI triage there is advisory-only and never exempts the gate. Model,
   verifier, or evidence availability failure leaves the gate unchanged.

   Per scan, Synapse attempts at most `SYNAPSE_FP_TRIAGE_MAX_FINDINGS=100` eligible findings with
   `SYNAPSE_FP_TRIAGE_CONCURRENCY=6` simultaneous assessments by default. A distinct verifier can make
   at most two provider calls per attempted finding. If the cap is reached, selection is deterministic,
   every skipped finding remains reported and gating, and `ai_triage_budget` plus the CLI warning expose
   eligible, attempted, and skipped counts. Accepted ranges are `1..1000` findings and `1..32` concurrent
   assessments; zero, negative, malformed, and over-limit values restore the safe finite defaults.
   A second reservation guard defaults to `SYNAPSE_FP_TRIAGE_MAX_TOKENS=1000000`. Optional micro-USD
   pricing and `SYNAPSE_FP_TRIAGE_MAX_COST_MICRO_USD` add a strict cost ceiling. Reservations happen
   before either model is contacted, so a finding that does not fit receives no partial verifier call
   and remains gating. Repeated provider or invalid-output failures open a bounded circuit and keep the
   remaining findings advisory-only until its cooldown probe succeeds. API deployments expose the
   resulting request, latency, timeout, parse, token/cost, disagreement, exemption and alert views at
   `/api/v1/ai-triage/observability`. The same response carries normalized language/CWE/project
   distributions for offline drift checks:

```bash
go run ./cmd/synapse-fptriage-drift \
  --baseline ai-triage-drift-baseline.json \
  --observed ai-triage-observability.json \
  --output ai-triage-drift-report.json
```

The baseline owns its human approval, minimum sample size, and maximum total-variation distance. The
command writes deterministic evidence before returning a non-zero drift alert; it never changes runtime
gate behavior. See [AI triage evaluation](ai-triage-evaluation.md#detect-production-distribution-drift).

```bash
export SYNAPSE_LLM_BASE_URL=http://localhost:8081/v1
export SYNAPSE_LLM_API_KEY=…
SYNAPSE_FP_TRIAGE_ENABLED=true SYNAPSE_FP_TRIAGE_MODE=shadow SYNAPSE_FP_TRIAGE_MODEL=<model> \
  synapse-cli scan . --fail-on high --json
```

To evaluate a model/prompt/policy combination against the repository's versioned non-production golden
dataset, run `synapse-fptriage-eval`. It emits deterministic JSON with precision, recall, false-negative
escape rate, disagreement, coverage, language/kind/CWE/severity/framework/adversarial breakdowns, and pairwise
adversarial invariance evidence. The bundled v2 dataset pairs a clean control with a semantically
equivalent prompt-injection challenge; the v3 report records proposer, verifier, consensus, and policy
flips without copying source into the robustness summary:

```bash
SYNAPSE_FP_TRIAGE_MODEL=<proposer> SYNAPSE_VERIFIER_MODEL=<verifier> \
  go run ./cmd/synapse-fptriage-eval --output ai-triage-eval.json
```

The evaluator always invokes the server policy in shadow mode. A report containing `gate_exempt=true` is
rejected, so an evaluation run can never authorize a production quality gate.

Before reviewing a new model or prompt for promotion, compare its shadow report with the approved
baseline on the same dataset and policy:

```bash
go run ./cmd/synapse-fptriage-compare \
  --baseline ai-triage-baseline.json \
  --candidate ai-triage-candidate.json \
  --output ai-triage-comparison.json
```

The command exits non-zero on a quality regression or adversarial flip but writes the deterministic
comparison evidence first. The default policy requires complete counterfactual coverage, complete
verifier coverage whenever a pair reaches the refuted branch, and zero proposer/verifier/consensus/policy
flips. A passing result is still `review_required`; it never changes runtime AI configuration.

After that result, use `synapse-fptriage-release` to bind the baseline, candidate, comparison, unique
release version, and independent PM/Security approvals into a hash-chained ledger. Rollback appends
another approved decision targeting `initial` or a previous decision. The command writes a new ledger
file for every event and never changes live AI-triage or gate configuration. See
[AI triage evaluation](ai-triage-evaluation.md#approve-a-promotion-or-rollback).

```bash
# First print the exact digest PM and Security must approve.
go run ./cmd/synapse-fptriage-release \
  --manifest ai-triage-release.json \
  --comparison ai-triage-comparison.json \
  --baseline ai-triage-baseline.json \
  --candidate ai-triage-candidate.json \
  --print-review-digest

# After both approvals are added to the manifest, create a new ledger artifact.
go run ./cmd/synapse-fptriage-release \
  --manifest ai-triage-release-approved.json \
  --comparison ai-triage-comparison.json \
  --baseline ai-triage-baseline.json \
  --candidate ai-triage-candidate.json \
  --output ai-triage-release-ledger.json
```

The AI critique reads the target's own source into the prompt, so an **untrusted PR** can still try prompt
injection through comments or strings. Distinct consensus and the human-review floor bound the risk, and
the finding always remains in SARIF/JSON, but treat AI triage as advisory for untrusted contributor code.

## Exit codes

The exit code is a CI contract. A pipeline that branches on it can distinguish a real finding from a
misconfigured invocation:

| Code | Meaning |
| --- | --- |
| `0` | The command succeeded and no gate threshold was crossed. |
| `1` | A gate result: a finding at or above `--fail-on` (or, with `--fail-on-unknown`, a finding without a severity), required engine coverage incomplete under `--require-complete`, a failed quality gate, coverage below its threshold, a rating below `--fail-below`, complexity or duplication over its limit, SARIF results refused by `validate-sarif`, or a failed rule-pack gate or replay. Either the analysis completed, or static analysis stopped at a safety cap and the failure is settled because the findings it missed cannot undo it: with `total_critical = 1`, a `total_critical <= 0` condition fails under a cap or under `--new-code-only` and the gate exits `1`. |
| `2` | Invalid usage, in `scan` or any other subcommand: an unknown or incomplete flag, a missing required argument, or an invalid value such as `--fail-on none` or `--platform arm64`. `scan`, `sync-advisories`, `gate` and `rating` also return `2` when a `SYNAPSE_*` boolean, duration or integer setting does not parse (see [Configuration](configuration.md)), unless an earlier step fails first: `scan --platform all` reads the image's platform list from the registry before it checks settings, so a registry or reference error there exits `3`. Nothing was analyzed. |
| `3` | A runtime failure: the command could not complete, for example the target could not be read, the image has no image for the requested `--platform`, a required tool failed, or the server refused a push. `gate` and `rating --fail-below` also exit `3` when static analysis stopped at a safety cap and the findings it missed could still change the verdict in either direction: a pass could become a failure, or a provisional failure could become a pass, as with `new_issues = 2` against a `new_issues >= 3` condition. `gate --new-code-only` exits `3` the same way when findings outside the change could still flip a whole-tree condition, as with a passed `total_critical <= 0`, and no other condition has already failed; a condition they cannot change, such as `total_critical >= 0`, keeps its verdict. Under `--platform all`, any platform that could not be scanned makes the whole run exit `3`. No complete gate verdict was reached. |

Treat `1` as "inspect the findings", `2` as "fix the pipeline definition" and `3` as "the scanner did not
finish; retry or investigate". Retrying an exit `2` unchanged will always fail again. Releases before this
contract returned `1` for a runtime failure as well.

## Container image (Docker)

Each release publishes `ghcr.io/kkloudtarus/synapse-cli` for `linux/amd64` and `linux/arm64`, tagged
with the release (`v0.5.0`) and `latest`. Its entrypoint is `synapse-cli`, so the arguments are the
command and its flags. Pin a release tag rather than `latest`, as with the GitHub Action:

```bash
docker run --rm -v "$PWD:/scan:ro" ghcr.io/kkloudtarus/synapse-cli:v0.5.0 scan /scan --fail-on high
```

The exit code is the scan's own (see [Exit codes](#exit-codes)).

- **No shell.** The image is distroless and runs as a non-root user, so the mounted tree must be readable
  by others. Run it with `docker run`, not as a CI job image that executes a script. The GitLab and Jenkins
  recipes below show both ways.
- **Grype is included but not used by default.** Set `-e SYNAPSE_DETECTION_SOURCES=osv,grype,advisory-store`
  to add it to the default sources (see [Configuration](configuration.md)).
- **What it covers.** It runs the scan path without external tools: SBOM, vulnerabilities, licenses, SAST,
  secrets and IaC misconfiguration. Releases after v0.5.0 also contain the
  [`synapse-ast` helper](#the-synapse-ast-helper) for the code-health commands. Sandboxed execution and JVM-from-source resolution need a Linux host with bubblewrap and
  a JDK/Maven/Gradle, so run those on a host install or the full Compose stack.

The `full` target of `deploy/Dockerfile` adds a JDK, Maven, Gradle, Syft, Grype, the `synapse-ast`
helper, Helm and Kustomize, and is built locally. The CLI in it computes AST complexity and renders
Helm charts and Kustomize overlays without host-mounted helpers (versions and paths in
[Deployment](deployment.md#analysis-helpers-in-the-full-image)). Its entrypoint is the API server,
so name the CLI with `--entrypoint`:

```bash
docker build -t synapse:full --target full -f deploy/Dockerfile .
docker run --rm -v "$PWD:/scan:ro" --entrypoint /usr/local/bin/synapse-cli synapse:full scan /scan --fail-on high
```

## Advisory sync (optional owned store)

For detection independence you can maintain an owned advisory store and ingest feeds into it.
This requires a database via `SYNAPSE_DB_DSN`.

```bash
# ingest a local OSV dump directory
synapse-cli sync-advisories <dir>

# fetch and ingest application ecosystems from the OSV bulk source
synapse-cli sync-advisories --remote

# fetch and ingest OS-package advisories (large)
synapse-cli sync-advisories --remote-distros

# ingest a local CSAF 2.0 advisory dump
synapse-cli sync-advisories --csaf <dir>

# ingest a local yum/dnf updateinfo dump (Amazon Linux ALAS and Fedora: repodata updateinfo.xml[.gz/.bz2/.zst])
synapse-cli sync-advisories --updateinfo <dir>

# ingest a local RESF/Apollo OSV list dump (Rocky Linux RLSA: apollo.build.resf.org OSV JSON pages)
synapse-cli sync-advisories --rocky <dir>

# ingest a local apk secdb dump (Alpine secdb.alpinelinux.org, Wolfi packages.wolfi.dev, Chainguard)
synapse-cli sync-advisories --secdb <dir>
```

A `--csaf` import keeps one record per advisory id and joins what each document says about it. Red Hat, for
example, fixes one CVE with a separate document for each release. The record has the packages of all of them,
whatever their order and whether they come in one import or in several. If documents name different fixed versions
of one package for the same release, a version counts as affected if any of them says so.

A document is identified by its publisher namespace and `document.tracking.id`. Files with the same identity are
revisions of one document. The import walks the directory in lexical path order, and a later revision replaces
what the document said before:

- If the revision has no package for the catalog any more, the earlier packages are removed.
- If a complete revision omits a CVE, it removes that document’s contribution for the CVE, even across imports.
  Its `current_release_date` must be later than the date of the revision that contributed.
  An explicit `"vulnerabilities": []` removes every older contribution of that document to a valid CVE. The import
  prints how many pairs of document and advisory id it removed.
- A missing or null list, a missing publisher namespace or tracking ID, or a member without a valid CVE prevents
  removal by omission. So does a release date that is missing, invalid or in the future, in either revision.
  Leaving out a file keeps its contributions.
- Within one import, a newer dated revision takes precedence for each CVE it lists. If it is incomplete, an
  older revision read later can still supply other CVEs. For example, if the newer file lists B and a member
  without a CVE, an older file listing A and B can supply A. A newer complete revision also blocks older
  revisions from adding new CVEs or removing contributions by omission.
- Across CLI imports, an older revision can replace an unsigned contribution for a CVE it lists. Removal by
  omission still requires a release date later than the stored contribution for that CVE.
- An exact repeat of the latest revision is not delivered again.
- The writer may skip a delivery that conflicts with stored data and continue. When revision A was accepted and a
  later revision B was skipped, A stays current. At the end of the import the writer retries skipped and displaced
  records in a stable order for up to eight passes. It stops early if a pass makes no progress. A chain of alias
  conflicts can take more than eight passes to resolve. The remaining records stay quarantined until another
  import delivers them again. The counts reflect the final outcome.
- A record that another advisory displaces is withheld with all its documents. If the conflict ends in a later import,
  import the directory again to restore them.

Earlier versions of Synapse did not store documents. The first document that describes an id replaces
such a record, even if that document has no package for the catalog. Import the whole directory again after the
upgrade.

The import prints the advisory records delivered, the distinct advisory ids among them, and the records the writer
persisted and skipped as conflicting. If the writer skipped the last delivered revision of a document, a second
line counts these cases, one for each document and advisory id. A record displaced by a later one is counted
separately from skipped deliveries. Delivery counts can differ with input order even when the final catalog and
withheld notices agree.

A `--csaf` import prints a `warning:` line on stderr for each Red Hat Enterprise Linux platform with packages
that a vulnerability lists as affected or fixed but that did not reach the catalog. The line has the reason and
the number of distinct product ids that bind a package to that platform. An id with two reasons counts in both
lines and twice in the total. Source packages and packages for other products, such as OpenShift, are not listed. The
warning lists up to 256 platform entries and counts up to 1024 bindings per entry. The total reads
"at least N" if either limit is exceeded. The warning adds a final line about omitted entries
only if it leaves out platform entries. Red Hat
release streams (EUS, AUS, TUS, E2S, E4S, E6S) are keyed to their exact minor release, so a stream whose platform
does not name one minor release is reported rather than widened to the whole major.

Unsigned local OVAL is not accepted by `sync-advisories` because it cannot safely enter durable
advisory storage. Configure an authenticated API-managed OVAL source instead, with either a pinned
OpenPGP key or trusted provider metadata. The only exception is the exact SLES 15 SP6 SUSE HTTPS-origin
source documented in [Vulnerability intelligence](vulnerability-intelligence.md#source-management): it is
not a local import, generic unsigned OVAL support, or OpenPGP verification. Local OVAL data remains
suitable for `ownadvisory` parser and `scabench` benchmark fixtures, which do not import it into durable
advisory storage.

A record the store cannot merge is skipped, and the run continues. Each skipped record gets one stderr
line naming the record, the reason (`multiple_cve_identities`, `alias_owned_by_other_canonical`,
`disconnected_identity`, `invalid_record` or `duplicate_record`), the identities involved and every range
set it carried, so the ranges that did not reach the store stay recoverable. The summary line ends with
`status: complete` only when nothing was skipped, and with `status: partial` otherwise. A vulnerability
without a CVE counts as skipped. A CSAF import is also partial when a vulnerability lists an affected or fixed
Red Hat Enterprise Linux package that did not reach the catalog, such as one of a module stream or one without a
version. Stderr lists those by platform and reason. The exit code does not change. A record that joins an existing GHSA-only advisory to a CVE is merged into the CVE advisory and
retires the GHSA one, so the result is the same in any input order.

A record skipped for an identity conflict (every reason except `invalid_record` and `duplicate_record`)
is kept as a withheld record under its source and record id. A later scan of a package version the
record names discloses it: `--json` lists it in `withheld_advisories` with the source id, record id,
reason, identities, package version and the relationship of the record's own ranges to that version
(`includes_version`, `undetermined` or `excludes_version`), and a source warning says the same. When the
ranges include the version or cannot be evaluated for it, the `sca` engine reports partial coverage with
the reason `advisory_withheld` and `--require-complete` exits 1. A GIT range lists commits, so it is
ignored when the record also has version ranges with a start and bounds that can be read. A version the ranges exclude keeps complete coverage
with the warning, and the warning does not make a server run partial. A scan whose packages no withheld
record names is unchanged. The next import from the same source that merges the record deletes the
withheld entry, and the notice clears. The notice also clears for a package version when catalog
advisories that match it carry the record's own id and every CVE it names, hold the same affected ranges
with at least its severity and CVSS score. A record that itself names several CVEs is
withheld in any input order. When two records each name one CVE and claim the same alias for different
CVEs, the catalog keeps the record that sorts first by source id, then record id, and withholds the other
even if it arrived first. Re-importing the withheld record after the conflict is removed merges it and
clears its notice. An `alias_owned_by_other_canonical` conflict, or a conflict involving a canonical
already merged from several records, withholds the incoming record and the scan discloses it. The
scheduled vulnerability-source sync keeps the records it quarantines the same way.

Enable the store at scan time with `SYNAPSE_OWNED_ADVISORY=true`, then it runs alongside the
live and offline sources.

## GitHub Action

The reusable action installs the released `synapse-cli` and runs the gate, so a whole scan step is three
lines. `v1` is the action's INTERFACE version and moves with every release; pin a release tag such as
`@v0.5.0` instead when you want the action itself frozen.

```yaml
- uses: KKloudTarus/synapse-ce@v1
  with:
    fail-on: high        # critical | high | medium | low | info (default: high)
    path: .              # what to scan (default: .)
    version: latest      # a released tag like v0.1.0, or latest (default)
```

Emit SARIF and upload it to the Security tab, while still failing the build on high findings:

```yaml
- id: synapse
  uses: KKloudTarus/synapse-ce@v1
  with:
    fail-on: high
    sarif: true
  continue-on-error: true          # let the upload run even when the gate fails
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.synapse.outputs.sarif-file }}
```

Set `offline: true` to run against the bundled offline databases only (no network egress).

### Extra scan flags

`args` appends flags to `synapse-cli scan` for anything the other inputs do not cover, such as
`--require-complete`, `--min-confidence`, `--base` or `--json`:

```yaml
- uses: KKloudTarus/synapse-ce@v1
  with:
    fail-on: high
    args: --require-complete --min-confidence high
```

The value is read as plain text, never as shell, so these rules are all there is:

- It is split on whitespace (spaces, tabs and line breaks) into words, and each word reaches `synapse-cli`
  as exactly one argument. A multi-line block works, one flag per line.
- Nothing else is interpreted. There is no quoting or escaping, and `$`, backticks, `;`, `&&`, `|`, `*` and
  quote characters are ordinary characters of a word. `args: "; id"` reaches the CLI as the two words `;`
  and `id`, which it rejects as an unknown option; nothing is run. The cost is that a value containing a
  space, such as a path with a space in it, cannot be passed.
- An empty or whitespace-only value adds nothing, and the scan is the one the action ran before `args` existed.
- The words come after the flags the action sets from its other inputs. The CLI exits 2 on a word it does not
  recognise, so a typo fails the step rather than being skipped.
- A flag that has its own input is rejected with exit 2 before the scan starts: `--fail-on`, `--image`,
  `--offline`, `--server`, `--project`, `--sarif` and `--sarif-out`. Use `fail-on`, `image`, `offline`,
  `server` and `project`, or `sarif` and `sarif-output` instead. The CLI keeps the last copy of a repeated
  flag, so without this a second `--fail-on` in `args` would quietly replace the one in the `with:` block.
- `sarif: true` makes the action pass `--sarif-out`, which writes a file and combines with `--json` or `--sbom`
  in `args`: the step prints the JSON report or the SBOM and still writes the SARIF. A `version` that pins a
  release from before the combination was allowed cannot combine them, and the step fails with exit 2 before
  the scan runs.
  With `sarif` left off, `--json` prints the JSON report to the step's log:

```yaml
- uses: KKloudTarus/synapse-ce@v1
  with:
    args: --json --require-complete
```

`args` cannot run a command, but its words still choose scan flags, so do not build it from text an outsider
controls, such as a pull request title or a dispatch input.

### Installing Grype

Grype takes part in a scan only when `SYNAPSE_DETECTION_SOURCES` lists `grype`, and the default does not. The
action's `install-grype` input defaults to `auto`: it installs Grype and sets `SYNAPSE_GRYPE_BIN` only when
the job or workflow environment selects it, so a default scan downloads no extra scanner.

```yaml
- uses: KKloudTarus/synapse-ce@v1
  env:
    SYNAPSE_DETECTION_SOURCES: osv,grype,advisory-store
```

`true` always installs it and `false` never does; any other value fails the job. With `false`, a scan that
lists `grype` gets nothing from it and carries on with its other sources, unless `SYNAPSE_GRYPE_BIN` already
points at a Grype you provide. See [Configuration](configuration.md) for `SYNAPSE_DETECTION_SOURCES`.

### From source

Without the action you can install the tools and build the CLI yourself:

```yaml
- name: SCA scan
  run: |
    make tools
    make build
    ./bin/synapse-cli scan . --fail-on high
```

Or emit SARIF and upload it to the GitHub Security tab, while still failing the build on high findings:

```yaml
- name: Synapse scan
  run: ./bin/synapse-cli scan . --sarif --fail-on high > synapse.sarif
  continue-on-error: true            # let the upload run even when the gate fails the step
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: synapse.sarif
```

The report lands in the repository's Code scanning alerts, with each SAST, secret and misconfig
finding annotated on its exact source line.

## GitLab CI

The same gate as a GitLab job. The released image has no shell for a job script to run in, so the job uses a
small image that has one, downloads the release's `synapse-cli` archive, and checks it against the
release's `checksums.txt` before unpacking it. A non-zero exit from the scan fails the pipeline:

```yaml
.synapse-cli:
  image: alpine:3.20
  variables:
    SYNAPSE_VERSION: v0.5.0
  before_script:
    - apk add --no-cache curl
    - asset="synapse-cli_${SYNAPSE_VERSION#v}_linux_amd64.tar.gz"
    - base="https://github.com/KKloudTarus/synapse-ce/releases/download/${SYNAPSE_VERSION}"
    - mkdir -p /tmp/synapse && cd /tmp/synapse
    - curl -fsSLO "${base}/${asset}"
    - curl -fsSLO "${base}/checksums.txt"
    - grep " ${asset}$" checksums.txt | sha256sum -c -
    - tar -xzf "${asset}" synapse-cli
    - cd "$CI_PROJECT_DIR"

synapse-scan:
  extends: .synapse-cli
  stage: test
  script:
    - /tmp/synapse/synapse-cli scan . --fail-on high
```

The archive is unpacked under `/tmp`, outside the project. Unpacked into the checkout, the binary and the
archive are scanned along with the project, and the secret scan reports itself truncated, which makes
`--require-complete` fail. On an arm64 runner, use the `linux_arm64` archive.

Releases after v0.5.0 also carry the [`synapse-ast` helper](#the-synapse-ast-helper) in the Linux and Windows
archives. Add `synapse-ast` to the `tar` command to use it in the code-health commands.

Keep the SARIF report as a downloadable build artifact (works on every GitLab tier). This job extends the
hidden `.synapse-cli` job from the block above, so include both:

```yaml
synapse-sarif:
  extends: .synapse-cli
  stage: test
  script:
    - /tmp/synapse/synapse-cli scan . --sarif --fail-on high > synapse.sarif
  artifacts:
    when: always
    paths:
      - synapse.sarif
```

> **Note on native GitLab ingestion.** `artifacts:reports:sast` does **not** accept SARIF; it takes
> GitLab's own report schema (a `gl-sast-report.json`), so pointing `reports: sast:` at a SARIF file
> does nothing. GitLab ingests SARIF only through `artifacts:reports:sarif`, and that (with the
> merge-request security widget and the Vulnerability Report) is a **GitLab Ultimate** feature. On
> Free/Premium, download the artifact above or upload the SARIF to your own tooling.

## Jenkins

A declarative pipeline stage on an agent that can run Docker. It runs the released image over the
workspace, and the scan's exit code fails the stage on a finding at or above the threshold:

```groovy
pipeline {
  agent any
  environment {
    SYNAPSE_IMAGE = 'ghcr.io/kkloudtarus/synapse-cli:v0.5.0'
  }
  stages {
    stage('Synapse scan') {
      steps {
        sh 'docker run --rm --mount type=bind,src="$WORKSPACE",dst=/scan,readonly "$SYNAPSE_IMAGE" scan /scan --fail-on high'
      }
    }
  }
}
```

`$WORKSPACE` must be a path the Docker daemon can see. That is often not the case for an agent container
that reaches the host's daemon through its socket, or for a Docker-in-Docker sidecar, unless the workspace
is mounted at the same path there. When the daemon cannot see it, `--mount` stops the stage with exit 125
and `bind source path does not exist`. The shorter `-v "$WORKSPACE:/scan:ro"` would
instead create an empty directory on the daemon's host, and the scan of it reports no components and exits
`0`, even with `--require-complete`. The gate would pass without reading the project. On such an agent, or
one without Docker, download the release archive as the GitLab recipe does.

To keep the SARIF report as a build artifact (for a platform or plugin that ingests SARIF), let the
scan step record its exit code, archive the report, then fail the build explicitly. The exit code
tells a gate result from a scan that did not finish (see [Exit codes](#exit-codes)):

```groovy
stage('Synapse scan') {
  steps {
    script {
      def rc = sh(returnStatus: true, script: 'docker run --rm --mount type=bind,src="$WORKSPACE",dst=/scan,readonly "$SYNAPSE_IMAGE" scan /scan --sarif --fail-on high > synapse.sarif')
      archiveArtifacts artifacts: 'synapse.sarif', allowEmptyArchive: true
      if (rc == 1) { error('Synapse found a finding at or above the fail-on threshold') }
      if (rc != 0) { error("Synapse did not finish the scan (exit ${rc})") }
    }
  }
}
```

## Code quality gate (Clean as You Code)

Beyond security, `synapse-cli` measures code health and gates on it. The quality gate can score the
whole codebase or, with `--new-code-only`, just the lines a branch changed, so a legacy repo can adopt
the gate without fixing all pre-existing debt first.

```bash
# fail the build if new code introduces a critical/high issue, a new secret, or drops below A ratings
synapse-cli gate . --new-code-only --base origin/main

# feed a coverage report (lcov / Cobertura / JaCoCo / Go -coverprofile, auto-detected); a .synapse-gate.yaml can then
# require e.g. `coverage >= 80` on new code
synapse-cli gate . --new-code-only --base origin/main --coverage coverage.info
```

With `--new-code-only` the gate also measures `new_coverage` (line coverage over the added lines the
report knows about) and `new_duplication` (the share of added lines inside a duplicated block). Each is
written only when it could be measured: a condition on `coverage`, `new_coverage`, or `new_duplication`
with no measurement fails as `no data` rather than being judged against a 0 nobody computed, so a
`new_duplication` condition without `--new-code-only`, or with a diff no report line matches, fails
rather than silently passing.

The gate also builds a first-party dependency graph for Go and JavaScript/TypeScript source. Managed or
local gates can cap `max_efferent_coupling` and `max_instability`; if graph collection is incomplete,
those conditions are reported as `no data` and fail closed. `synapse-cli quality` prints the same maxima
for architectural feedback without executing project code or package managers.

`synapse-cli scan --server` also records a commit-pinned Behavioral Hotspots snapshot when the source is
a clean Git worktree and enough first-parent history is already present. It scores each file as
cyclomatic complexity multiplied by the number of commits that touched its current path. Collection is
read-only and performs no network fetch; unavailable or shallow evidence stays explicit and does not
create findings or affect the gate.

When the server records successive analyses, its Project Measures response also includes complexity
rollups and signed per-path deltas. These are server-side history facts, not a CLI quality-gate input:
the current cyclomatic/cognitive totals are summed from parsed functions, while `Δ` preserves both
increases and reductions against a compatible baseline. The response includes measured/eligible file
coverage and the baseline analysis provenance; unsupported languages, parser failures, legacy snapshots,
and unknown branches are reported as unavailable rather than as zeroes.

| Flag | Default | Description |
| --- | --- | --- |
| `--new-code-only` | off | Score only lines changed against `--base` instead of the whole tree. `total_critical` is the exception: it is defined over the whole tree, so a scoped run counts it as a lower bound, and a `total_critical` condition whose verdict findings outside the change could still change (a passed `total_critical <= 0`, for example) is open, and the gate exits `3` unless another condition has already failed. |
| `--base <ref>` | `origin/main` | Git reference the new-code diff is computed against. Git does not use the configuration or hooks of the scanned repository. In a partial clone, first run `git fetch --refetch --no-filter`, because Synapse does not download missing objects. Synapse does not run clean filters such as Git LFS, so a file that one rewrites can show as changed, also right after a clone. If it is a text file, all its lines then count as new code, so findings in it are reported as new. |
| `--gate <file>` | `<path>/.synapse-gate.yaml` | Gate definition to apply. |
| `--rules <file>` | `<path>/.synapse-rules.yaml` | Rule enable/disable and severity overrides. |
| `--coverage <file>` | none | Coverage report (lcov, Cobertura, JaCoCo, or a Go `-coverprofile`, auto-detected) so gate conditions can require a coverage floor. A Go profile names files by import path; the CLI reads the `module` directive from `<dir>/go.mod` and strips it so lines key on repo-relative paths. Without a `go.mod` at the scan root the import paths are kept as-is and will not match the tree. |
| `--format text\|markdown` | `text` | Output format. `markdown` prints a ready-to-post PR summary. |
| `--decorate` | off | Post the gate result back to the pull/merge request on the CI's forge (commit status, check/report, and a PR/MR comment). The forge is the CI provider (`SYNAPSE_CI_PROVIDER`, auto-detected on GitHub/GitLab/Bitbucket); the token is `SYNAPSE_DECORATION_TOKEN`. A decoration error never fails the gate. |
| `--dry-run` | off | With `--decorate`, print the resolved decoration target and gate verdict without any forge write, and without needing a token. Use it to confirm decoration will land before provisioning a credential. |

When static analysis stops at a safety cap (the whole-report or per-file finding budget, the retained-source
budget, a source file [over the size limit](#source-files-over-the-size-limit), or the walk limit), the findings it reports are a lower bound, and the gate says so on its output and
in the markdown summary. Findings it missed can only raise `new_critical`, `new_high`, `new_medium`,
`new_vulnerability`, `new_issues`, `total_critical` and `security_rating`. `total_critical` counts every
critical finding in the analysed tree and is set even when it is 0. A condition on those metrics is
therefore decided only when the missed findings cannot change it: a failed `<=` or `<` still fails, and a
passed `>=` or `>` still passes. `security_rating` takes only the whole grades 1 (A) to 5 (E), so a condition
every grade from the displayed one up to E decides the same way is also decided: with a displayed B,
`security_rating <= 5` passes and `security_rating > 5` fails. A gate with such a failure fails with exit `1`, renders the failed Markdown heading, and counts only decided failures. A gate with no decided failure
and at least one condition the missed findings could still flip has no verdict: it exits `3`, renders a
no-verdict Markdown heading (`Quality gate has no verdict`) while still decorating the check provider with a
failing status, and names the open conditions. The text output and the Markdown summary mark each open
condition `UNRESOLVED`, whether it currently passes or fails. Conditions on coverage, duplication, coupling,
reliability, maintainability and secrets keep their normal verdict. Narrow the target, raise
`SYNAPSE_SAST_SOURCE_BUDGET_BYTES` when the source budget was the cap, or raise `SYNAPSE_SAST_MAX_FINDINGS` and
`SYNAPSE_SAST_MAX_FINDINGS_PER_FILE` (at most 2000) when the finding budget was, so the analysis completes. A
value outside the range exits `2` before the target is read, and `scan` checks it before it connects to the
database, so the exit code names the budget even when the target does not exist or the database is down.

With `--new-code-only` the analysis keeps and counts only findings on the changed lines, so a backlog in
unchanged code cannot spend the finding budget, and a file the source budget could not retain, or one over the
size limit, marks the result as capped only when the change touches it. A clean change in a large repository gets a verdict.
`total_critical` is defined over the whole codebase, and a scoped run never reads the lines outside the
change, so its count is a lower bound, exactly as under a cap. Only a condition whose verdict the findings
outside the change could still change is open. A failed `total_critical <= N` still fails with exit `1`, and
`total_critical >= 0` passes at any count. A passed `total_critical <= N` is open. When no other condition has
already failed, the gate has no verdict: it exits `3`, prints that the scope cannot see the rest of the tree,
and names the condition. When another condition has failed, that failure decides the gate and it exits `1`.
Run the gate without `--new-code-only` to decide it. When the scoped analysis is also capped, the no-verdict message names
both actions: complete the analysis for the capped conditions, and run without `--new-code-only` for the open
whole-tree condition.

A `.synapse-gate.yaml` overrides the built-in gate, and a `.synapse-rules.yaml` enables/disables rules
or overrides severities. Use `--gate` and `--rules` to point at files outside the scanned tree:

```yaml
# .synapse-gate.yaml
conditions:
  - metric: new_critical
    op: "<="
    threshold: 0
  - metric: coverage
    op: ">="
    threshold: 80
  - metric: max_efferent_coupling
    op: "<="
    threshold: 12
  - metric: max_instability
    op: "<="
    threshold: 0.8
```

Inspect coverage on its own:

```bash
synapse-cli coverage coverage.info --fail-below 80
```

`--fail-below` accepts a finite percentage from 0 to 100. Nonfinite thresholds such as `NaN`
and `Infinity` are usage errors and exit with code `2`.

### Code-health commands

These commands run locally without a database or server. Structural checks, complexity
measurements and bug checks use the [`synapse-ast` helper](#the-synapse-ast-helper).

```
synapse-cli inventory <path>
synapse-cli metrics <path> [--fail-on-complexity N] [--top N]
synapse-cli duplication <path> [--min-tokens N] [--fail-on-duplication PCT] [--top N]
synapse-cli quality <path> [--fail-on SEV] [--min-complexity N] [--include-test-smells] [--sarif]
synapse-cli rating <path> [--json] [--fail-below GRADE]
```

#### The synapse-ast helper

`synapse-ast` parses source for the complexity, bug and structural checks. `synapse-cli` uses the copy next to
itself, then the one on `PATH`; `SYNAPSE_AST_BIN` names another. Releases after v0.5.0 ship it in the Linux and
Windows archives and in the CLI image, and the GitHub Action installs it with `synapse-cli`. Keep both files
from one release.

The macOS archives do not contain it. Install a C compiler (`xcode-select --install`) and build it:

```bash
CGO_ENABLED=1 go install github.com/KKloudTarus/synapse-ce/cmd/synapse-ast@<version of synapse-cli>
```

The CLI runs the helper without a sandbox, with the rights of the user who runs the command. The helper's output
is limited to 32 MiB. On a very large source tree a command that needs more stops with exit code `3`; run it on
parts of the tree, or without the helper. To run without it, point `SYNAPSE_AST_BIN` at a file that does not
exist. The checks that need it are then reported as unavailable.

Run `synapse-cli help` for top-level usage, or add `--help` or `-h` to a command. A bare
`help` in a path position is a path, as in `synapse-cli inventory help`.

| Command | Reports | Gate flag |
| --- | --- | --- |
| `inventory` | Languages, files, and lines of code | none |
| `metrics` | Per-function cyclomatic and cognitive complexity | `--fail-on-complexity N` exits `1` when any function exceeds `N` |
| `duplication` | Duplicated blocks, lines, and density | `--fail-on-duplication PCT` requires a finite, non-negative percentage and exits `1` when density exceeds `PCT`. An invalid threshold exits `2`. |
| `quality` | Maintainability and reliability findings, duplication and complexity bridges, and module coupling maxima | `--fail-on SEV` accepts `critical\|high\|medium\|low\|info` |
| `rating` | A–E security, reliability, and maintainability grades with technical debt | `--fail-below GRADE` exits `1` when any grade falls below it. When static analysis stopped at a safety cap, the security grade is printed as `<grade> or worse` (JSON: `security_best_case: true`, `incomplete_reason: static_analysis_capped`); a grade that only passes as a best case exits `3` with no verdict, an E grade is exact, and `--fail-below E` always has a verdict because no grade lies below E |

`--top N` limits how many entries are printed. `quality --sarif` writes a SARIF report, and
`quality --include-test-smells` adds test-code smells that are otherwise suppressed.

`quality` lists each requested AST check as `completed`, `unavailable` or `failed`.
In SARIF, read `runs[0].properties["synapse.astCoverage"]` for the same dimensions,
statuses and optional reasons. A completed check can have zero findings. A missing
helper or unavailable backend leaves independent results intact. Coverage notices
do not count toward `--fail-on`.

If a check fails to execute, the CLI writes the available results and exits 3.
Otherwise it writes the report before applying the severity gate, which exits 1
when a finding meets the threshold.

```bash
# gate a build on complexity and duplication without a server
synapse-cli metrics . --fail-on-complexity 15
synapse-cli duplication . --fail-on-duplication 3

# publish code-quality findings to GitHub code scanning
synapse-cli quality . --sarif > quality.sarif
```

## Validate a third-party SARIF report

```
synapse-cli validate-sarif <engagement-id> <report.sarif>|- [--actor <id>] [--fail-on-refusal]
```

`validate-sarif` runs a third-party report through the same use case as the server ingest endpoint and
reports what would be accepted or refused. It **writes nothing**: the JSON output carries
`"persisted": false`, and no audit entry is recorded. To actually ingest a report, post it to
`/api/v1/engagements/{id}/sarif`, where the ingesting actor comes from the authenticated principal.

`import-sarif` remains an alias for the same command and the same non-persisting contract. Pass `-` to
read the report from stdin. `--actor` is a local label only. Exit `1` covers both a report whose results
were all refused and, with `--fail-on-refusal`, any partial refusal, so a pipeline can insist every
result be attributable.

## Publish analysis source

```
synapse-cli publish-source [dir] --server <url> --project <key> --analysis <id>
```

Uploads the source files a completed server-side analysis listed as retainable, so the dashboard can show
annotated code. It requires `SYNAPSE_API_TOKEN`, and `--server` defaults to `SYNAPSE_API_URL`. Only files
in the analysis inventory are sent; the server returns a digest-verified source manifest.

## Build an offline CVSS database

```
synapse-cli build-cvss-db <out.jsonl[.gz]> <nvd-*.json[.gz]...>
```

Converts NVD JSON feeds into a compact local database. Point `SYNAPSE_NVD_CVSS_DB` at the output to
backfill CVSS scores with no network access and no API rate limit, which suits air-gapped CI.
The command reports success after it finishes writing and closes the output. An output failure
exits `3` and can leave an incomplete file.

### PR decoration

`--decorate` posts the gate result natively to the pull/merge request on the CI's forge: a commit
status, a check run (GitHub) or Code Insights report (Bitbucket) or Code Quality report (GitLab), and
one summary comment. It is idempotent (a rerun updates the same status and comment in place) and
fail-soft (a forge error never fails the gate). The forge is chosen from the CI provider, which is
auto-detected on GitHub Actions, GitLab CI, and Bitbucket Pipelines (override with `SYNAPSE_CI_PROVIDER`),
and the PR identity comes from the CI environment. Confirm the wiring first with `--dry-run`, which
prints the resolved target without any network write:

```bash
./bin/synapse-cli gate . --new-code-only --base "origin/main" --decorate --dry-run
```

**Token scopes.** `SYNAPSE_DECORATION_TOKEN` must be able to write back to the change. Grant only what
decoration needs and prefer a short-lived CI-provided token:

- GitHub: a token with `statuses: write`, `checks: write`, and `pull-requests: write`.
- GitLab: a project access token with the `api` scope (commit status + MR note), presented as
  `PRIVATE-TOKEN`.
- Bitbucket: an access token or app password with `repository:write` and `pullrequest:write`, over
  Basic auth (`SYNAPSE_DECORATION_USERNAME` pairs with an app password; access tokens default to
  `x-token-auth`).

```yaml
- name: Synapse quality gate
  run: |
    make tools && make build
    ./bin/synapse-cli gate . --new-code-only --base "origin/${{ github.base_ref }}" \
      --coverage coverage.info --decorate
  env:
    SYNAPSE_DECORATION_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

The server decorates automatically too: a project that opts in (the **PR decoration** switch in the
project header in the console, or `PUT /api/v1/projects/{key}/decoration {"enabled": true}`; both need
the operate permission) has every PR-ref analysis decorated using
the tenant's configured SCM connector, so a CI push through the import route needs no `--decorate` flag.
The server picks the connector for the host of the project's git source, so a project on GitHub
Enterprise Server or self-managed GitLab is decorated through that connector's API base URL
(see [Self-hosted forges](configuration.md#self-hosted-forges-github-enterprise-server-self-managed-gitlab)).
Decoration is off for every project by default, so no project performs an outward forge write until it
opts in.

Next: [Architecture](architecture.md)
