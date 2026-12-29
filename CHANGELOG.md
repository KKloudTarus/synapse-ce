# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The location of an issue or a security hotspot opens the scanned source at that line.** The inspector links
  to the file in the analysis that last saw it, and shows plain text when that source cannot be opened. Before,
  **View Code** opened the Code page without the file or the line. The Code page now also shows a linked file
  that its list leaves out because it is generated.

- **Releases ship the `synapse-ast` helper with `synapse-cli`.** The Linux and Windows archives, the CLI image
  and the GitHub Action now contain it, and the CLI uses it without any setting. Until now it had to be built
  with a C compiler, so the complexity, bug and structural checks were skipped where nobody had done that.
  **Action needed:** `synapse-cli quality`, `gate`, `rating`, `metrics` and `inventory` now use the helper. They
  can report problems they skipped before, so a threshold can fail on existing code. On very large source trees
  the first four can also stop with exit code 3, because the output of the helper is limited to 32 MiB. The CLI
  runs the helper without a sandbox; the CLI guide shows how to switch it off, and how to build it for macOS,
  whose archives do not contain it. The API and worker binaries in the full archive find the helper too, and run
  it in the sandbox only with `SYNAPSE_SANDBOX_ENABLED=true`, which production requires.

- **Running the native worker on Ubuntu 24.04 is documented.** Ubuntu 24.04 restricts unprivileged
  user namespaces through AppArmor, and the worker refused to start with
  `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted` and advice to install bubblewrap.
  The troubleshooting guide now names the cause, gives an AppArmor profile that grants user
  namespaces to `bwrap` alone, and states what that profile opens. The deployment prerequisites
  table lists the profile.

- **A finding says why its reachability could not be decided.** When C or C++ source holds a call that can be the
  affected function, but the source alone does not tell which function it is, the finding now shows the
  reachability `undecided` with the reason. Before, it looked the same as a finding without any analysis. The
  reason appears in the console, in `reachability_evidence` of the API, in the report, and in the SARIF, OpenVEX
  and CSAF exports. It never lowers a priority and never suppresses a finding. Findings from earlier scans show it
  after the next scan.

- **`scan` discloses findings without a severity that `--fail-on` leaves out.** A finding whose
  advisory carries no severity ranks below every threshold, `info` included, so a scan with such
  findings used to exit 0 with no word that they were not judged. Stderr now prints how many were
  reported but not judged, the `--json` document carries a `gate` object with the same count
  (`unrated_not_judged`) next to the rest of the `--fail-on` decision, and a SARIF run carries it as
  `synapse.gate`. The new `--fail-on-unknown` flag makes those findings fail the run.

- **Paired delivery trials run against live ingress.** `test/livedelivery` starts real `synapse-api`
  processes in front of one PostgreSQL database, one per peer for the dedicated arm and one for the
  shared arm, and independently enrolled peer processes that each run `DriveClient` and ship signed
  telemetry batches. The coordinator reads stored rows after each drain deadline and summarizes the
  record under the frozen criteria. `deliverybench.TrialSkeleton`, `ClientEvents` and `OwnStored`
  let a study whose peers run in their own processes build exactly the trials `Summarize` checks.

- **The offline AI triage evaluation reports native decisions by class.** The report counted only
  verified false-positive consensus, so a run whose eight sound verdicts and one missing reply matched
  three of nine labels looked no different from always answering sound. A new `decisions` block replays
  each proposer verdict against its reviewed label and reports, for `sound`, `refuted` and `uncertain`,
  support, predicted, correct, precision and recall, with `null` for a ratio that has no denominator.
  Missing and invalid replies are counted on their own and never earn uncertainty credit, and
  `majority_class_correct` shows what a constant prediction would score. Binary ratios, gate policy and
  promotion checks are unchanged, and a report without the block still validates.
- **`synapse-fptriage-eval --replay` reconciles a frozen triage panel offline.** The class and citation
  scores of the recorded triage rounds could only be checked with a live model. A replay panel now holds
  raw recorded replies per round and case, a rubric version, a scope statement and a frozen outcome. The
  command runs them through the production parser and evaluator without a provider, reports each case's
  label class, decision and citation outcome with per-class and citation totals and the always-`sound`
  baseline, checks that its class counts equal the evaluation's `decisions` block, and exits `1` on any
  difference. A case left out of a round or listed twice is refused, reordering the panel leaves the
  report unchanged, and a changed rubric is reported. The committed panel checks the evaluator, not field
  performance. See `docs/guide/ai-triage-evaluation.md`.
- **SAST benchmark decisions can be replayed per language against adjudicated labels.**
  `sastbench.ReplayPanels` scores each language panel on its own, so the Python and Java panels, which use
  different input populations, are never pooled. Every case lands in one bucket: TP, FP, FN, TN,
  unsupported or missing decision. A missing or unsupported positive lowers recall without counting as a
  TP or an FN. Each panel reports TP, FP, FN, TN, precision, recall and F1 per property and in total, with
  denominators and the label source, and an undefined ratio is `null` rather than 0 or 1. An agreeing
  duplicate decision counts once; a conflicting one is refused. `synapse-bench -mode sast-panel-replay`
  runs the replay on a `synapse-sast-panel-replay-v1` document and writes a `synapse-sast-panel-report-v1`
  report. The input is refused when a member name repeats, differs only in case, or is followed by trailing
  data, so one document cannot be read two ways. See `docs/guide/sast-post-triage-benchmark.md`.
- **Recorded fleet delivery trials can be reconciled per client.** A new `internal/domain/deliverytrial`
  package reduces each trial by client identity: scheduled and achieved rate, timely acknowledgements over
  offered IDs, retries and repeated acknowledgements, latency percentiles, and one exclusive final status
  per event after drain. It pairs dedicated and shared trials only when their workloads match, reports
  paired differences with medians and ranges, and evaluates frozen criteria as met, not met or
  inconclusive. A client arm with no acknowledgement contributes no latency, so its zero P95 never reads
  as the fastest result. It reconciles recorded evidence and runs nothing. See
  `docs/guide/fleet-blue-team.md`.
- **Paired fleet delivery trials run from a frozen protocol.** A new `internal/usecase/fleet/deliverybench`
  runner freezes each peer's schedule, batch size, retry policy, warm-up, observation interval, drain
  deadline, pair count and criteria, then drives the same peers through a dedicated and a shared ingress in
  a counterbalanced order. It records every send attempt and the stored identities after drain in the
  `deliverytrial` format, keeps failed trials with their evidence, and records an optional single-peer
  calibration apart from the pairs. The record carries a versioned protocol digest, and a record whose
  protocol or planned trials changed after the run is refused. Its tests replay the protocol against an
  in-process fake; delivery measurements still need live peers. See `docs/guide/fleet-blue-team.md`.
- **`scripts/cli_fullscope_cost.py` records the full-scope cost of a stock `synapse-cli` run.** It times
  repeated runs on a pinned dependency input and a separate panel under one frozen manifest, records wall
  time, CPU, peak memory and output bytes per attempt with the build, settings, cgroup limits and cache
  state, keeps failed attempts with their reasons, and reports median and range only when the input,
  normalized output and coverage reconcile across repetitions. CPU profiles are read separately and
  cumulative shares are never summed. See `docs/guide/cli-fullscope-cost.md`.
- **The agent reports telemetry queue wait, request duration and retries separately, by event class.**
  The only delivery latency signal was the age of the oldest unacknowledged WAL record, which cannot tell a
  record that waited behind another batch's retries from one whose own request was slow. Four histograms on
  the private agent metrics listener now cover queue wait at first send, request duration by attempt and
  outcome, retries and retry wait. A record observes its first send once, so retransmissions do not inflate
  first attempts, and a retry is attributed to the batch that retried. Scheduling, retry policy and ingress
  budgets are unchanged. See `docs/guide/fleet-blue-team.md`.
- **`synapse-cli scan --image` picks a platform and can scan every platform of a multi-platform image.**
  The pull was pinned to `linux/amd64`, so an arm64-only image could not be scanned and the arm64 image of a
  multi-platform tag never was. `--platform os/arch[/variant]` selects the image to pull, and
  `--platform all` scans each runnable platform with its own report and gate (exit `3` if any platform could
  not be scanned, else `1` if any failed the gate). A platform the index does not list is refused with the
  list of platforms it does carry, and an explicit platform must match a single-platform image or archive.
  A padded value such as `" all "` is refused with exit `2` rather than trimmed.
  When a tag is an index and only one platform was scanned, `image.index_digest` records the index digest.
  `source_warnings` and `image.unscanned_platforms` name the omitted platforms, so a clean
  `linux/amd64` result is not read as a clean image. BuildKit attestation manifests are not treated as
  platforms, and an index entry that names no platform is read as `linux/amd64`, as the pull read it before. Without `--platform`, an index resolves as it did before: the first
  `linux/amd64` entry, following a nested index there. Otherwise an entry that is itself an index is not
  followed: it is listed as not scanned, and `--platform all` exits `3`. `--platform all` resolves the tag once and pins every pull to that index digest, selecting
  each entry by manifest digest, so a tag pushed again mid-run cannot mix two pushes, and two entries whose
  names render alike or whose platforms are identical are both scanned. A repeated descriptor is scanned once. Each platform's pull keeps the registry allow-list, layer cap and
  workspace byte cap, and platform names read from a registry are sanitized and listed at most 32 at a
  time.

- **Findings that an image scan stores on the server name the image (#1987).** `synapse-cli scan --image --engagement`
  already sent the platform, the image digest and the index digest, but the server dropped them, so the same
  finding on two platforms gave two rows that looked alike. The **Imported** tab now shows the platform and the
  digest, and the API returns them in `image`. Findings imported earlier stay without them.

- **Swift has a security rule pack in pattern SAST (#2095).** A Swift tree was admitted, reported
  complete, and produced only language-agnostic findings, because no SAST rule targeted Swift. Fourteen
  `swift-` rules now cover SQL statements and `NSPredicate` format strings built with `\( )`
  interpolation, CryptoKit `Insecure` and CommonCrypto MD5/SHA-1 digests, DES/3DES/RC2/RC4/Blowfish/CAST
  ciphers and ECB mode, `URLCredential(trust:)` in authentication challenges, `http://` URLs, credentials
  written to `UserDefaults` or `@AppStorage`, file-URL access in `WKWebView`, JavaScript evaluated from an
  interpolated string, credentials interpolated into `print`/`NSLog`/`os_log`, `kSecAttrAccessibleAlways`
  Keychain items, and `sh -c` commands built with interpolation. Swift lines are read through a small
  lexer: a comment never matches, and a string literal that only names a CommonCrypto, CryptoKit or
  Keychain token is not reported as a call. Hard-coded secrets in Swift stay with the existing
  credential rule and secret scanner, so the same line is not reported twice.

- **The console names the Helm charts and Kustomize overlays a scan did not render.** A scan that left a
  chart or overlay unrendered reported partial `iac` coverage with a count and a reason, but not which input
  it was. The stored result now lists up to 200 inputs in `iac_unprocessed_inputs`. Each entry gives the
  directory, kind, reason recorded at scan time, and an `image_filesystem` scope for inputs inside a container
  image. The scan panel shows the list and each engine's counts, so an incomplete scan with no findings
  reads differently from a complete one. The CLI prints up to 20 names and includes the full stored list
  in `--json`. At 200 stored names, the panel and CLI show `200+`. The `unrendered_charts` count can
  include Helm charts beyond the list. The `files_unscanned` count combines unrendered overlays with other
  inputs, such as skipped Terraform files. Both displays report exact totals only when a single `iac`
  outcome accounts for every named chart and `files_unscanned` equals the number of named overlays.
  Otherwise they show a lower bound. For example, 200 named overlays and 230 unscanned files mean at
  least 200 overlays went unrendered. The result also carries `scan_id`, its sealed evidence link, and the
  panel shows the names beside a job only when that job produced the stored result. A
  stored result keeps the coverage of the run that produced it after a renderer is installed or removed.
  A Helm refusal the scanner does not recognise is stored as a fixed sentence, so helm's own text, which can
  name the checkout path, never reaches the reason. A chart or overlay at the scan root is named `.`.

- **The offline AI-triage evaluation scores evidence citations against a frozen rubric.** A golden
  dataset case can carry `required_evidence` and `relevant_evidence`, the evidence IDs a reviewer fixes
  before scoring. Each scored result gets a `citation` record that sorts every cited ID into invalid,
  duplicate, relevant, or incidental, and marks the case complete when every required ID is cited. A
  strict pass needs a valid verdict, every required fact, and no invalid, duplicate, or incidental
  citation, so a missing response or an empty citation set never passes. The report-level `citations`
  block keeps every rubric case in the denominator, reports a null rate when its denominator is zero,
  and carries `rubric_sha256` over the case IDs, labels, and rubrics. Reply tokens that are not a
  supplied evidence ID are kept only as counts, so rejected reply text never enters the report. Report
  validation re-scores each record and checks a covered reply against its parsed critique: the kept IDs
  must be distinct parsed IDs, and the kept and rejected tokens together must account for every parsed
  ID. Every parsed ID must also be a supplied ID, and a critique may hold at most the 8 IDs the parser
  accepts. A stored reply, padded or not, cannot be rewritten into credit its critique never gave. The
  scores are measurements only: the gate policy and the promotion boundary do not read
  them, and a dataset without a rubric produces the same report and `run_id` as before.
- **JavaScript imports are matched to a version from `bun.lock`.** When a repository installs two versions of
  a package, the resolver takes the one an importer gets from its lockfile. It read `pnpm-lock.yaml`,
  `package-lock.json`, `npm-shrinkwrap.json` and a Yarn Berry `yarn.lock`, but not `bun.lock`, so in a Bun
  repository every import of such a package stayed ambiguous. It now reads `bun.lock` (`lockfileVersion` 1, 2
  and 3, which Bun 1.2 to 1.4 write) the way Bun installs: a workspace's own nested copy first, then the
  hoisted one. A dependency that Bun records as unresolved, as a workspace, link, git or tarball source, or as
  an npm alias selects no version, and neither does the package an importer aliases. Neither does the hoisted
  copy for a workspace inside another workspace's directory when the outer one has its own copy: `bun.lock`
  does not record the linker, and with the hoisted linker Node loads the outer copy. A `bun.lock` beside
  another lockfile is read only when the root `package.json` `packageManager` names Bun; otherwise the scan
  reports it as not interpretable, and a root that names Bun ignores the other lockfiles.
- **Manual evidence capture is safe to retry (#2077).** `POST /api/v1/engagements/{id}/evidence` accepts an
  optional `Idempotency-Key` header, scoped to the engagement and the submitter. A retry with the same key and
  the same kind, filename, note and bytes returns the original evidence link with status 200 and
  `Idempotency-Replayed: true`, keeps the first capture time, and adds no second chain link or
  `evidence.captured` audit event. Reusing the key for different data returns 409 and stores nothing. The key
  is reserved before any bytes are stored, with a row lease that borrows a database connection only to claim,
  renew and release, so a reservation never holds a connection the capture itself needs. Success is reported
  only after the audit event is recorded; a
  concurrent request on the same key or a lost audit write returns 503 with `Retry-After`, and a retry with the
  same key completes it. The console's capture form keeps one key while a failed capture is retried unchanged, and starts a new one when
  the file, kind, note or engagement changes or the capture succeeds. Requests without the header still record
  one observation each. The server strips only space and tab around the key; any other character outside
  visible ASCII, such as a leading U+00A0, is a 400 before any bytes are stored. A replay answers only once
  the stored artifact can be read: an object lost by the blob store, for example after a restart on
  development storage, is restored from the retried bytes; a read or restore failure returns 503; an object
  whose bytes no longer match their hash returns 409 and is not overwritten.
### Changed

- **`synapse-mcp` resolves its engagement owner in one database transaction, whatever the owner's
  position in the tenant directory.** Startup used to open one tenant-scoped transaction per tenant up to
  the owner, so an owner late in a directory of 1,002 tenants took about ten times longer to start than one
  near the front. The lookup now reads the directory and probes each tenant inside a single read-only
  transaction, rebinding the tenant before each read so row-level security still filters every row, and
  pipelines the probes in batches that start at 8 tenants and double up to 256, so an owner near the front
  of the directory does not pay for a full batch. The answer, the runtime role, the two-connection pool
  rule and the unresolved-owner and unavailable-store failures are unchanged.

- **The tenant-isolation coverage measurement credits only completed owner outcomes (#2008).**
  `TestTenantScopedRoutesAreCoveredByTheHostileHarness` used to credit any route the hostile harness
  source mentioned, so a cross-tenant denial or a request the owner's role is refused counted the same as
  a proven operation. A route now earns credit only with an owned read result the generated sweep
  asserts, or a write whose stored effect tenantA reads back after its own request, and each route
  counts once. The write sweep now reads tenantA's record before and after tenantA's write and lists
  the 52 writes that change it; a write that only answers tenantA with a success is an owner status,
  not a stored effect. Unrelated-tenant checks, absent-object controls, owner statuses and refused
  requests are reported as their own categories and stay unmeasured. The honest count is 179 of 302
  tenant-scoped routes, down from 223 under the old rule.

- **Dependency paths and introducers are computed from one graph index per inventory (#2162).**
  Attaching the path, direct flag and introducers to findings used to rebuild the reverse dependency edges
  three times per finding and copy the partial path at every step. A `sbom.DependencyIndex` now reads the
  edges once per inventory, and each query walks only the ancestors of its target. Results are unchanged,
  including the choice among equal-length paths and the union over split package copies
  (`PackageGraph.ReachIndexed`). On a 1,900-package synthetic inventory with split copies, explaining every
  package went from a median 6.6 s and 2.9 GB allocated to 88 ms and 16.7 MB (six runs, GOMAXPROCS=2).

- **Acknowledging spooled agent records no longer rescans the whole priority lane (#2131).**
  An ACK now retires only the acknowledged run of records, found by binary search in the lane's
  (epoch, sequence) order, and segment reclamation no longer filters the lane for a segment that has no
  live records. Draining N records in batches of B goes from about N x N/B record visits to about N.
  ACK results, persistence order, gap accounting and P3 eviction are unchanged.

- **The JavaScript call-graph resolver allocates less while it builds its indexes.** Calls grouped by scope
  and child symbols grouped by parent and name now share one backing array each, sized by a counting or
  sorting pass, so a group no longer grows by repeated appends and the maps are created at their final size.
  On the 8,192-call callback document `Resolve` allocates 29.3 MB instead of 31.7 MB (99,379 allocations
  instead of 107,600); on the 4,096-call returned-function document it allocates 20.2 MB instead of 23.0 MB.
  The call graph, ordered calls, coverage gaps and completeness are unchanged.

- **Sealing evidence no longer slows down with the length of the chain.** Every new link looks up the last one, and
  that lookup read and sorted all links of the engagement. Migration 0297 adds an index with that order, so it reads
  one row, and removes the older index that the new one covers. Both steps run while evidence accepts new links.

- **Fleet desired-state reconciliation allocates per request, not per asset.** For 10,000 agents with
  four desired capabilities each, a full reconciliation fell from 60,202 to 171 allocations and from
  16.1 MB to 10.2 MB, and a healthy fleet's gap query from 60,201 allocations and 10.0 MB to 169 and
  4.1 MB. Validation of an already canonical capability set allocates nothing, each agent's advertised
  set is one bit mask, and bindings are grouped by one sort instead of a slice per asset. The gap query
  counts uncovered rows first and writes them into one exactly sized slice, so a long gap list is not
  copied as it grows and a fully covered fleet still returns an empty list. Rows, their order, gap
  reasons and validation errors are unchanged.

- **OWASP Top 10 2021 categories cover every published CWE list (#2083).** The lookup held 31 of the 197
  memberships in the ten published "List of Mapped CWEs" sections, so a finding whose CWE sat in one of
  the other 166 got no OWASP category. CWE-259, for example, is listed under both A02 and A07 and got
  neither. The lookup now holds all ten lists at the pinned OWASP/Top10 revision `3a31f353`, and a CWE in
  two lists carries both categories. One finding per published CWE now reports 10 categories observed,
  196 mapped findings and 197 control memberships. New rollups record mapping version `owasp-2021-v2`.
  Stored rollups keep the version and counts they were created with. The category summary in the CLI
  report, HTML, DOCX and PDF now also prints the findings mapped and the category memberships, so a
  finding in two lists is no longer read as two findings. PCI DSS, ISO 27001 and CIS assignments are
  unchanged, and so is the AppSec Baseline.

- **HTML and DOCX reports no longer download evidence that can never become an exhibit.** A capture now
  seals the server's sniff of its bytes (`content_type`) next to the blob digest. Exhibit selection skips the
  body of an artifact whose sealed type is not PNG, JPEG or GIF, and still reads and re-verifies every
  artifact it could embed. A ledger with 50 screenshots behind 60 text captures now makes 50 object reads
  instead of 110, with the same images in the same order. Links captured before this change carry no sealed
  type and are read as before. A lost or altered body of a newly captured non-image artifact no longer fails
  an HTML or DOCX export, because the report never shows that body; evidence chain verification is unchanged.
- **The pattern SAST scan reuses rule results for repeated JavaScript lines within a file (#2159).**
  A line whose raw text and lexed code match an earlier line in the same file now replays that line's rule
  results instead of running every regular expression again. On 120 files that each repeat one export line
  30 times, a scan took 772 to 940 ms instead of 2,625 to 2,684 ms. Reports, truncation flags, file counts and
  limits are unchanged, and a file retains at most 4,096 remembered lines.
- **Ruby and PHP symbol provenance scans skip regex work on masked text that cannot match (#2160).** The
  provenance passes ran their declaration, assignment, qualified-call and bare-call regexes over every
  masked byte of every file, including comment and blank padding. They now skip a regex when the masked
  text lacks a literal it needs (`function`, `def`, `=`, a namespace or member separator, or an opening
  parenthesis), skip trailing blank space and blank Ruby lines in the second pass, and copy the names they
  keep, so the results no longer hold a scanned file in memory. References, declaration paths and lines are
  unchanged. On 64 comment-padded files a scan used about 61% less CPU for PHP and 75% less for Ruby; on
  files without padding CPU was unchanged within noise, with 20% to 29% more allocations from the copies.
- **`synapse-cli gate --format markdown` distinguishes an undecided quality gate from a failed one (#2155).**
  When static analysis stops at a safety cap with no settled failure and at least one unresolved condition,
  the Markdown summary now renders `❌ **Quality gate has no verdict**` alongside the incomplete notice,
  while keeping exit `3` and the failing status sent to the check provider. When at least one condition has
  definitively failed alongside an unresolved condition, the heading stays `❌ **Quality gate failed**`, exit
  remains `1`, and the failure count includes only the settled failures. Definitive passes (including capped
  runs whose conditions are all settled passing) keep `✅ **Quality gate passed**` and exit `0`, and
  condition row labels and order are unchanged.
- **BREAKING CHANGE: a boolean, duration or integer setting that does not parse stops startup
  (#2042).** Every binary used to ignore such a value and run on the default, with nothing in the log:
  `SYNAPSE_FLEET_CERT_TTL=2d` is not Go duration syntax, so the API silently issued 720h certificates.
  `synapse-api`, `synapse-worker`, `synapse-mcp`, `synapse-migrate`, the backfill and integrity tools
  and `synapse-fptriage-eval` now exit 1 at startup, and `synapse-cli scan` and `sync-advisories` exit
  2, with one error that names every malformed variable and the syntax it accepts. The error never
  repeats the value. Unset, empty and blank values still mean the default, surrounding whitespace is
  ignored, and range checks are unchanged. Settings an agent reads outside the shared configuration
  loader, such as `SYNAPSE_CLUSTER_RESYNC` in `synapse-cluster-agent`, keep their old fallback. Upgrade
  step: before deploying, check that every boolean,
  duration and integer `SYNAPSE_*` variable parses; a deployment that started before with a typo now
  refuses to start until the value is fixed or removed. See
  [Configuration](docs/guide/configuration.md).
- **BREAKING CHANGE: a failing staging worker refresh rolls back by itself, and `terraform apply` no
  longer starts it (#1816).** In an AWS drill a refresh to a template whose launch gate failed sat at 0
  percent for 16 minutes with auto rollback on. AWS fails such a refresh only after one hour, and the
  AWS provider saves the new launch template version on the group before it starts a refresh, so even
  that rollback would return to the new version. The worker group now ignores its launch template
  version and has no `instance_refresh` block: an apply publishes the version, and
  `deploy/aws/staging/scripts/refresh-workers.sh --confirm-refresh` starts the refresh with that version
  as its desired configuration, auto rollback and a CloudWatch alarm on `GroupPendingInstances`. The
  alarm fails the refresh when a new host stays `Pending` for 21 minutes, and Auto Scaling then returns
  the group to the previous version. Run the script after every apply that should replace hosts. Not
  yet run on AWS.
- **The staging Terraform stack runs in any commercial AWS region (#1816).** `aws_region` still defaults
  to `us-east-1`, but its validation now accepts any region of the commercial `aws` partition, and the
  Availability Zones, the `worker_parent_image` Image Builder ARN and the `worker_runtime_secret_arn`
  must belong to the chosen region instead of to `us-east-1`. GovCloud, China and isolated regions stay
  refused: the worker AMI fetches the commercial RDS CA bundle. The AWS drills had to edit the
  validations to apply in `ap-southeast-1`. `scripts/test.sh` runs a `terraform test` suite that plans
  the stack against mocked providers and checks these rules.

### Fixed

- **Repeated recursive-directory wildcards in .NET imports no longer multiply matching work.** Adjacent
  `**/` patterns are equivalent to one and are combined before matching, preserving which files are read.
- **Registry packages in `uv.lock` carry their distribution hashes (#2701).** The inventory and CycloneDX
  export report the smallest digest per algorithm shared by the lockfiles and registries that declare it.
  The owned producer is now `ownsbom/0.44.0`, so cached SBOMs are regenerated.
- **A Hex package keeps the SHA-256 of its archive that `mix.lock` declares (#2699).** The inventory and the CycloneDX
  `hashes` had no checksum on any Hex package. It is what the lockfile declares; the archive is not downloaded. The
  owned producer is now `ownsbom/0.43.0`, so cached SBOMs are regenerated.
- **A Hex package in `mix.lock` is named after its package, not after its application (#2692).** The two names can
  differ: `uuid_erl` was reported as `uuid`, which is another package on Hex, so its advisories were looked up under
  the wrong name. Edges to such a package were missing. The owned producer is now `ownsbom/0.42.0`, so cached SBOMs
  are regenerated.
- **A vulnerability source that is due no longer waits behind failing ones (#2689).** The scheduler took the sources in
  the order of their keys, so enough failing sources could use the dispatch limit of every tick. The longest overdue
  source now comes first.
- **A vulnerability sync no longer asks for a review of a revision that was replaced (#2679).** A CSAF revision that was
  refused and then replaced by a later one in the same sync kept the run at `partial`. It now counts as unchanged.
- **An API-managed CSAF source reports Red Hat platforms that it cannot read (#2683).** The packages of such a platform
  are not in the catalog, but the sync run ended as `succeeded`. The run now counts each platform as skipped, names the
  ones with the most packages, and ends as `partial`. An authoritative snapshot is still published.
- **An API-managed CSAF source reports vulnerabilities without a CVE (#2672).** The run counts them as skipped and ends
  as `partial`. Before, it ended as `succeeded` without a trace of them.
- **A hardware platform in a CSAF document is no longer read as a RHEL release (#2671).** The coverage warning
  lists its packages.
- **A scan keeps the warning about a refused advisory revision (#2669).** When another record displaced the
  accepted revision, that older revision replaced the warning.
- **Advisory imports continue after invalid records (#2667, #2675).** Both `sync-advisories` and API-managed sources
  skip and count records with a NUL in the title or summary, or with a NUL or invalid UTF-8 in an ID, alias, package,
  ecosystem or version. They replace invalid UTF-8 in descriptive text. To fit PostgreSQL indexes, imports also skip
  records with IDs, aliases or ecosystems over 512 bytes, package names over 1024 bytes or CPEs over 2048 bytes.
  An invalid record still causes rejection of the entire authoritative snapshot.
- **Damaged text in a CSAF document no longer removes or changes stored packages (#2690).** Invalid UTF-8 in a product
  id, a CPE or a package URL could make the import drop the product or read another one. The import now skips an entry
  that lists such a product, or one with a text over 16 KiB. It skips the document if a field name, the publisher
  namespace, the tracking id, the release date or the id of a defined product is damaged. A damaged document does not
  retract anything.
- **A CSAF document that lists a CVE twice keeps the packages of every entry (#2666).** The import kept only the last
  entry, and an entry without a usable package removed the others.
- **A source snapshot no longer removes the packages of other sources (#2668).** When an OVAL or CSAF source published
  its snapshot, an advisory that other sources also describe kept only the packages of the snapshot. It now keeps the
  packages of every source. **Action needed:** synchronize all advisory sources again, and repeat your imports with
  `sync-advisories`, to restore the packages that were lost.
- **A record keeps its packages when another source drops the alias that joined them (#2665).** Two sources can
  describe one vulnerability through an alias. When one of them dropped the alias, the packages of the other matched no
  advisory until that source was read again, and nothing reported it. The other record now gets its own advisory in the
  same write. **Action needed:** import each advisory source again, or run a full synchronization, to restore packages
  that are missing.
- **CSAF documents that share a CVE no longer replace each other (#2663).** Red Hat publishes one document for each
  release, and the document that was read last removed the packages of the other releases from the catalog. A record
  now joins what each document says. This applies to `sync-advisories --csaf` and to API-managed CSAF sources, and a
  complete snapshot with such documents is no longer refused. A complete revision removes an omitted CVE’s contribution
  only for the same publisher namespace and tracking ID. Both releases need usable dates, and the revision must be
  newer than that contribution. **Action needed:** import your CSAF directory again, or
  synchronize the source again, to restore the packages that were lost.
- **A CSAF import that leaves packages out no longer reads as complete (#1988).** `sync-advisories --csaf` ended with
  `status: complete` although packages of Red Hat Enterprise Linux did not reach the catalog. It now ends with
  `status: partial`. The warning also covers affected packages without a version, packages that are not affected on
  every architecture, and platforms or packages without an identity. It no longer lists packages that no vulnerability
  names as affected or fixed. A vulnerability without a CVE counts as skipped. The exit code stays the
  same.
- **The worker retries failed vulnerability syncs sooner (#2686).** A failed sync no longer starts a full cadence.
  The worker waits up to an hour before retrying and respects the cadence of the last successful or partial sync.
- **A replaced vulnerability sync can no longer overwrite newer advisories or restore stale package warnings (#2674).**
  After a long download, a worker could still write to the catalog after the scheduler replaced its run for lack of
  progress. PostgreSQL now rejects writes from ended streaming runs, including quarantined records. The scheduler
  skips runs that are writing when it checks for inactivity under `SYNAPSE_VULNERABILITY_SCHEDULER_STALE_AFTER`.
- **Advisory text can no longer add lines to the import output.** `sync-advisories` prints names from the documents
  without control and formatting characters.
- **Advisories for the update streams of RHEL 10 reach the catalog (#2662).** A CSAF import now associates packages of
  the EUS, AUS, E2S, E4S and E6S streams of RHEL 10, and of the E6S streams of RHEL 8 and 9, with their minor release.
  Red Hat uses other CPE product names for them than the import knew.
- **Engagement lists refresh while scans are waiting or executing.** Queued and retried scans now move
  to their recorded execution and final status without reloading the list. A failed refresh keeps the
  last recorded state and the existing warning until a later read succeeds. The detail page reports a
  failed scan-status lookup and blocks submission until the operator retries it successfully.
- **Disabling or archiving a vulnerability source stops its sync (#2677).** PostgreSQL rejects further catalog
  writes, including quarantined records. The run list shows why an unpublished run ended as `superseded`.
  The source audit records the action and its effect on unpublished runs.

- **Kustomize patch findings keep authored patch and base lines across list and namespace patches (#2365).**
  Strategic-merge patches that only touch an existing prefix of a built-in workload list no longer invalidate
  JSON 6902 list indices, and indexed JSON 6902 edits keep their item names across later list reorders while
  ancestor writes that omit a reported child fall back to the resource instead of pointing at an unrelated
  line. Removing `/metadata/namespace` now updates the resource's tracked namespace to `default`, JSON 6902
  patches that set or remove `/metadata/namespace` own `kubernetes-default-namespace` findings, and unpinned
  merge patches into container `resources` keep base `resources:` lines when the base already lacked the key.

- **A sink in an arrow handler sees a declaration on its opening line (#2363).** Static analysis ignored
  an assignment such as `const q = req.query` when it sat on the same line as the opening
  `router.get("/p", async (req, res) => {`, because the call's opening parenthesis was still unclosed.
  It now treats the start of the handler body as a new statement, so a guard on the same property or on
  the whole container still marks the finding `guarded`, while a guard on a sibling property or another
  variable leaves it `propagated`. The findings and split-line handlers are unchanged.

- **Static-analysis guard evidence now recognizes a check behind a Ruby namespace or a parenthesized condition (#2561).**
  Guards such as `unless UrlSafety::Checker.validate(target)`, `unless (debug || admin) && validate(target)`,
  `if (not debug) or not validate(name):` and `if (debug != "") || !validate(target)` now mark the finding
  `guarded` and quote the whole check. Conditions that let an unchecked value through, like a Go `&&` guard,
  and checks on an unrelated variable stay `propagated`. A named argument or the trailing `:` of a Python
  condition no longer cuts the condition short, and no finding is added or removed.

- **Sanitized DAST response records keep HSTS and cookie policy uncertainty (#2020).** Two valid
  `Strict-Transport-Security` headers that disagree on `max-age` or a directive, and the same cookie
  set twice with different `Secure`, `HttpOnly` or `SameSite` flags, are now recorded as `conflicting`
  instead of collapsing to `supported`. A cookie header without a non-empty name and `=` pair is
  recorded as `malformed`, and a bare, redacted or unrecognized header token reads as `unassessable`
  rather than weak. Merging responses for one endpoint keeps those states, and repeated serialization
  of sealed HEAD, session and scan policy evidence keeps them without storing raw header or cookie values.

- **Terraform open-network attribution checks port bounds and keeps rule blocks separate (#2004).**
  Rules missing one of `from_port`/`to_port` (or setting `null`), inverted or out-of-range ports, mixed literal
  and unresolved port lists such as `["22", var.extra]`, and Azure `protocol = "*"` rules with a concrete port now
  stay unclassified with the specific reason instead of claiming a service or falling back to `tcp port 0`, while
  GCP `allow` blocks omitting `ports` report all ports (`0-65535`) as generic exposure. Nested `tags` maps, quoted
  braces and inline comments no longer mix fields between rule blocks. Reports omit raw `for_each` keys.
  Multiple instances of the same rule on one source line can still share a finding.

- **Terraform rule lists are read in more places (#2004).** A list such as `ingress = [{ ... }]` is now evaluated
  in a resource written on one line, and after a description that ends in a backslash (`"C:\\"`). Before, open rules
  there were missed, or reported without their ports. When module calls or variable files open different ports
  through one list, such as `ingress = var.r`, each port now has a finding that names it; before, only the first
  was reported. Existing findings keep their identity, except an `egress` list in a one-line resource that was
  reported as open ingress and is now open egress. Blocks and `for_each` instances share a finding as before.
  An open Azure rule passed to a module is no longer reported a second time on the input of the call when a rule
  list of the module reports the same ports and address family, or when a module of the repository declares the
  input and never reads it. A rule list that opens the same protocol, ports and address family twice on one line
  reports it once.
- **Azure network rules are checked on the side that faces the internet (#2004).** An inbound rule is open by its
  source and an outbound rule by its destination. Before, an outbound rule from any source to a private range, and an
  inbound rule from a private range to `0.0.0.0/0`, were reported as open to the internet, and an outbound rule to
  `*` was not reported as open egress. A protocol or port that is not valid is now explained without its value.

- **Project and branch issue lists stay fast with many issues (#2554).** The project list reads a compact
  analysis summary and maintained issue-type totals instead of every issue row, and a branch issue page
  filters, counts and pages in PostgreSQL from an indexed per-analysis projection instead of loading the whole
  analysis into memory. The first read of an older branch analysis builds its index. Stores without
  these indexes keep the previous read path.
- **Kubernetes scanning evaluates ephemeral containers on pod-bearing manifests (#2005).**
  Ephemeral containers keep their class, name and field line on Pods,
  workload controllers, CronJobs, core `v1` `PodTemplate`s and legacy `EphemeralContainers` objects,
  while app, init and Job findings keep their identity. Legacy `EphemeralContainers` updates with
  `runAsNonRoot: false` and no `runAsUser` are reported as unevaluated instead of root, Kustomize JSON
  6902 `remove` patches name the patch that removed a hardening field. Existing finding keys are
  preserved. Findings sharing a rule and source line can still share a stored row when no rendered
  or list-item identity is available.
- **When two advisory records claim the same alias for different CVEs, the catalog keeps a stable winner (#2358).**
  The record that sorts first by source id and then record id stays current, whatever order the records are
  imported in, and the other record is withheld and disclosed on scans of the packages it names. Re-importing
  the withheld record after the conflict is removed lets it merge and clears its notice. The bulk import, the
  scheduled vulnerability sync and the in-memory store all keep the same winner and withheld record.

- **A Go module replaced in `go.work` no longer keeps the checksum of the original module (#2175).** The SBOM
  took the content checksum of a Go dependency from `go.sum` by the replace directives of `go.mod` only, so a
  replacement declared in the workspace file left the checksum of the module it replaces. A `go.work` above a
  module now applies its replacements to the modules it uses, also for the version that the build selects. A
  `go.work` that does not parse leaves the checksum of each module it names unknown. `go.work` is part of the
  cache identity, and the producer version is now `ownsbom/0.41.0`, so cached SBOMs are built again.

- **Scan output names unscanned image platforms in SARIF and marks imported image digests as declared (#2551).**
  An image index with platforms that were not scanned now adds a `toolExecutionNotifications` warning to SARIF.
  An image configuration that states only its OS, architecture or variant is compared on those fields against
  the index platform, and its warning names the fields it stated. A CycloneDX export of an imported SBOM marks
  `synapse:image:digest` and `synapse:image:index_digest` with a `:source` property saying they are
  `imported SBOM (declared, not verified)`.

- **A Kubernetes object that gives its `kind` or `apiVersion` twice is reported as unassessed (#2550).** When a
  manifest repeated one of those keys, the object was judged by its first value and a Pod hidden behind a
  ConfigMap was skipped without a word. Any repeated value that names a built-in kind the rules cover, on an
  object or an item of a `List`, now counts as an unassessed input and makes IaC coverage partial. A manifest
  without a repeated identity key is unchanged.

- **A pushed scan with secret or configuration scanning off reports an incomplete gate when a condition reads that scanner (#2553).**
  A runner with `SYNAPSE_SECRET_SCAN_ENABLED=false` or `SYNAPSE_MISCONFIG_ENABLED=false` used to push an
  analysis that passed managed gate conditions counting secret or misconfiguration findings. The analysis now
  names `secret_scan` or `misconfig_scan` as unavailable, keeps those conditions incomplete, names the scanner
  in the CLI output, and leaves conditions that do not read that scanner
  settled. A server scan with a scanner switched off is unchanged.

- **Ruby `return(foo rescue 1)` now counts the rescue modifier (#2449).** The tree-sitter Ruby grammar
  reads this form as a call to `foo` with a bare `rescue` argument, so the cognitive and cyclomatic scores
  missed the handler and disagreed with the block form and other languages. The metrics walk now recognizes
  that parse shape, including nesting inside its fallback, while a real `foo.rescue` method call and every
  other language stays unchanged. The code quality guide also records that `return(foo() rescue 1)` still
  fails to parse cleanly and leaves its method unmeasured.

- **`gate` and `rating` report the files static analysis skipped (#2560).** A vendored, minified or generated
  file is left out by pattern SAST, and `scan` already warned how many were skipped. `gate` and `rating` now
  print the same warning on stderr, including for an oversized generated file or a file under `deps`. The exit
  code does not change, stdout stays untouched, and a tree without such files prints nothing new.

- **The Python import scan reads what follows a `#` in a string.** `if line[0] != "#": exec(line)` was cut at the `#`,
  and a comment that ends in a backslash swallowed the next line. Imports there were lost without a notice, and their
  package could become `not_reachable`. A file with a byte order mark or with lone carriage returns is read too. A
  source encoding such as cp932, in which half of a character can look like a quote, makes the scan incomplete.

- **One finding on a transitive package no longer removes every import verdict of its ecosystem.** The import
  analysis for Python, Rust, PHP and Ruby gave up when a package with a finding was not a declared dependency. Most
  projects have such a finding, so they got no verdict at all. Now only that package has none, unless first-party
  source imports it. Declared packages keep theirs, and some become `reachable` or `not_reachable` on the next scan.

- **Container images that carry `synapse-ast` now ship `LICENSE` and `NOTICE` (#2555).** The `full` and
  `production` targets of `deploy/Dockerfile` copied `synapse-ast` and the Liberation Sans font license but
  left out `LICENSE` and `NOTICE`, and `Dockerfile.cli` copied `NOTICE` without `LICENSE`. Both `deploy/Dockerfile`
  stages and `Dockerfile.cli` now install `LICENSE` and `NOTICE` in `/usr/share/licenses/synapse-ce/` next to
  `LiberationSans-LICENSE.txt`, and `NOTICE` names all seventeen tree-sitter grammars linked into `synapse-ast`,
  including `TSX` alongside `TypeScript`. The `api` and `control` targets do not carry `synapse-ast` and are
  unchanged.
- **The Detections tab says that correlation runs by itself.** It said that correlation never runs without a
  click, although every batch that seals new detections starts it when `SYNAPSE_FLEET_CORRELATION_ENABLED` is
  set. The note now says when correlation runs and what the button adds. The audit entry of a run that failed
  or stopped at its step limit now counts the detections of every batch that joined the run (`sealed`), and
  every detection that a repair pass completed. Until now it was the count of the last batch, or 1 after a
  repair pass.

- **Correlation picks up late writes even when an engagement goes quiet (#2521).** A detection stored
  after a newer one could wait indefinitely for another batch. Correlation now checks for unassigned
  detections that are still within retention. PostgreSQL reconciliation can resume the engagement
  without waiting for a new detection.
- **C/C++ references keep their line numbers after a continued string or character literal (#2524).**
  A backslash at the end of a string or character literal joins it to the next line, and the scanner
  blanked the newline with the backslash, moving every later reference, resolved or unresolved, one line up
  per continuation. It now keeps the newline and a CRLF pair in place while still hiding the literal's
  contents, so reported locations match the source.
- **Kustomize findings no longer name a patch that did not set the value (#2522).** A JSON 6902 operation
  names a list item by its index when it runs, and the finding compared that index with the rendered one. When
  another patch added, removed or moved items, for example a merge patch that adds a container, which kustomize
  puts first, the finding named an operation that never touched the item. An operation now names a container,
  volume or other named item by the name of the declared item it went into, or by its index while no other patch
  changed the list there. Items without a name, such as RBAC rules, are read at an index only while no patch moved
  them. Otherwise the finding keeps the resource declaration. A finding whose line changes is stored as a new
  finding on the next scan.
- **A URL in a block comment no longer hides the code after it (#2523).** C/C++, Rust and .NET
  source stripped line comments before block comments, so `//` inside a `/* ... */` header cut the
  line and lost the closing `*/` and the code that followed. Comment stripping now runs in one pass
  that knows string, character and raw literals, nesting Rust block comments, blanks comments while
  keeping every line, and is used by the C/C++, Rust and .NET symbol and import scanners. The .NET
  build-aware scanner could therefore miss a namespace and conclude a package is not referenced,
  producing a `not_affected` result.
- **A source file that is too large for static analysis no longer passes as analyzed.** Static analysis does not
  read a source file over 1 MiB or a notebook over 16 MiB, and used to skip it without a notice. `gate` and
  `rating --fail-below` now exit `3` when such a file leaves the result open, also when the file was there
  before. `scan --require-complete` exits `1`. Vendored, minified and recognized generated files do not count.
  **Action needed:** if a pipeline starts to exit `3`, stderr names the files. Split the file, or let its
  generator write `Code generated ... DO NOT EDIT` in the first three lines; for a notebook, clear its output or
  split it. In a pull-request pipeline, `gate --new-code-only` counts only changed files.

- **Swift rules no longer miss code after a regex literal (#2540).** A `/*` or a quote inside some regex
  literals hid the findings in the rest of the file. This happened when `#/ … /#` stood directly behind an
  operator, ran over several lines with another slash before it on its first line, or held an escaped `\/#`. Code
  between two plain regexes such as `/a #/` was missed too, and so was code behind a plain regex with a quote.
  A `#/` that is never closed no longer hides the lines below it, and text inside a plain `/…/` regex is not
  reported as an API call.

- **A pushed Project scan runs the structural and bug checks, or its gate says they are missing.**
  `synapse-cli scan --project` never ran them and recorded a pass where a server scan of the same source
  failed. It now runs them through `synapse-ast`. When the helper is missing or fails, and for every push from
  an older CLI, the analysis is incomplete and the managed gate no longer passes on a condition that depends
  on them. **Action needed:** upgrade the server first, then `synapse-cli` in every pipeline that pushes to a
  Project: a v0.5.0 server rejects a push from a newer CLI. Until its CLI is upgraded, a pipeline still pushes,
  but its gate reads incomplete. Take `synapse-ast` from the release of the CLI. The Linux and Windows archives, the CLI
  image and the GitHub Action bring it; on macOS build it (see the CLI guide). The first push with these checks
  can report existing problems as new issues, and `--fail-on` reads them too. An analysis whose baseline completed
  different checks now says so, also on the Overview, Analysis and Activity pages. On a server too, a count
  condition such as `new_high` no longer passes when one of these checks is missing. The structural check also
  reports security problems, so without it the security grade reads as unavailable, and conditions on it, on
  new vulnerabilities or on reviewed hotspots do not pass either. A push from a runner with
  `SYNAPSE_SAST_ENABLED=false` is incomplete too.

- **A scan limited to changed lines no longer replaces the Project baseline.** `synapse-cli scan --base`
  with `--project` recorded only the findings on changed lines as a full analysis, so the overview showed them
  as the Project total and the next full push reported the whole backlog as new. The server now keeps such a
  result in the history as partial. Activity marks it and leaves it out of the trend. It is never a baseline,
  does not change the overview, measures, issue or hotspot lists, and its gate fails on what it proves or
  reports incomplete. In a pull-request pipeline without
  `--base`, the CLI now sends the full result with the changed lines and scopes only its local report, so
  whole-Project gate conditions apply to pull requests as well. Changed lines in files whose names contain
  spaces or non-ASCII characters are found too. While the target branch has no analysis, only
  findings on the changed lines and findings without a line count as new. The server cannot recognize a
  changed-lines result from an older CLI, so upgrade the CLI in pipelines that use `--base`.

- **The Rust import scan notices source in `vendor` and `target` that the project itself names.** A workspace member,
  a build script in a list, `#[path = "../vendor/x.rs"]` or `mod vendor;` can lead into a directory that the scan
  leaves out. Crates used only there could become `not_reachable`. The scan is now partial in these cases.

- **A capped static analysis no longer passes the Project gate.** When static analysis stopped at a file,
  source-byte or finding limit, the Project analysis recorded the shortened findings as complete, so the
  managed gate could pass and the overview could show an A for security. The analysis now names static
  analysis as incomplete, the gate reports incomplete instead of passed, and the overview says the counts are
  a lower bound. A condition the findings already fail still fails the gate. Server scans, worker scans and
  CLI pushes behave the same, and the CLI prints `INCOMPLETE` with the check that stopped. The default finding
  limits are 500 for a Project and 50 for a file; raise `SYNAPSE_SAST_MAX_FINDINGS` and
  `SYNAPSE_SAST_MAX_FINDINGS_PER_FILE`, up to 2000, when a Project reaches them. A source file that does not parse
  completely, such as a test fixture with a syntax error, no longer makes the analysis incomplete.

- **A correlation step no longer commits without its audit entry.** When the API stopped during a step, or the
  audit write failed, the step stayed and its `fleet.correlate_engagement` entry was missing. With PostgreSQL
  both are now stored together, or the next run repeats the step.

- **The JavaScript import scan finishes on a comparison that looks like an element.** In `x = <a>b < 3` the scan stopped
  advancing at the second `<` and never returned. Minified files can hold such text. It now goes on and calls the graph
  partial. The check for a generic arrow function also no longer copies the rest of the file at each `<`.

- **A worker no longer claims scans with a sandbox that has no resource limits.** The worker's own sandbox
  runners tried once to enable the delegated cgroup controllers. When the self-check process was still
  exiting, the kernel refused, every analyzer was then refused too, and a Project analysis ended as
  succeeded with its checks recorded as failed. The worker now retries as the launch gate does. If a runner
  still has no limits, the worker logs the reason and does not claim the jobs that need it; an enforcing
  worker stops with status 3. See `docs/guide/deployment.md`.

- **Project cards show the right counts, and an incomplete gate reads as incomplete.** The card filed findings
  by severity, so a high severity bug counted as a security problem. Security, Reliability and Maintainability
  now count the vulnerabilities, bugs and code smells of the latest analysis, and a missing count shows a
  dash. An incomplete gate has its own state on the card, in the summary and in the filter, and a grade that
  the Overview withholds is withheld on the card too.

- **Project pages show the branch chosen in the header.** Analysis details, Code, Measures and Issues
  ignored the branch selector and showed the latest scan of any branch, and changing tab dropped the
  choice. They now follow it, and the choice stays in the address across tabs and reloads.
  `GET /api/v1/projects/{key}/measures` and `GET /api/v1/projects/{key}/issues` accept `branch`; an
  issue listed for a branch shows the file, line and severity from that branch's own analysis even when
  another branch was scanned later. Security Hotspots, Dependencies and Source findings cannot be
  limited to a branch and now say what they show. (#2476)

- **A NuGet package that only a binary, XAML or a newly added package uses is no longer reported as `not_reachable`.**
  The .NET scan now follows each project through the MSBuild files that it imports, and compares the packages with the
  restore graph. It gives no negative verdict when the graph lacks one, or when a project uses a `.dll` or a file from
  outside the scan. In `.xaml` and `.axaml` files it matches CLR namespaces, assemblies and XML namespaces with the
  restored packages.

- **A Rust module in a file that is not scanned no longer hides the use of a crate.** The import scan reads only
  `.rs` files below the scanned directory. With `#[path = "tls.rs.in"] mod tls;`, or a path that leads out of the
  directory, a crate that only this file uses could become `not_reachable`. Such a module now makes the scan partial,
  and the scan gives no negative verdict.

- **A checked request address keeps its guard when the call also sends a request value.** After a check on
  `target`, `axios.post(target, data)`, `fetch(target, { body: data })` and
  `fetch(target).then(data => res.json(data))` lost their `guarded` mark, and the evidence named `data`, which
  does not decide where the request goes. For `fetch` and the `get`, `post`, `put` and `request` methods of
  `axios` in JavaScript and TypeScript, the body and the parameters of later callbacks no longer count as part of
  the address. A value in the address still needs its own check, as in `fetch(target + data)`, and so does a value
  in another option. The findings themselves stay the same.

- **A Python command call is reported when its arguments start on the next line (#2482).**
  `generic-command-injection-sink` read only the line of the call, so `subprocess.run(` with every argument
  on the lines below, the way Black writes a long call, was not reported. A Python command call is now read
  up to the line that closes it, at most 24 lines below and without comments, and is reported on the line of
  the call with the data flow and confidence of the same call on one line. `python-quoted-option-injection`
  reads it the same way. An `executable=` or `env=` on a later line is now judged too, so a fully quoted
  command with constant values there is no longer reported. A project formatted with Black can get many more
  findings, the same ones that its calls would give on one line. A constant command without a shell, such as
  `["git", "diff", "--cached"]`, is no longer reported in any form; the rule took the end of `"diff"` for an
  f-string. It can still be reported when `executable=`, `env=` or unpacked arguments are not constant. In other
  languages the rule still reads one line.

- **License files in the test and fixture folders of a vendored Go module are listed only (#2483).** A
  license file in a `test`, `tests`, `fixture` or `fixtures` folder of a module was added to the
  module's licenses, so a GPL-3.0 text in the tests of an MIT module created a "Denied license"
  finding. These folders are now treated like `testdata`, also deeper in the module: the notice stays in
  the SBOM export with its path and folder, does not change the module's licenses or coverage, and is read
  after the notices of shipped code. When `vendor/modules.txt` lists a package in such a folder or below
  it, its code is needed to build or test the application and its license counts; this now also holds for `testdata`, example, sample
  and demo folders. A notice in a folder of shipped code, such as `internal/bundled`, `testing` or `spec`,
  is still added to the module's licenses as a folder-scoped grant.

- **Correlation continues when a page cites more timeline references than one step may fetch (#2494).** A page
  of up to 100 detections that cited more than 500 causal timeline references, or one detection that cited
  more than 32, failed as saturated, and every later step read the same page again, so new detections got
  no incident. Such a page is now staged over several steps. A detection over its own limit is correlated
  without its timeline; the API or worker logs it, and the audit entry counts it in `timeline_skipped`. The
  per-detection default rises from 32 to 64, the most a stock agent sends, and a snapshot that an earlier
  release left on such a page continues with the next run after the upgrade. A background run that ends
  before its snapshot is finished logs `detection correlation is behind` with the reason. With
  PostgreSQL, each detection reconciliation pass resumes the engagements that are behind, so a backlog drains
  without new detections, also after the upgrade; a completed or archived engagement is resumed only once its
  correlation has started, for example by one call of the correlate route. This can create many incidents
  and notifications at once.

- **The Go call graph no longer judges packages of other ecosystems.** In a repository with a Go module, a finding on a
  crate or another non-Go package whose advisory names functions could become `not_reachable`, and OpenVEX said
  `not_affected`. The next scan withdraws such verdicts.

- **A NuGet package that another package uses is no longer reported as `not_reachable`.** The .NET analysis looked only
  for references in first-party source, so a declared package whose code runs through another restored package looked
  unused. Such a package now gets no verdict. No package counts as unused while a project with references is not
  restored, or while a referenced project lies outside the scan.

- **A detection with an unusable timeline event no longer blocks correlation for its engagement (#2520).** When a
  detection cited an event that the endpoint timeline did not hold, cited one event twice, or cited an event of
  another agent, every step refused the page, and no later detection of the engagement got an incident. One agent
  could hold back the incidents of the others this way. Such a detection is now correlated without its timeline; the
  API or worker logs it with the reason, and the audit entry counts it in `timeline_skipped`. A missing event is
  awaited for one minute after the detection was received, and an event that is stored after its detection was
  correlated is not added later. Engagements that are already blocked continue after the upgrade, which can create
  many incidents and notifications at once. A skipped timeline is no longer reported again by every later
  snapshot, also for a detection over its reference limit.

- **A package that a command or a setting names is no longer reported as `not_reachable`.** The import analysis reads
  only imports, so `gunicorn` in a container command, `next` in an npm script or `corsheaders` in the Django settings
  looked unused. A scan now searches the tree outside the dependency manifests for the names and programs of each
  Python, npm, Composer and gem package with a finding, and gives no verdict for those it finds.

- **Asset findings show only a confirmed reachability.** The findings of a Business Asset took the reachability from
  the strongest claim, even when nobody had confirmed it or a reviewer had refuted it, so a proposal could replace
  a proven result. The API still lists unconfirmed claims in the history with their status.

- **A NuGet version that changed after the restore no longer hides the use of a package.** The .NET scan compares the
  packages and versions that a project asks for with what its restore graph recorded, for each target framework. When
  they differ, or a version or framework is not certain, no package gets a `not_reachable` verdict. The same holds when central
  transitive pinning is on.

- **A changed `PrivateAssets` no longer hides the use of a NuGet package (#2656).** `PrivateAssets` decides whether a
  package or project reference reaches the projects that reference this one. The .NET scan took it from the restore graph
  alone and now compares it with the project files. When a reference in a referenced project became private or public
  after the restore, or its `PrivateAssets` is not certain, packages that no source uses stay unknown instead of
  `not_reachable`.

- **A changed project reference no longer hides the use of a NuGet package (#2651).** The .NET scan also compares the
  projects that a project references with its restore graph, and what that graph shows of them with their own graphs.
  When a project reference was added or removed after the restore, or only the referenced project was restored again, no
  package gets a `not_reachable` verdict.

- **Long MSBuild conditions no longer slow the .NET scan down (#2658).** The time to evaluate a condition with many nested
  parentheses or comparisons counts against the work limit of the scan. When the limit is reached, packages that no
  source uses stay unknown.

- **A checksum that lockfiles disagree on stays out of the inventory for every lockfile type (#2481).**
  When two folders pinned one package version with different digests, the owned producer dropped the digest,
  and the step that fills in missing digests then took it from the first `package-lock.json`,
  `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `composer.lock`, `poetry.lock` or `Pipfile.lock`
  it read. That step now keeps only equal digests and a digest that one lockfile alone records, also for a
  Syft inventory. Two Python lockfiles that list different files of one release keep the smallest digest they
  share, where a file that only one of them lists could remove it before. The producer version is now
  `ownsbom/0.39.0`, so SBOMs cached under an earlier version are regenerated.

- **A declared package that another package uses is no longer reported as not reachable.** The import analysis for
  PyPI, npm, Cargo, Composer and RubyGems looked only at first-party source. A pinned `urllib3` beside `requests` could
  become `not_reachable`, and OpenVEX `not_affected`. A negative verdict now requires SBOM dependency edges for the
  ecosystem and lock files covering all installed packages. A dependent in either source prevents a negative
  verdict. This also means Ruby projects with only the built-in Gemfile.lock inventory lose negative verdicts.
  Projects with only a `requirements.txt` lose their negative verdicts,
  and so do those with a lock file of Yarn 1 or npm 6, which leaves out peer dependencies. A `not_reachable` verdict
  from an earlier scan stays in its engagement.

- **A PHP package or a crate with another name in source is no longer reported as `not_reachable`.** `use Dotenv\Dotenv`
  comes from `vlucas/phpdotenv`, and `use md5::Md5` from `md-5`. The scan now reads the namespaces of PHP packages from
  each `composer.lock`. A package gets no negative verdict when source, a setting or a script names its namespace, or
  when it has none in the lock file, as with a class map. In Rust, an
  import that no dependency explains by its name rules out negative verdicts for all dependencies of that crate.

- **A signal at the wrong moment no longer fails a sandbox run or a response action.** Very rarely, the
  egress broker refused an approved, in-scope run although its sandbox was fine, and the host agent recorded
  a process stop or restart as unknown. Both read an interrupted `poll` call as a failed check of the process.
  They now repeat the call, and still refuse on every other error.

- **An unconfirmed reachability claim no longer blocks a proven result.** A scan skipped a finding when any claim of
  the same or a higher tier existed for it, also one that an AI agent had only proposed, that a reviewer had
  refuted, or that an earlier scan could not confirm. The finding then stayed without a confirmed reachability.
  Only confirmed claims count now, so the next scan records its proof. A scan can therefore also confirm a result
  that a reviewer refuted when an agent proposed it.
- **A changed reachability result is recorded once.** When a function became reachable in the code, every later scan
  recorded the same result again. One finding whose confirmation failed also kept the findings after it from
  being recorded.

- **A Python package whose import name differs from its own is no longer reported as `not_reachable`.** `import attr`
  comes from `attrs`, and the scan knew only 18 such pairs. It knows 108 now. When first-party source imports a module
  that no declared package explains, the scan gives no negative verdict, because any declared package can
  provide it. The scan also reads `lazy import` and `pytest.importorskip`.

- **A directory that cannot be read no longer counts as one without source.** The Ruby, PHP, Rust and .NET import
  scans leave out hidden directories and build output. When such a directory could not be read, the scan still
  counted as complete, and a package that only its files import became `not_reachable`. The scan is now partial and
  gives no verdict. The JavaScript and C/C++ scans report the same limit. A C/C++ scan also records an unqualified
  call that follows the nesting bound.

- **Registry logins in Docker configuration files are reported.** The new `docker-registry-auth` rule reads the
  `auth` values in `config.json`, `.dockercfg` and Kubernetes pull secrets, at any length and without
  showing any part of them. Before, a short value was only a `generic-high-entropy` finding, which does not
  fail a scan, and a long one was not reported. Empty and placeholder logins stay unreported. A login
  gives one finding of this rule. A token of a known provider or a private key inside it is still reported
  by its own rule. The new findings have high severity, so they can fail a `--fail-on` gate, and a
  suppression of `generic-high-entropy` no longer covers these values.

- **A README, a page or a style sheet no longer removes the reachability of npm packages.** One `.md` or `.html` file
  anywhere in a project, or one import such as `import './app.css'`, left every npm finding without a Tier-1 or Tier-2
  verdict. Now only the packages that such a file names have none. Some findings can become `not_reachable` on the
  next scan.

- **A `not_reachable` verdict no longer outlives the scan that gave it.** When a later scan could not support the
  verdict any more, for example after a dynamic import was added, the old one still made OpenVEX say `not_affected`.
  The analysis now withdraws its own earlier verdict with a new judgment, and the audit log names both.
  The finding panel hides the withdrawn verdict. The JavaScript call-graph analysis has its own identity,
  `system:jscallgraph-scan`, in the judgments and the audit log. A repeated proof lowers the priority of a finding only
  once. Pause scans and upgrade all judgment readers together before resuming writes. See the
  [upgrade instructions](docs/guide/deployment.md#upgrading-reachability-judgments) for rollback limits.

- **Assigned keys that contain symbols are detected.** `generic-secret` accepted only letters, digits and
  base64 punctuation, so it missed a Django `SECRET_KEY`, the WordPress keys and salts, and generated
  passwords with symbols. It now reports such a value when it looks generated, in quotes or, in
  configuration and shell files, without them. The default value of a lookup, such as
  `os.environ.get('SECRET_KEY', '...')`, and a `salt` with symbols are read too. Templates, environment
  lookups, URLs, regular expressions, format strings, password hashes and sentences stay unreported,
  and so do hexadecimal and base64 salts under a plain `salt` name. The finding shows no
  character of a value with symbols. `commented-credential` follows the same rule. A scan can report
  credentials that were missed before, which can fail a `--fail-on` gate.

- **High-entropy values on adjacent lines are all reported, and a PuTTY key is reported once.** The
  `generic-high-entropy` rule skipped every second token when tokens stood on consecutive lines, and
  a token that followed another candidate after a single separator. A `.ppk` file also produced a
  finding for most lines of its public and private halves next to the `putty-private-key` finding.
  Lists of tokens and wrapped base64 data can show more findings that need verification than before.

- **The console serves its own fonts.** It asked Google Fonts for Inter and JetBrains Mono on every page
  load, its own security policy refused the request, and the browser logged an error and used fallback
  fonts. Both fonts now ship with the console, so a page load makes no request to another host. (#2479)

- **The OpenAPI specification describes a privacy policy that the server accepts.** It named the field categories
  `process_env` and `file_path` where the server knows `process.env` and `file.path`, said that zero turns a limit off,
  and did not say that `process.env` must be dropped, so every policy written from it was rejected with 400. Without
  an active policy an agent starts no detection sensor. The specification now has the server's names and limits and a
  working example.

- **The project Activity page shows whole gate values and readable chart labels.** Between 1280 and
  1440 px the gate cards cut off the threshold, so `100.0% (>= 80.0%)` read as `100.0% (>= 8`. The cards
  now take their columns from the space they have and wrap a long value. The labels of the trend chart
  were black in the dark theme too, and now use the text colours of the theme. (#2478)

- **A DAST verifier probe with an IP address target is refused when it is proposed.** With the egress broker,
  such a probe could be approved but never ran. The proposal now answers `400` and stores no approval, and
  a probe approved before this change is refused before it runs. This also refuses address probes that
  worked without the broker: add a DNS name for the host to the engagement scope and probe that name.
- **Findings on a Kustomize patch point at the patch when its target names no resource.** A patch whose target
  gives only a kind, a pattern or a selector left its findings on the resource declaration, even when it could
  reach one resource only. They now point at the patch line, also when the patch belongs to a component. A target
  that can reach several resources, or whose match is uncertain, keeps the declaration as before. Findings that
  move to the patch line are stored as new findings on the next scan. In an engagement, the ones on the old line
  stay as they are until someone closes them.

- **Fewer findings on a Kustomize overlay fall back to the resource.** A missing namespace or container setting
  lost its line when a merge patch could reach several resources, although such a patch does not cause it. A
  finding also stayed on the resource when a merge patch named one whose name or namespace a replacement had
  set, even if no other resource could be meant. These findings point at the line again.

- **Kubernetes objects inside a `List` are checked.** A manifest of `kind: List`, which `kubectl get -o yaml`
  writes for several objects, gave no findings and still counted as fully assessed. Each item of a `List`, a
  typed list such as `DeploymentList` or a nested list now gives the findings it gives in its own document, on
  its own line. An item that cannot be read makes the `iac` coverage partial, and the warning names the file.
  Exported manifests can show new findings on the next scan.

- **Asset findings no longer show an unproven `not_reachable` as a verdict.** A claim that hit reflection, left a
  symbol unanswered or had no recorded entry points proves no absence. It now reads as `unknown`, as in the
  exports, and a finding recorded as `reachable` stays so. The API schema of the asset findings also lists
  `conditionally_reachable` and `tier-runtime`.

- **A Kubernetes manifest that repeats itself through YAML aliases no longer holds up a scan.** The work on
  objects that use aliases is limited in proportion to the size of the file. An object that passes the limit is
  not checked, makes the `iac` coverage partial, and its file is named in the warning. All other objects keep their
  findings.

- **License evidence from many lockfiles merges in linear time (#2474).** Each lockfile that lists a package
  adds one evidence entry, and every merge searched all entries collected so far, so N lockfiles cost about
  N²/2 comparisons. Merges now keep an index of the evidence a component already carries. With 4,000
  generated `composer.lock` files of 100 packages each, an offline license scan went from about 11.2 s to
  3.6 s, with the same output.
- **Git reads scanned repositories with settings made by Synapse.** `--base`, secret history, git history metrics,
  project comparison and ownership files no longer use the git configuration of the scanned repository. Missing
  objects of a partial clone are not downloaded: `--base` asks you to fetch them first, and secret history reports
  itself as incomplete. Clean filters such as Git LFS do not run, so a file that one rewrites can show as changed, and
  with `--base` all lines of such a text file count as new. A link in place of a file such as `.git/index` is an error.
- **Grype starts in an empty folder.** It no longer reads `.grype.yaml` from the current folder and never checks for a
  new version, and with `--offline` it does not download a vulnerability database. Name your own file in
  `GRYPE_CONFIG` or keep it in your home folder; a file inside the scanned folder is ignored.
- **Syft follows the same configuration rules as Grype,** and works with a relative `TMPDIR`.

- **Grade badges and finding counts can be read in both themes.** The letter of grade B had the colour of its
  background in the dark theme, and grade D was faint in both. In the code view, the number of findings on a
  line disappeared in the light theme when the line was selected or under the pointer.

- **Source in a directory that is only named like build output counts for reachability.** The import scans skipped
  `src/target` (Rust), `lib/log` (Ruby), `src/cache` (PHP), `bin` and `packages` (.NET) or `env` and `build` (Python)
  wherever they were, without saying so, and a package that only this source imports became `not_reachable`. These
  directories are now left out only beside a manifest or project file, and `packages` only where a NuGet package is
  unpacked. In a Python virtual environment only the installed packages and the standard library are left out, hidden
  directories, scripts without an extension, CGI scripts and `.wsgi` files are read, `try: import x` on one line counts,
  and a symlink that can lead to unread source makes the scan
  partial. So does source that no scan reads: notebooks, Cython modules and F# projects. The JavaScript scan checks an
  excluded directory for components, MDX, HTML and scripts without an extension too. Some
  findings can lose a `not_reachable` on the next scan.

- **The kill switch works on PostgreSQL.** `POST /api/v1/redteam/halt` answered 500 and left offensive work
  orders in flight. The signed halt command ends between two microseconds, PostgreSQL stores whole ones, and
  the check on every later read then refused the order. Orders stored by earlier releases are readable again
  after the upgrade. The kill switch also no longer cancels the halt orders it has just sent to the agents, nor
  the observation orders that verify commands dispatched before the halt. A halt stays in force: there is no
  way yet to allow new response actions after it.

- **Fleet agents behind one address no longer share a budget of 60 requests per minute.** That limit is meant for
  enrolment and failed authentication, and it also counted every request of an authenticated agent. One busy agent,
  or a few agents behind one proxy, got 429 and sent telemetry up to half a minute late. A request that
  authenticates now counts only against the limit of its agent, 120 per minute. Certificate renewals have a separate
  limit of the same size.

- **A C/C++ scan has a limit on the calls it remembers.** Every distinct call that the scan could not tie to a library
  was kept in memory, so a repository of generated names could exhaust the server. A long alias had the same
  effect, because its text went into every name that used it. A scan now keeps 250,000 such calls, 250,000 qualified
  references and names of up to 256 bytes. Beyond that it counts as partial, and rules out no symbol.

- **A judgment that a separate worker confirms now has its DAST finding.** `synapse-worker` confirmed
  judgments through runtime probes but recorded no finding, so the findings list and every report left
  out the confirmed endpoint. The worker now records it. The promotion reconciliation, which runs when
  the API starts and every `SYNAPSE_PROMOTION_RECONCILE_INTERVAL`, records the finding when the worker
  stopped before it could, and for judgments confirmed before this release. It accepts a code judgment
  only when the sealed probe result named by its verdict confirms that judgment, and writes no second
  finding. A finding that cannot be recorded, also because no recorder is configured, leaves one
  `dast_finding.emit_failed` audit entry with the reason. A probe that refutes an already confirmed
  judgment no longer creates a finding, and a proven endpoint without a known fleet asset now gets one.
  Upgrade note: the first pass can add findings of severity `unknown` to existing engagements, archived
  ones included, and, with notifications on, sends one finding created event for each, without a limit.
  An older confirmation whose probe was approved by its own proposer gets no finding when the records
  show it.

- **Plain init containers are not asked for health probes (#2386).** Kubernetes rejects a liveness or
  readiness probe on an init container that is not a sidecar, so `kubernetes-no-liveness-probe` and
  `kubernetes-no-readiness-probe` no longer report one. Sidecar init containers (`restartPolicy: Always`)
  and app containers are still checked, and every other container rule still applies to init containers.

- **A scanned folder can no longer steer Syft.** This concerns scans that use Syft. With `go` on `PATH`, Syft ran
  `go` in the scanned folder, which could contact a host named in an untrusted `go.mod`, even with `--offline`, and
  could rewrite `go.mod` and `go.sum`. Syft also loaded `.syft.yaml` from the current folder, so
  `cd repo && synapse-cli scan .` used the repository's own file, which could contact a host, write a file elsewhere
  or hide packages. Synapse now turns the Go tooling off, also when `SYFT_GOLANG_USE_PACKAGES_LIB=true` is set, and
  starts Syft in an empty folder. If you keep a `.syft.yaml` in the current folder, name it in `SYFT_CONFIG` or move
  it to your home folder; a file inside the scanned folder is ignored. On machines with `go`, the Syft inventory no
  longer lists the scanned Go module itself or licenses read from the local module cache, and a few packages change
  scope from `production` to `unknown`. The production image has no `go`, so its inventory does not change.
- **An offline Syft scan no longer checks for a new Syft version.** Each scan asked `toolbox-data.anchore.io`, also
  with `--offline`.

- **A subfinder search that finds nothing no longer fails as not observed.** Subfinder ran with `-silent`,
  which suppresses the source table of `-stats`, so every search without names ended `failed` at stage
  `no-source-answered`. Subfinder now runs without `-silent`, and Synapse reads the table from standard
  error. When at least one source answered, the run ends `succeeded` with an observed count of 0. When none
  did, the error names the failing sources. Sources that print an empty row without an answer do not count.
  Standard error of a recon tool is now sealed without URLs and without credentials in the usual forms, such
  as `api_key=` or a bearer token, and subfinder no longer checks for updates.

- **A short shortage on the host no longer keeps the worker down.** The sandbox self-check treated every
  failure except a timeout as a refusal, so one `Resource temporarily unavailable` stopped
  `synapse-sandbox-check` after a single attempt, and the check unit does not restart. A lack of processes,
  memory, file descriptors or disk space, and a killed probe, are now retried within the same readiness
  window. A refusal is still reported at once.

- **Security hotspots can be reviewed on a phone or in a narrow window.** Below 1024 px, the inspector takes the
  place of the list when a hotspot is selected, and closing it returns to the same row. Before, selecting a
  hotspot showed nothing.

- **The project Activity page is readable in both themes and on a phone.** Gate values had a contrast of 3.1:1
  in the light theme, and a card under the pointer went down to 1.1:1 in the dark theme. Success and error text
  is now one step darker in the light theme on every page, as warning text already was. The trend chart is
  drawn at the width of its card, so its text keeps its size on a narrow screen, and labels that would overlap
  are left out. The history table has one row per analysis with its commit, and no longer makes the page
  scroll sideways.

- **A refused agent recon run names the settings that fix it.** The worker's refusal of a
  capability-sensitive tool such as `naabu` named them only for recon runs that a person started.

- **The SPDX exports show which dependencies are direct and say when they cannot.** The SPDX 3.0.1 export
  dropped every edge from the project, so no dependency was marked as direct; it now describes the project
  and carries the same edges as SPDX 2.3. In SPDX 2.3, one npm lockfile used to hide the note for the whole
  document, so a gem declared in a `Gemfile.lock` beside it read as transitive. The comment in both formats
  now names each package type whose direct dependencies the inventory does not record. An imported generator with a scoped name keeps it (`@cyclonedx/cyclonedx-npm-1.19.3`),
  and the SPDX exports show only the last element of a scanned folder's path, also for an imported
  document. When an imported document names its subject or a component by a URL with credentials, the
  CycloneDX and SPDX exports redact them.

- **Missing duplication is also told apart from zero in older analyses, Activity and pull request comments.**
  An older analysis imported without a duplication report recorded a density of 0, and Overview and the
  analysis detail card showed it as a measured 0%; they now show it as unavailable, as Measures does. The
  stored gate decision does not change. Activity shows 0% instead of unavailable when a duplication report
  had no eligible lines, and the pull request comment shows "Duplication n/a" instead of 0.0% when there
  was no report.

- **More gem platform builds get the advisories of their gem version.** Builds for `armv6l`, `armv7l` and
  `universal.x86_64`, such as `libv8 3.16.14.19-armv7l-linux`, were still compared as pre-releases. A
  platform is now read the way RubyGems reads it: any CPU name followed by a known operating system, or a
  known operating system alone. A `-` suffix that starts with a pre-release marker (`1.0.0-rc1`) or names
  no operating system is still not a platform. An advisory that lists a version for one platform, such as
  `1.16.4-java`, no longer matches builds for other platforms. It still matches the plain version, because
  an installed gem in an image is listed without its platform. With the local advisory store, a listed
  platform build is no longer suggested as the fix for that platform.

- **A Java query built from a lambda parameter is reported again when a string constant has the same
  name.** `(table, id) -> stmt.executeQuery("SELECT name FROM " + table)` beside
  `private static final String table = "users"` was read as the constant and dropped, because only a
  last or single lambda parameter counted as shadowing it. Every parameter in the list now counts,
  typed or untyped, on one line or across several. So does a name declared by an `instanceof` or `case`
  pattern. Queries built only from literals and constant fields stay unreported, including beside a
  switch rule whose label or guard names the constant (`case TABLE -> 1`,
  `case Name n when eq(table, n) -> 1`). A file that writes ASCII characters as unicode escapes, such as
  `\u002a`, is not checked for constants, so its queries built from a constant are reported.

- **The egress broker accepts every held sandbox child.** Approved, in-scope recon and DAST runs failed at
  random with `unauthorized sandbox process`, more often on a loaded host. The broker also looked at
  bubblewrap's status descriptor, which the child closes early and whose number it then reuses for sockets
  and directories. The broker no longer looks at it. It still requires the open block pipe, which shows that
  the tool has not started, and every other check of the process. A DAST verification run that the broker
  refuses now fails with `egress_refused` instead of `run_failed`.

- **License notices in Go module subfolders no longer hide gaps.** A shipped notice whose text matches no
  known license, or that is larger than 1 MiB, used to disappear while the module counted as covered. It
  is now listed as `LicenseRef-unrecognized` with its path; the module needs review, has reason
  `license_file_unrecognized` and does not count toward coverage. The same reason replaces
  `license_only_in_subfolder` when the module's root license file is the unrecognized one. A scan reads at
  most 16 MiB of subfolder notices and stops when it is cancelled or times out, and notices it did not
  read are listed the same way, so a denied license in one of them creates no finding. A subfolder notice that repeats the module's own license no longer sends
  the module to review. As before, a denied license such as GPL-3.0 in a shipped subfolder creates a
  "Denied license" finding.

- **License exports hold only valid SPDX identifiers and expressions.** A Composer choice such as
  `["proprietary","MIT"]` was exported as the CycloneDX expression `proprietary OR MIT`, which is not
  valid. It is now `LicenseRef-proprietary OR MIT`, in SPDX 2.3 and 3.0.1 too, and SPDX 2.3 documents
  define each `LicenseRef-` they use. All three formats now decide what is an SPDX identifier from the SPDX
  License List 3.29.0: `SSPL-1.0` and other listed licenses keep their identifier, and `BSD` or a custom
  name never gets one. Two different names never share a `LicenseRef-`; `acme` and `LicenseRef-acme` are
  the same name. License policy now judges every part of `MIT/GPL-3.0-only`, in any ecosystem, instead of
  allowing it because of the first one, so `--fail-on medium` or lower can fail on it. The exports keep
  that value as recorded.

- **Each Gemfile.lock platform build keeps its own dependencies.** The edge parser kept one version per
  gem name, so the last build listed received the dependencies of every build: on the public RubyGems
  Guides lockfile, 48 of 105 declared edges were missing from the export and 3 were invented, such as
  `nokogiri` for `x86_64-linux-musl` depending on `mini_portile2`. Builds are now separate nodes, and a
  dependency on a gem with several builds links to the build for the same platform, then the generic
  build, then the only build, then every build when the gem has at most 64 builds, and otherwise the
  first build in version order. The bound keeps the graph linear in the lockfile size: without it, a
  444 KB lockfile with 6,000 builds of a gem depending on a gem with 6,000 builds made 36 million edges.
  All 105 edges of the Guides lockfile are exported and none is invented, the result no longer depends on
  entry order, and lockfiles without platform builds keep their edges. When a dependency links to the
  first of several builds, the scan warns and reports partial inventory coverage. One scan adds at most
  100,000 edges by linking to every build. The rule is in the scan coverage guide.
- **The packaged worker runs tools on Ubuntu 24.04.** `ProtectKernelTunables=true` in
  `synapse-worker.service` and `synapse-worker-sandbox-check.service` made the kernel refuse the
  `/proc` that bubblewrap mounts for every tool run, so the strict sandbox suite failed and the worker
  never started. Both units drop that setting and keep the rest of their hardening; the worker user
  still gets `Permission denied` writing `/proc/sys` and `/sys`. The sandbox startup probe now mounts
  `/proc` and `/dev` the way a run does, so a host that refuses the mount fails when the runner is built
  instead of on each run.
- **The sandbox reports a refused isolation probe at once.** A refused bubblewrap probe, a missing
  bwrap or an unbuildable seccomp filter cannot clear by waiting, yet the worker and
  `synapse-sandbox-check` retried them until the readiness window closed and then failed with
  `cgroup limits are required but unavailable`. They now fail on the first attempt under their own
  name, for example `bubblewrap isolation self-check failed: ... Can't mount proc on /newroot/proc`.
  A probe that times out, and a runner that cannot yet enforce resource limits, are still retried.
- **Equal code gets the same cognitive complexity in every language.** An `else if` chain scored 6 in
  JavaScript, TypeScript, and Rust, 5 in Swift, and 3 in Python, and a plain `else` added nothing in
  Java, Go, C, C++, C#, Scala, and Kotlin. Every grammar now adds 1 for each `else if` and for the final
  `else`, and keeps the branch bodies at the nesting depth of the leading `if`. Python `elif` bodies no
  longer nest one level too deep. Python `match` counts once rather than once per `case`. Ruby `if`,
  `while`, `when`, `rescue`, and similar keywords are no longer counted twice, in cognitive and in
  cyclomatic complexity. C# `foreach` loops and `switch` expressions, Scala `&&` / `||`, Ruby and PHP `and` / `or`, and Ruby statement modifiers now
  count. Remaining language differences are listed in the code quality guide. The first analysis after
  upgrading shows the change as a cognitive delta on unchanged code; that delta is the correction.
- **A subfinder search that reached no source no longer reads as an empty result.** Subfinder asks
  public passive sources and never contacts the target, so under a scope-derived egress policy or a
  network-isolated sandbox every source fails and the tool still exits 0 with no names. The run used
  to end `succeeded` with `resultCount` 0. Subfinder now runs with `-stats`, and a run with no names
  in which no source finished without an error ends `failed` at stage `no-source-answered`, with the
  failing sources in its error and no observed count. Its results read as `available: false` with
  reason `not_observed`. A run whose sources answered with no names still reads as an empty result.
  The troubleshooting guide states the egress subfinder needs.
- **A worker on another host can analyse an uploaded Project archive.** The archive stayed in the API's
  `SYNAPSE_PROJECT_UPLOAD_DIR` and only its path reached the worker, so a worker with its own
  `/var/lib/synapse` failed with `archive target is not readable` every time. With `SYNAPSE_BLOB_ENDPOINT`
  set, the API now copies each upload to the object store under a tenant-scoped key, and a worker that lacks
  the file fetches the copy for the job's tenant, analyses it, and deletes it. Without an object store, the
  error names `SYNAPSE_PROJECT_UPLOAD_DIR` and `SYNAPSE_BLOB_ENDPOINT`, and the deployment guide and
  `packaging/worker.env.example` say the directory must be shared. Deleting a Project now also deletes its
  uploaded archive.
- **A verifier probe now needs someone other than its proposer to approve it.** The DAST decide route
  refused a proposer's own approval only for an active scan, so one account holding both the operate
  and review rights could propose, approve and run a runtime verification probe and end up as the
  judgment's verifier. A probe proposal now records its proposer. The decide route answers `403` to
  the proposer's approval, on every retry, and records nothing; the proposer may still deny. The run
  refuses an approval its proposer decided, or one without a recorded proposer, before the probe is
  admitted, so no packet leaves. The DAST guide and the console walkthrough describe the same rule.
  Upgrade note: a probe proposed before this release names no proposer and must be proposed again.
- **A dispatch-only API accepts `naabu` and leaves the sandbox decision to the worker.** The API refused
  every `naabu` run with 403 unless its own process had a sandbox, which a dispatch-only API never
  builds, so a deployment with a confined worker could only run `naabu` through the development override
  `SYNAPSE_RECON_ALLOW_CAPABILITY_SENSITIVE`. When runs go to the durable queue, the API now checks scope
  and live recon and queues the run; the worker refuses it at the authorize stage when its own sandbox
  cannot enforce scoped egress. An API that runs tools itself without that sandbox still refuses. Each
  refusal names the settings that fix it for that process: `SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only`
  or a sandbox with `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` on the API, and `SYNAPSE_EGRESS_BROKER_SOCKET`
  with the egress grant authority on the worker.
- **The engagement guide and the console now state the authorization window's two-minute tolerance.** The
  execution guard accepts a run from 2 minutes before the start until 2 minutes after the end to allow for clock
  differences, but nothing said so, and the Settings note only read "±2 min skew". The Governed assessments guide,
  the create form and the Settings window editor now say when traffic really stops, and a docs test keeps the
  stated number equal to `engagement.AuthorizationClockSkew`.
- **The C rule `c:null-pointer-dereference` no longer reports writing zero through a pointer.** It
  searched the function text for `p = 0`, which also matched `*p = 0`, `s->p = 0` and `gap = 0` when the
  dereferenced pointer was `p`, so `void reset(int *flag) { *flag = 0; }` was a high-severity finding that
  failed the managed gate. The rule now reads the syntax tree and counts only an assignment or
  declaration that sets that exact variable to `0`, `NULL`, `nullptr` or a cast of one. `int *p = 0;
  return *p;` and the `NULL` form are still reported.

- **Joining the lockfiles that pin one package version no longer slows down with their number, and the kept
  checksum no longer depends on folder order.** Each further lockfile copied and sorted the whole list of
  paths: 4,000 `Gemfile.lock` files with the same 100 gems took over two minutes and now take seconds. When
  two lockfiles record different digests for one version, a third one that repeats either digest no longer
  brings it back. Two Python lockfiles (`Pipfile.lock`, `poetry.lock`) that list the same hashes in another
  order keep a checksum: the smallest of the recorded hashes. A pnpm workspace member that two lockfiles cover
  lists its `package.json` once. The producer version is now `ownsbom/0.38.0`, so SBOMs cached under an earlier
  version are regenerated.

- **PDF reports state when they cannot draw Chinese, Japanese or Korean text.** The embedded
  Liberation Sans fonts have no glyphs for these scripts, so such characters appear as empty boxes
  while the text layer still extracts correctly. The security report and the document artifact PDF
  now check every text they draw against the fonts' cmap tables and, when a character is missing,
  add a rendering note under the title. The note names the scripts and up to ten findings with an
  affected title. In the security report it also points to the HTML and DOCX exports. A character
  above U+FFFF, such as an emoji, no longer stops the PDF: it is written as a code such as
  `\U0001f600` and disclosed. Tabs, line breaks and the ideographic space are drawn as plain spaces.
  A report whose text the fonts draw keeps the same bytes; no font was added.

- **`scan` discloses test-scope findings without a severity.** They stay exempt from `--fail-on`, but
  they left no trace: no notice, and zero in every `gate` count. They are now counted in
  `gate.background_exempt` and in the test-scope notice, like a rated finding. Exit codes are unchanged.

- **Image scans no longer match a vendor Go toolchain as the upstream release.** Text after the Go
  version was ignored, so `go1.21.3 (Red Hat 1.21.3-4.el9_4)` was matched as upstream 1.21.3 with
  complete coverage. Only an experiment suffix is accepted now, including the `go1.27.3-X:arenas` form;
  any other suffix is listed as not assessed. A Go binary that records no Go version is now also listed
  as not assessed, and its modules count as not read, where it used to read as clean.

- **A scan discloses advisory records the catalog withheld.** An import that could not merge a record,
  such as one joining two CVE identities, printed it once on stderr and dropped it. A later offline scan
  of a package that record covers reported complete coverage with the finding missing. The import now
  keeps the record by source and record id. A scan of a package version it names lists it in
  `withheld_advisories` with a source warning. When the record's ranges include the version or cannot
  be evaluated for it, the `sca` engine is partial with `advisory_withheld` and `--require-complete`
  exits 1. Scans of other packages are unchanged, and a later import that merges the record clears the
  notice. Migration `0294` adds the `advisory_withheld_records` and `advisory_withheld_packages` tables.

- **Private Python builds get the fix their lineage publishes.** A PyPI fix such as `1.0+abc.10` is now
  ordered against the installed build with the same local-version rules that match the range, so
  `1.0+abc.2` reports `FIX_AVAILABLE` instead of `ADVISORY_DATA_INVALID`. When the order cannot be decided,
  as for `1.0` or `1.0+abd` against that fix, the finding reports `FIX_ORDER_UNRESOLVED`, lists the fix in
  `UnresolvedFixedVersions`, and sets `MatchUnresolved` with a sentence in the description. A fix that is
  really older is still rejected. Both the stored advisory source and the live OSV path apply the rule.
- **A SAST guard on one member of a request container no longer covers another member.**
  `if (!validate(q.debug))` used to mark `fetch(q.url)` as `guarded`. A guard now counts for a sink
  that reads members of a container only when it checks one of those members or the whole container
  (`validate(q.url)`, `validate(q)`). Three related cases no longer produce `guarded` evidence: a
  check on `req.query.url` before `url = req.query.other`, a check on `debug` when the sink reads
  `config.debug`, and Python `validate(target=debug)`, whose keyword argument used to be tracked as an
  assignment to `target`.
- **SAST guard evidence counts only the checked expression.** A check on an unrelated variable used to
  mark a finding `guarded` when its line also named the sink variable in a trailing comment, a block
  comment or the statement it runs when it rejects the request (`if (!validate(debug)) return
  log(target)`). Only the condition of the guard now decides which variable it checks, so such a
  finding stays `propagated` and `needs-runtime-proof`. A guard whose condition names the sink
  variable, or a value derived from it, still counts.
- **A long engagement name no longer prints over the PDF subtitle.** The name row in the PDF
  title block grows when the name wraps, keeping 1 mm before the "Generated" line. A one-line
  name keeps the original 8 mm row, so short names render where they did.
- **PDF findings rows are separated when a title wraps.** Each finding row now keeps 1.5 mm
  below it, so a wrapped title's last line no longer sits one line pitch from the next finding.
  Before, every baseline in the table was 8 pt apart, inside a row and between rows alike.
- **The SBOM scan cache covers workspace members that the scan does not walk.** A `pnpm-lock.yaml` or
  `bun.lock` can name a member in a skipped folder such as `vendor/lib`, or behind a symlink. The cache key did
  not cover that `package.json`, so a second tree with another version of the member got the first tree's
  inventory. Such a scan is no longer cached, and entries that the owned producer stored before this change are
  not used. An inventory is also not stored when one of its inputs changes during the scan.
  `docs/guide/configuration.md` describes the key and its cost, also for the optional Syft producer.
- **The SBOM scan cache no longer reports one source tree's packages for another.** The cache key was file
  metadata (relative path, size, modification time) plus the producer version, so two trees whose files
  shared that metadata, as reproducible archives make them, got whichever inventory was stored first: a
  `go.mod` requiring `golang.org/x/crypto` v0.52.0 was reported at v0.36.0 after scanning a tree that required
  v0.36.0. The producer identity in the key now carries input content. The owned producer hashes every
  manifest it reads and each companion file it reads beside one (`go.sum`, `package.json`, `Cargo.toml`,
  `Gemfile`, `pubspec.yaml`); the optional Syft producer hashes every regular file and does not cache a tree
  over 1 GiB. The same tree checked out in another directory is still a hit. A manifest replaced in place by
  one of the same size and time is a miss too. `docs/guide/configuration.md` describes what the key holds.
- **Every lockfile that pins a package version is listed on its component.** When two services each
  locked the same version (for example `svc-a/package-lock.json` and `svc-b/package-lock.json` both
  pinning `minimist` 1.2.5), the owned producer kept only the lockfile it walked first, so the owners
  of the other service were never told. The component now lists every such lockfile in a sorted
  `Locations`, the CycloneDX export carries each one as an occurrence, and ownership routing uses all
  of them; a project root that introduces the package no longer marks the routing incomplete, because
  its lockfile is one of those locations. The package and its vulnerabilities are still counted once.
  npm, pnpm, Yarn and Bun are covered. A checksum one lockfile records is kept whichever lockfile is
  read first, and dropped when two locks record different digests. The producer version is now
  `ownsbom/0.37.0`, so SBOMs cached under an earlier version are regenerated.
- **A gem platform build gets the advisories of its gem version.** `Gemfile.lock` records a platform
  build as `nokogiri (1.16.5-x86_64-linux)`, and the RubyGems comparator read the platform as a
  pre-release, so the build sorted below 1.16.5: an advisory fixed in 1.16.5 was reported on it, one
  introduced in 1.16.5 was missed, and a version listed by name (1.16.4) did not match its builds.
  The comparator now orders a Bundler platform build (Linux, musl, macOS, Windows and Java names) as
  its release, so ranges, listed versions and suggested fixes match the plain version, and the OSV
  source is queried with the release version. A `-` suffix that is not a platform, such as
  `1.0.0-rc1`, stays a pre-release, and each platform build stays its own component in the inventory.
- **SPDX 3.0.1 exports carry dependency relationships and declared licenses.** The default SPDX export
  (`GET /api/v1/engagements/{id}/export/spdx`) now has the same package edges as the SPDX 2.3 export of
  the same scan: runtime edges as `dependsOn`, optional and provided edges as `hasOptionalDependency` and
  `hasProvidedDependency`, and development and test edges as `LifecycleScopedRelationship`. Each package
  with a recorded license gets a `hasDeclaredLicense` relationship to a `simplelicensing_LicenseExpression`;
  a proprietary or unresolved value is written as a `LicenseRef-`, and a package with no recorded license
  gets no license relationship. The document comment states what is left out. Every export shape now
  validates against the official SPDX 3.0.1 JSON schema.
- **Licenses in Go module subfolders are reported.** A license file below a vendored module's root
  (for example `internal/bundled/LICENSE` or `third_party/zlib/LICENSE`) was ignored, so coverage could
  read 100% while part of the shipped code had a different license. Each such notice is now listed with
  its path and the folder it covers (`notices` in `--json` license rows, `synapse:license:evidence` in
  CycloneDX). A notice for shipped code is added to the module's licenses as a folder-scoped grant
  marked for review; it never replaces the root license. A module whose only notice is in a subfolder
  stays unknown with reason `license_only_in_subfolder`, so it does not count toward coverage. Notices
  in `testdata`, test, fixture, example, sample and demo folders, and in folders the Go tool ignores
  (`_x`, `.x`), are kept as evidence only. A nested module listed in `vendor/modules.txt` keeps its own
  notices.
- **EC2 instances are recorded as public when any network interface has a public address.** Cloud posture
  runs read only the main public IPv4 address, so an address on a second interface or a secondary private
  address, and global IPv6 addresses, were missed. The value still does not say whether the instance can be
  reached.

- **S3 buckets with a public ACL are no longer recorded as private.** Cloud posture runs now combine the
  bucket policy, ACL, object ownership and the bucket and account public access block settings. A bucket
  whose public policy is restricted by those settings is no longer reported as public. If a setting that
  could change the answer cannot be read, public access is unknown and a coverage gap names the bucket. The
  AWS inventory role needs four more read permissions, and the egress allowlist needs one more host per
  account. Runs send more requests per bucket, and a run that reaches its time limit now keeps what it
  read and reports a gap instead of failing. A finding whose cause could not be read again keeps its
  attack-path link. See `docs/guide/cloud-posture.md`.

- **Every Project page now shows missing and zero duplication the same way.** Without a duplication report,
  the analysis detail card showed "Duplication 0%" while its gate card read "no data", and a report with no
  eligible code lines showed as unavailable on Overview although the gate recorded a measured 0. Overview
  and the detail card now read the same measured-or-unavailable answer as the gate and Measures: no report
  is unavailable, a report with no eligible lines is 0%, and nonzero values are unchanged. Analysis
  responses add `duplication_available` so clients can tell the two cases apart.
- **Running an undecided DAST proposal answers 409, not a retryable 500.** The scan run route and the
  runtime verification run route now reply "action awaiting human approval: decide the approval before
  running it" with code `conflict` and `retryable: false`, through the shared error mapping, so any
  route that hands it a pending approval answers the same way. The approval gate is unchanged: the
  target receives no request, nothing is stored, and the refusal is no longer logged at ERROR. A durable
  verification run submitted for an undecided action now fails with `approval_pending` instead of
  `run_failed`.
- **A global audit append links to the global chain, not to a newer tenant row.** On a connection
  that bypasses row-level security, `Record` and `RecordOnce` read the chain head as the newest hashed
  `audit_log` row of any chain. When that row belonged to a tenant chain (`hash_version = 2`), the new
  global row linked to it, and `synapse-verify-restore` then reported the global chain broken. Both
  paths now read the newest `hash_version = 1` row, and a database with only tenant rows starts the
  global chain with an empty previous hash. Existing rows are not rewritten.
- **A PHP license scan uses the licenses `composer.lock` records.** Each package now carries the license
  its lock entry lists, with the lock as the source, in the JSON report and the CycloneDX export. Before,
  every Composer package read as having no license, so an offline scan warned `No license metadata
  resolved` even with the data in the scanned file. Several licenses on one package stay a choice
  (`Apache-2.0 OR MIT`), as Composer defines them. A missing value, or one that is not a string or an
  array of non-empty strings, still leaves the package without a license. A `proprietary` value keeps
  that text, policy files it as proprietary, and the CycloneDX export writes it as a license name, not as
  an SPDX id. The same applies to any value policy cannot resolve. SBOMs cached by an earlier version are
  regenerated.
- **Image scans check the Go standard library compiled into each binary.** The installed-package
  catalog read a binary's main module and dependencies but not the Go version in the same build
  information, so standard library advisories never matched: etcd v3.5.7 missed 116 affected records
  while coverage read complete. Each Go binary now adds a `pkg:golang/stdlib` component at its Go
  release (`go1.20` is 1.20.0, `go1.21rc2` is 1.21.0-rc.2), so binaries built with different Go
  versions keep their own findings and binaries sharing a version share one component with every path.
  A development, custom or missing Go version is listed in a source warning as not assessed and marks
  the vulnerability engine partial with `analysis_incomplete`. Module matching is unchanged.
- **The SPDX 2.3 export is valid for an empty inventory, marks direct dependencies, and names only the
  tools that produced the inventory.** An empty inventory exported `packages` and `relationships` as
  `null`, which the official schema rejects; they are now arrays. The document now describes a package
  for the scanned project, which `CONTAINS` every inventoried package and `DEPENDS_ON` the packages its
  manifests declare, so a direct dependency differs from a transitive one; on the Immich Dart lockfile the
  export marks the same 72 direct dependencies as CycloneDX. A graph without project-level rows says so in
  `creationInfo.comment`. `creationInfo.creators` no longer names Syft for scans the owned producer ran:
  it names Synapse, plus Syft when the scan used it or the generator an imported document declares.
- **A DAST scan with an IP address target is refused when it is proposed.** Before, an in-scope
  target such as `http://203.0.113.50:8000/` was stored as a pending approval, approved, and then
  failed at run time with `invalid egress domain ... must not be an IP literal`, because the helper's
  egress policy pins a DNS name. The proposal now answers `400` with "DAST scan target must use a
  host name, not an IP address" and stores nothing. IPv4, IPv6 (including zoned and IPv4-mapped
  forms) and numeric IPv4 spellings are refused the same way, and a run body with an address target
  is refused before the helper starts. Host name targets and scope checks are unchanged. The DAST
  guide states the rule.
- **One agent's empty sensor health report no longer blocks another agent's.** An empty coverage
  observation names no agent, so two agents of one tenant that recorded one at the same instant derived
  the same report ID; the control plane refused the second with 409 and that agent's P0 health queue
  stopped while its heartbeats still succeeded. Sensor-state reports now go out under an ID scoped to
  the sending agent (`sensorstateship.AgentReportID`), deterministic per agent and WAL record so a retry
  is still stored once and a reused ID with different content is still refused. A report an older agent
  saved under the bare WAL ID is re-issued under the scoped ID only when the control plane answers that
  the bare ID holds other content, so an agent stuck on this conflict drains its queue after upgrading.
- **A quoted shell command no longer hides a request-chosen `executable=` or `env=`.**
  `subprocess.run("ls -- " + shlex.quote(d), shell=True, executable=a)` and the same call with
  `env={"LD_PRELOAD": a}` are reported again as command injection, since the caller still picks the
  program or a library loaded into it. Constant values (a string literal, `None`, the process's own
  environment, or a dict of string literals) add no finding, and a call that continues on the next line is
  reported because its other arguments cannot be seen. The skip also accepts three more fully quoted forms:
  a `%` tuple of quoted operands (`"cp -- %s %s" % (shlex.quote(a), shlex.quote(b))`), adjacent string
  literals (`"ls " "-l -- " + shlex.quote(d)`) and a parenthesized command text. A tuple that mixes a raw
  value with quoted ones is still reported.
- **The Engagements page no longer reports zero engagements when the list fails to load.** After a
  failed first load it shows the error and a Retry button, with no zero totals, no "0 engagements
  found" and no "No engagements yet". When a later refresh fails, the page keeps the list that last
  loaded and says it may be out of date, with a Retry button. An account with no engagements still
  sees the empty state.
- **PDF finding titles keep a 2 mm gap before the status column.** A title line that filled its
  column used to end 0.27 pt from the status, so a row read as `ssti-arithmeticopen`. Titles now wrap
  inside the column minus the gap, and an unbroken identifier is split to the same narrower width,
  so no characters are lost and the first row still stays with the table header.

- **`Gemfile.lock` and `Pipfile.lock` packages from git, a URL or a local path are disclosed.** They were
  missing without a warning while coverage read complete, and a `Pipfile.lock` entry with both a source and a
  version was listed as the PyPI package with that name. A warning now names each package without its URL or
  path, dependency resolution is partial, and `--require-complete` exits 1. The project's own entry, such as
  `PATH remote: .`, does not count. A package from another folder of the scanned project is named without
  changing coverage.

- **A required pnpm package that is missing from its lock makes dependency coverage partial at any depth.** Only
  a direct dependency of the lock's own project did. A package that another package or another workspace
  member requires now counts too, and `--require-complete` exits 1. Missing optional packages do not count.
  `scan --sbom` now prints the source warnings of a complete scan on stderr, as `--json` does. Before, it
  dropped the warnings of every parser.

- **Every document of a `pnpm-lock.yaml` is read.** pnpm 11 and 12 can write a first YAML document for pnpm
  itself and for `configDependencies`. Only that document was read, so the project's own dependencies were
  missing while coverage read complete. The project's packages are now listed as in a lock with one document,
  and the packages of the first document are listed as development dependencies. A lock with an unknown
  layout or `lockfileVersion` reports partial dependency coverage.

- **A DAST finding whose stored proof fails review is no longer shown as runtime-confirmed.** The
  console lists, new tickets, PDF, HTML, DOCX, SARIF and the agent tools now title it `Proof not valid:`
  or `Proof not available:` and say why. The stored finding, judgment and proof are unchanged.
- **`packaging/scripts/build-worker-package.sh` stops before it deletes earlier output when `nfpm` is
  missing.** The message names the tool. The packaging and AWS staging checks no longer pipe into
  `grep -q`, which could fail at random or hide a forbidden setting.

- **A pnpm lock that requires a remote tarball or git package reports partial dependency coverage.** The
  package was missing from the inventory while coverage read complete, or was listed with its URL as the
  package name, credentials included. A warning now names the dependency without its URL, dependency
  resolution is partial with `dependency_unresolved`, and `--require-complete` exits 1. Optional
  packages, `link:`, `workspace:` and `file:` references do not count.

- **Judgments backed by a self-contradictory active DAST proof no longer read as confirmed.** The verifier now
  refuses a proof whose response size and body hash disagree on whether the body was empty, or whose
  excerpt cannot come from the recorded body. `GET /judgments` shows an earlier confirmation of such a
  proof as `unsupported`, and a new one is refused. Stored judgments and sealed proofs are unchanged.
  Findings already created from them stay open and still read as runtime-confirmed in reports.

- **Project measures count each code-quality issue once.** After a full scan, issues from the
  code-quality report were counted twice in the issue counts and remediation effort, while the issue list
  and the gate were correct. Stored analyses keep the inflated numbers, so the first analysis after the
  upgrade can show a drop that is a correction, not an improvement.

- **SARIF findings and sealed scan evidence name the image platform they were found on (#1987).**
  Image-scan SARIF sets `synapse.imagePlatform`, `synapse.imageDigest` and `synapse.imageIndexDigest` on the
  run and each result, suffixes result messages with `" [<platform>]"`, and scopes the
  `synapseFindingKey/v1` fingerprint with the platform so platforms of one image stay distinct on ingest.
  The manifest digest stays out of the fingerprint and the message, so a rebuilt image keeps its
  fingerprints and approvals. Sealed scan evidence carries an `image` block with reference, platform and
  digests. Scans without image metadata keep byte-identical output, and an image scan whose platform is
  unknown keeps the legacy fingerprint. **Action needed:** the first image scan pushed after the upgrade gets
  new fingerprints, once. Decisions recorded on earlier image findings, such as approvals, do not apply to
  the new ones, so record them again. An old decision is not marked as orphaned while the old finding is stored.

- **Swift raw strings now parse consistently on musl.** Intermittent parse failures
  could cause diagnostics to change between runs on the same file.

- **Bundler inventories retain recorded artifact checksums.** SBOM exports carry the SHA-256
  checksum recorded for the exact gem version and platform in `Gemfile.lock`.

- **The Project Overview New Code tiles show measured coverage and duplication.** The New Code lens
  always reported Coverage and Duplications as "Changed-line metrics are not available", even when the
  analysis measured `new_coverage` and `new_duplication`, so the same screen showed a measured 50% in the
  failed gate card and "not available" in the tile below it. The lens now reads the stored measures the gate
  evaluates: a measured value, including 0, is shown, and the changed-line reason is kept only when the
  analysis did not measure it (no added line ranges, or no line coverage or duplication report).

- **The Project Analysis New Code summary shows changed-line measurements.** Coverage and
  duplication use the stored New Code values and distinguish a measured zero from missing data.

- **SPDX 2.3 exports retain recorded package dependency relationships.** Required, optional,
  development, test, and provided edges between unambiguously identified packages keep their
  recorded endpoints and relationship types.

- **Confirming a DAST judgment reviews its sealed proof first (#2022).** A proposed DAST judgment whose
  sealed passive proof contradicts itself, cannot be read or is missing is refused with an explicit
  reason instead of being confirmed and emitted as a finding. The worker applies the same review and
  records the refused verification run as failed. Re-verifying an already-confirmed judgment is also
  reviewed. Refuting verdicts, consistent passive proofs and active proofs are unchanged, and the
  stored judgment and sealed proof bytes stay untouched.

- **C/C++ aliases and typedefs resolve only in the scope that declares them.** The C/C++ reference scanner
  applied every namespace alias, using-declaration, alias declaration and typedef file-wide, so two classes
  that declared `using T = A;` and `using T = B;` borrowed each other's type, and a namespace alias declared
  inside a namespace applied outside it. A binding now applies in its own class, namespace or block from
  its declaration on; a reopened namespace and an out-of-line member definition see the scope's own
  aliases, an anonymous or inline namespace adds no scope, and an alias a class declares after a use stops
  the lookup rather than falling back to an outer one. An out-of-line definition with nested qualifiers
  (`void A::B::f()`) searches each qualifier, innermost first, and a class with a base clause, or an
  out-of-line member of one, leaves a type or using-declared name it does not declare itself unresolved,
  since a base may declare it. Four other shapes no longer produce a wrong reference: an operand in a
  constructor's member initializer or a call's arguments (`rate_(ns::kRate *s)`) is no longer read as a
  declaration, an out-of-line operator body withholds outer using-declarations as other member bodies
  do, an array of smart pointers reaches the pointee only through an element (`a[0]->go()`, while
  `a->reset()` is recorded as unresolved), and an out-of-line definition such as `Foo::Foo() : a_(1) {}`
  is no longer reported as a call to itself.

- **A replayed keyed audit record no longer appends a second row on a connection that bypasses
  `audit_log` row-level security (#2077).** `postgres.AuditLog.RecordOnce` fell through to the plain
  append path when `row_security_active('audit_log')` was false, so a matching replay of a keyed entry
  such as `evidence.captured` wrote another row. Tenant-bound entries carrying a metadata
  `idempotency_key` now take the idempotent global-chain path, keeping one row per key and the exact
  timestamp comparison that reports `shared.ErrConflict` on a changed time. `RecordFirstObservation`
  and unkeyed `Record` are unchanged.

- **`synapse-cli --push-sbom` sends CycloneDX and image SBOMs name their platform and digests (#1987).**
  `--push-sbom` posted Synapse's internal SBOM JSON, which the engagement import rejects because it is not
  CycloneDX, so every push failed. It now sends the same CycloneDX 1.6 document as `--sbom`, and an image
  scan's `metadata.component` is a `container` with the manifest SHA-256 and `synapse:image:platform`,
  `synapse:image:digest` and `synapse:image:index_digest` properties. An imported SBOM with a `container` root
  now marks what that root lists as direct, as it does for an `application`. `--platform all` with `--push-sbom` is
  refused with exit 2 because an engagement holds one active imported SBOM, and the report under `--platform all`
  no longer tells the operator to pass `--platform`.

- **SARIF export keeps two redacted secret observations at one path and line distinct (#1995).** A
  secret finding now records its introducing revision in `properties["synapse.historyRevision"]`, and
  findings stored before structured source locations recover `file:line` from their `:history` dedup key
  instead of losing their location. A secret finding's own description no longer fills the shared rule's
  full description, so redacted match text and author metadata stay out of the rule definition.

- **SAST result accounting honors the configured finding budget and scope (#1994).** A custom finding
  cap was still reported as 500, so an exact-limit scan read as within the limit and a larger budget read
  as reached; the report now carries the configured limit. Out-of-scope context files are no longer
  counted as retained-but-unevaluated inputs, so a complete scoped scan stays complete. A license-only
  rescan that merges a stored full scan now keeps its `result_accounting` rows and any matching
  incomplete-scan warning.

- **An active DAST phase stopped by a rejected certificate records the certificate category.** A
  connection whose TLS certificate the client rejected was counted like a transport failure, so a
  phase with fewer than five rejected probes completed with no reason and a stopped phase stored
  `request_failed`. The active phase now stops on the first rejected certificate and records
  `certificate_expired`, `certificate_not_yet_valid`, `certificate_mismatched` or
  `certificate_untrusted`, and reports keep those codes after reload instead of printing
  `unrecognized`. No certificate field, host name or verifier text is stored, and verification
  policy is unchanged.

- **A version-3 DAST source-map proof recording a `HEAD` response no longer verifies as a published
  artifact.** `VerifyProof` checked only for a 2xx status and a non-empty body digest, so a hash-valid
  `sensitive-public-artifact` proof claiming a body that its recorded `HEAD` response cannot carry
  passed verification while `Evaluate` withheld it. The version-3 check now uses the same
  `bodyCarried` rule, rejecting the contradiction with `shared.ErrValidation`; the stored record is
  unchanged, and the legacy v2 path-only-empty and v1 proofs still verify.

- **Packages pinned in custom Pipenv categories appear in the inventory.** Packages found only
  in a custom `Pipfile.lock` category carry unknown deployment scope.

- **A license-only scan no longer warns about vulnerability feeds it did not use (#1969).** A stale or
  unreadable vulnerability-DB marker from a detection source no longer produces a freshness warning in
  `--mode licenses` or after a failed SBOM producer, while full and vulnerability scans keep the warning.
  The CLI also omits the semantic-taint "selected but NOT run here" and image-mode SAST-skipped notices
  in license mode, where those stages are recorded as `not_selected` rather than attempted.

- **The Swift `regex-from-input` compliant example uses a plain string literal.** The rule catalog
  showed `#"^[A-Z]+$"#`, a raw string. The bundled Swift grammar parses raw strings unreliably in some
  CGO builds, so the example intermittently failed the catalog's own syntax check. The example is now
  `"^[A-Z]+$"`, which does not depend on raw-string parsing and still passes a literal pattern.

- **HTML and DOCX report builders expose the compliance control mapping.** The SCA, External
  assessment, and Internal assessment profiles select it by default. Retest can opt in.

- **The pinned linter runs on Go 1.27 again (#2290).** CI pinned golangci-lint v2.13.2, which cannot
  read Go 1.27 export data and stopped at the first package with a typecheck error, so no lint result was
  possible after the move to Go 1.27. CI and `make lint` now name v2.16.0, and main is clean under it. The
  nine findings it reported are fixed in code: the source-history scan now fails when `git cat-file`
  exits cleanly after reading only part of the object id list, instead of leaving the unsent blobs
  unscanned without an error, and three index and selector findings are rewritten so the bound is
  explicit.

- **A shell-quoted value that a program still reads as an option is reported as argument injection.**
  `shlex.quote`, `pipes.quote` and `shlex.join` stop the shell from splitting a value, but the program
  still receives it as one argument, so `os.system("git clone " + shlex.quote(url))` with
  `url="--upload-pack=..."` makes git run the named command. The new Python rule
  `python-quoted-option-injection` (CWE-88, medium) reports, in a file that handles requests, a
  non-constant quoted value that stands alone as an argument before any `--` and is not the value of the
  option before it, including each non-constant element of `shlex.join([...])`. An argument of `echo` is
  not reported. `"git clone -- " + shlex.quote(url)`, a fixed `./` or
  absolute prefix (also inside the quoting call, as in `shlex.quote("./" + name)`), an attached `--opt=` value and `"tar -f " + shlex.quote(p)` stay unreported. The
  command-injection skip now reads a `shlex.join` list element by element, so a joined command for a plain
  program is left to the new rule instead of being reported as CWE-78, and a joined command that starts a
  shell, interpreter or runner is still reported. Any option without an attached value is read as taking
  the next word, so `git clone -q <quoted>` is not reported.
- Offline Go metadata no longer fails or changes with the caller's Go settings. The `go list` and `go mod graph` calls behind dependency edges now pin `GOEXPERIMENT` and `GO111MODULE` and clear `GOFIPS140` and the architecture levels, so an ambient `GOEXPERIMENT=bogus` or `GOFIPS140=bogus` (exit 2) or `GO111MODULE=off` (exit 1) no longer drops the graph to manifest-only. The full-scope cost runner strips the same settings, plus `GOFLAGS`, `GOWORK`, `GOTOOLCHAIN` and `GOENV`, from the measured child. Each session records `GOROOT`, `GOPATH` and `GOMODCACHE` as set and as the `go` executable resolves them, plus that executable's path and digest.

- **Engagement exports offer both supported SPDX versions.** The dashboard lists SPDX 3.0.1
  and legacy SPDX 2.3 separately and identifies CycloneDX as a JSON export.

- **SPDX 3.0.1 exports define the Synapse creator agent.** Readers can resolve the document's
  `createdBy` reference to a software agent in the same export. An export without packages
  names that agent as its `rootElement` instead of writing `null`.

- **The imported SBOM upgrade note keeps submitters paused for the whole reconciliation.** Step 1 said
  to stop submitters before the upgrade but nothing said to keep them stopped. A CI job that pushes an
  SBOM with `--push-sbom` between the digest check and the resubmission replaces the active import, so
  the resubmitted job is admitted against a different document and no interface shows it afterwards.
  The note now keeps every submitter, CI SBOM pushes included, paused until each recorded job is
  reconciled, and a new "Resume submitters" step says when to restart them. A docs test checks both.

- **Project Activity leaves unmeasured coverage and duplication out of trend charts.**
  Measured zero still appears, and the chart explains when no measurements exist.

- **SAST data-flow evidence is the same on every run.** When a sink, assignment or guard line used two
  or more tainted variables, the analyzer picked whichever one Go's randomized map order visited first,
  so the reported variable, source line, propagation steps and guard text could change between two scans
  of the same file. The variable that occurs first on the line is now reported, ties broken by name, and
  the guard closest to the sink wins. Taint semantics and confidence thresholds are unchanged.

- **Project Comparison labels a change unavailable when either branch lacks a measurement.**
  Two measured zero values still compare as equal.

- **Ownership follows every installed copy of a split package.** When a Bun package version is installed
  as copies that reach different packages, each copy is its own graph node. A vulnerability in such a
  package was routed only to the lockfile's owners, because the ownership lookup asked the graph for the
  package identity rather than its copies. It now reads the introducers of every copy, including split
  introducers, and routes to their manifests. Packages with a single node resolve as before.

- **A Bun workspace that requires a remote archive reports partial dependency coverage instead of complete (#2173).**
  A `bun.lock` workspace declaring a direct HTTP(S) archive in required `dependencies` or
  `devDependencies` now counts as omitted required coverage: the archive has no package version, so it
  is never a component or edge, while pinned registry siblings keep their versions, digests, edges and
  licenses. The warning names only the lock section and a bounded count (`1000+` at most), never the
  locator. Dependency resolution is partial with `dependency_unresolved` and `--require-complete` exits
  1; `--sbom` prints the stderr coverage summary. Optional, peer, workspace, git and registry requests
  do not count, nor does an archive that a root `overrides` or `resolutions` entry replaces with a
  registry version. The producer is now `ownsbom/0.30.0`, so an SBOM cached under 0.29.0 is regenerated.

- **Project Activity shows incomplete quality gates as incomplete.** The timeline row and its
  expanded gate evidence now show the same status.

- **C/C++ reachability keeps member calls and aliased names it can tie to a declared type.** The source
  scanner reported only `ns::f(` and `new ns::T`, so `ns::T obj; obj.method()`, `ptr->method()` after
  `auto ptr = new ns::T`, a `std::unique_ptr<ns::T>` receiver, `namespace a = ns; a::f()`, `using ns::f; f()`
  and types named through `using T = ns::T` or `typedef` raised nothing. It now reports `ns::T::method` when
  the receiver's qualified type is declared in an enclosing scope of the same file, and expands aliases and
  using-declarations. On a two-file C++ panel it finds 14 of 14 compiler-resolved references, up from 2, and
  reports none of 13 negative controls. String literals are now blanked before scanning, so `"ns::f("` no
  longer counts as a call. A raw string (`R"(...)"`) is blanked to its own delimiter, and a digit separator
  (`1'000`, `0xFF'FF`) opens no literal, so a call later on the same line is still read. A function the file
  defines under a using-declared name (`void init() {}`) is not reported as a call to it. Receivers of
  unknown type, names only `using namespace` could resolve, fields reached through another member and bare
  declarations stay unresolved. Matching remains raise-only. Unresolved calls are no longer silent: a member call on a
  receiver of unknown type, a member reached through another member, and a bare call only `using namespace` could
  resolve are recorded with file and line, and a curated symbol such a call could reach carries
  `cpp:unresolved_reference:<reason>` in the analyzer result and the reachability benchmark instead of reading as
  unreferenced. The raise-only coordinator mints no claim from it, so the finding shows no verdict. A proven reference
  still wins, and an unresolved call never raises a finding on its own. Literal blanking is one forward pass, so a file of repeated digit
  separators or unterminated raw-string openers is scanned in linear time (a 2 MiB adversarial file took
  minutes before), and an unterminated raw string runs to the end of the file as a compiler lexes it. A local
  whose type does not resolve (`Local s;`, a parameter, `auto s = make()`, `std::unique_ptr<Local> s`) now
  shadows an outer `ns::A s`, so `s.close()` is recorded as unresolved instead of `ns::A::close`. The same holds
  for a structured binding, a lambda init-capture, a further declarator (`Other s, t;`), a `decltype` or
  function-pointer declarator, and an operand spaced like an expression (`ns::kRate * s`). A declaration in a
  condition, init-statement or brace-less control body is bound only in its own statement, a smart pointer
  resolves its pointee only through `->`, and a bare (unqualified) call resolves through a using-declaration,
  alias or typedef only within that declaration's braces, and not inside a class body or out-of-line member
  function, where the name may be a member. An alias or typedef used as a declared type, a qualified call and a
  namespace alias still resolve file-wide, so two classes that declare the same alias name for different types
  can still borrow each other's. A template list in a declaration is bounded, so a crafted file can no longer
  make the scan quadratic (128 KiB of `T<x y,` took 3 to 5 minutes), and a 2 MiB brace or semicolon flood peaks
  at about 12 MiB instead of about 600 MiB.

- **A container that inherits a root user from its pod is reported as running as root.**
  `kubernetes-run-as-root` read only the container securityContext, so a pod-level `runAsUser: 0` or
  `runAsNonRoot: false` that a container did not override ran every container as root without a
  finding. The rule now resolves `runAsUser` and `runAsNonRoot` per container, the container value
  overriding the pod value, and reports each inheriting app, init and ephemeral container on its own
  entry. Such a container is no longer also reported as `kubernetes-no-run-as-non-root`.
  `runAsNonRoot: false` now counts as root only when no `runAsUser` applies on either level, because an
  explicit non-zero `runAsUser` runs the process as that user. A `windowsOptions.runAsUserName` other than
  `ContainerAdministrator` counts as such a user for a Windows container.

- **Quality gate cards show New Code coverage and duplication as percentages.** The gate cards on the
  Project Analysis and Activity pages printed `new_coverage` and `new_duplication` as bare numbers,
  so a failed condition read `12.50 (<= 3)` while Line coverage read `80.0%`. Both now render with a percent
  sign for the actual value and the threshold, the same as the other share-of-lines metrics. A percentage
  just off its threshold, 0% or 100% keeps the decimals that show it, so a failed `>= 80%` condition reads
  `79.96%` rather than `80.0%`.

- **Shell-quoted Python commands are no longer reported as command injection.** The
  `generic-command-injection-sink` rule (CWE-78) treated `os.system("ls " + shlex.quote(d))` the same
  as an unquoted concatenation. A command whose every dynamic operand goes through `shlex.quote`,
  `shlex.join` or `pipes.quote` is now skipped, for concatenation, `%` formatting, f-strings and
  `shell=True`. The quoted value must be an argument of a plain command. It is still reported when it
  is the command word (also after `VAR=value`, a redirection such as `2>&1`, or `!`, `{`, `if`, `while`,
  `until`, `then`, `do`, `else`, `time` or `coproc`), the value of a `VAR=` prefix, or wrapped in further
  quotes or a substitution, and when it goes to `.`/`source`, a shell, an interpreter or a program that
  runs its input (`sh`, `bash`, `python`, `perl`, `node`, `awk`, `gdb`, `crontab`, `at`, ...), also
  through a pipe or a process substitution and through a runner such as `env sh` or `sudo bash`, to a
  code-running option (`find -exec`, `rsync -e` or `-avze`, `tar -I`, `--checkpoint-action`,
  `tcpdump -z`, `--to-command=`, `--use-compress-program=`, `--rsh=`), to a runner such as `eval`,
  `ssh`, `sudo`, `xargs`, `flock`, `strace` or `systemd-run`, or to a shell builtin that stores or
  evaluates a value (`export`, `readonly`, `declare`, `typeset`, `local`, `trap`, `let`, `alias`,
  `mapfile`, `readarray`, `enable`, `[[`). A quoted
  operand never hides an unquoted one on the same line, and constant `shell=True` commands and the
  `python-os-system` review hotspot are unchanged.
- **Python digests declared non-security are no longer reported as weak cryptography.** A
  `hashlib.md5`, `hashlib.sha1` or `hashlib.new("md5"|"sha1", ...)` call that passes
  `usedforsecurity=False` (Python 3.9+) states the digest is a checksum or cache key, not a
  security control, and FIPS-restricted interpreters require that keyword for MD5 and SHA-1. The
  CWE-327 rules `weak-hash-md5`, `weak-hash-sha1`, `python-hashlib-md5`, `python-hashlib-sha1`,
  `python-hashlib-new-md5` and `python-hashlib-new-sha1` now skip such a call. The keyword counts only
  as the call's own argument with the bare value `False` closed by `,` or `)` on the same line: a
  conditional value (also one continued on the next line), a nested call's keyword, or the text in a
  string or comment does not exempt it. The same calls with `usedforsecurity=True` or no keyword are
  still reported, a weak digest nested in the exempt call's arguments or elsewhere on the line is still
  reported, and password hashing (`password-md5-hash`, CWE-916) is unchanged.
- **Java queries built from string constants are no longer reported as SQL injection.**
  `java-sql-string-concat` and `generic-sql-dynamic-execute` matched any `"..." +` inside a JDBC call, so
  `stmt.executeQuery("SELECT name FROM " + TABLE)` with `private static final String TABLE = "users"` was
  reported twice as CWE-89. A Java file's query is now dropped only when every concatenated operand is a
  literal without `\u` escapes or a `static final String` field initialised from literals, directly or
  through a local declared as `String` or `var` with such an expression in a block that encloses the call
  and assigned nowhere else in that block, the query line included, with no `\u` escape in that range.
  Every SQL execution call on the line, with or without a receiver, must be decided this way, and a call
  whose own parenthesis does not close on the line keeps its finding. A parameter, request value,
  non-final field, method call, a constant initialised from a call, a parameter or lambda parameter of
  any type that shadows the constant, or any later assignment of the local still reports.

- **Project grades say which required checks ran.** The API and worker Project analysis now runs the
  structural and bug checks through the confined `synapse-ast` runner, as the quality CLI does. Each
  grade records the checks it depends on in `rating.gaps`: maintainability needs duplication and
  structural, reliability needs structural and bugs. An unavailable check marks the `code_quality`
  engine partial, keeps a gate with a condition on that grade from passing, and makes the Project
  overview and measures report that grade as unavailable (`rating_not_available`); a check that was not
  requested is listed without changing coverage or the gate. Without a sandbox runner the
  checks are reported `unavailable` with `confined_tool_runner_unavailable`, not silently skipped. A
  `code_quality` engine that the scan budget stopped or skipped records every required check
  `unavailable` with `deadline_exceeded` or `budget_exhausted`, so those grades stay qualified too. The
  first analysis after upgrade can report the newly checked structural and bug findings as new issues,
  which can fail a new-code gate condition such as `new_high` once; triage them through the issue statuses.
  A failed structural, complexity or bug check no longer fails the whole scan: the other findings are
  kept, the engine reads partial with `engine_error`, and the affected grades are qualified as failed.
  The analysis response now reports `gate.incomplete`, and the analysis page shows "Gate incomplete" and
  marks each qualified grade with a tooltip naming the missing checks.

- **Bun peer gaps are reported as required, optional or workspace-supplied (#2174).** One counter for every
  unresolved peer, and a warning CycloneDX output dropped, made an absent required peer look like an absent
  optional one, and neither failed `--require-complete`. A peer now counts as missing when its selected slot is
  absent or holds no version that satisfies the declared range, and as workspace-supplied when a compatible
  local workspace provides it, without a fabricated registry component. A missing required peer marks
  dependency resolution partial. Text and JSON output list the three counts, and a CycloneDX export prints
  them once on stderr. An incompatible installed version keeps its edge. The owned producer is now
  `ownsbom/0.27.0`, so an SBOM cached under 0.26.0 is regenerated.

- **Report exports read fewer finding columns on PostgreSQL (#2158).** Generating a PDF, HTML or DOCX
  report read every stored finding column and discarded the ones no report section, table or exhibit
  uses. Reports now read a projection covering rendering plus the eligibility (evidence score,
  proposer) and trace-validation fields the publication rule evaluates, through the same tenant,
  cloud-observation filter, ordering and evidence gate, so the findings, ordering, rendered bytes and
  refusal on failed evidence verification are unchanged. The returned rows are about a third smaller
  on 500 and 1,001-row benchmarks, query counts are equal, and a corrupt stored source location is
  refused exactly like on the full read. Other exports and transfers keep the full read.

- **A Bun package installed twice with different peers is two graph nodes, so a path reaches only its own
  copy's peers (#2145).** The parser keyed every edge by the package URL, which merged the copies: two copies of
  `@cloudflare/unenv-preset@2.16.2` that select different `workerd` peers let each `wrangler` release reach
  both peers. Copies are now grouped by what they reach, all the way down, and a version whose copies differ
  gets one node per group, named `synapse:bun:<lockfile>:<install path>`, with its package URL kept on each
  component for matching. A version whose copies agree keeps the package URL as its node, so an ordinary
  lockfile's graph is unchanged. The owned producer is now `ownsbom/0.26.0`, so a graph cached under 0.25.0
  is regenerated.

- **The default PDF report carries the compliance control mapping.** HTML and DOCX showed the
  Compliance Control Mapping section, but the PDF omitted it, so a PDF reader could not see how many
  findings mapped to controls, which categories they shared, or that partial mapping cannot certify
  compliance. The PDF now renders the same section from the same builder: the OWASP-2021 category
  summary with its mapping version and source revision, the FAILED and NOT ASSESSED rules, the
  no-certification warning, and the per-framework table. An empty history and a single unclassified
  finding both state that compliance is undetermined. The export dialog now lists what the PDF
  includes and notes that evidence exhibits appear only in HTML and DOCX.

- **A license-only scan no longer warns that a detection source did not run.** `--mode licenses` and
  license-only server scans never select vulnerability matching, yet a source that exposes provenance (Grype)
  and reported none still produced "detection source did not run (tool/DB missing or errored)". The result
  already marked the matching stage `not_run`, so the warning blamed an unavailable detector for work nobody
  asked for. The warning now follows stage selection on both the local and the imported-inventory result
  paths, and an image scan whose SBOM producer failed reports that failure instead of blaming a detector that
  matching never reached. Full and vulnerability scans keep the warning and the partial matching outcome
  unchanged.

- **A DAST scan stopped by a rejected certificate no longer reads as a credential failure.** Any login
  that failed before a response, including a TLS certificate the client rejected, was stored as
  `authentication_failed`. The helper now records `certificate_expired`, `certificate_not_yet_valid`,
  `certificate_mismatched` or `certificate_untrusted` from the verifier's error type,
  `login_request_failed` for other transport failures, and `authentication_failed` only when a login response missed its success signal. The
  session check and crawl requests keep the certificate category too, instead of `session_lost` or
  `request_failed`. The stopped-crawl record and the report carry the category; a record without a
  cause still reads as `unknown`. No certificate field, host name or verifier text is stored, and
  verification policy is unchanged.

- **Stored scan statuses read at WCAG AA in light mode (#2154).** The unreadable-record message
  used the `high` fill colour as text and read at 2.97:1; it now uses the `hightext` pair and wraps
  long evidence identifiers. The Complete badge used green-600 and read at about 3.2:1; it now uses
  the green-700 utility text. A new test measures all five status roles (coverage title and
  explanation, unreadable record, Incomplete and Complete) against their rendered fills in both
  themes. Stored values and status meanings are unchanged.

- **The empty Hosts list no longer promises package results on the first sync (#2124).** It said
  packages "are scanned on the same sync", but the scan is a separate job that may wait for a worker.
  The guidance now says the host appears after its first inventory and that package results follow
  from that scan, so a new host can show a queued scan first.

- **The offline CVSS database builder reports output failures (#2338).** It prints success only after
  writing, finalizing optional gzip compression, and closing the output file.

- **`synapse-cli scan --sbom` names a failed required step on stderr.** A truncated lockfile and an empty
  project exported the same metadata-only CycloneDX document with nothing on stderr, so a CI job saving the
  document could not tell a failed inventory from a project with no dependencies. When a required engine did
  not complete, stderr now gets the `--json` engine-coverage summary (for example `inventory failed`,
  `dependency_resolution not_run`, `licenses not_run`). It reads the recorded engine outcomes, not the
  component count, so a complete export prints nothing. Stdout stays a single CycloneDX object, and the exit
  code is unchanged: only `--require-complete` makes incomplete coverage exit `1`.

- **A selected source package no longer reads as `0.0 MiB` when creating an Assessment (#2153).**
  The creation form rounded every size to one decimal place in MiB, so any archive up to 52,428
  bytes showed `0.0 MiB`. Creation and Re-test now share one size formatter (whole KiB below
  1 MiB, MiB above) and one set of archive checks, so both forms show the same non-zero size and
  apply the same 512 MiB limit. The linked target hint no longer offers a server path without
  qualification: it says the operator must enable local targets and the path must sit inside an
  allowed directory. The server still makes that decision.

- **The DAST tab's stored scan card names imported scan evidence instead of reporting an empty history.**
  The card read only outcomes sealed on this instance, so an engagement holding nothing but scan summaries
  from an imported bundle showed the same "no scan outcome" message as a blank engagement. The card is now
  titled "Latest local scan outcome". A verified history with imported scan summaries and no local outcome
  says how many imported summaries the chain holds and that no local outcome is available, with no verdict
  or counts. An empty engagement or one with only unrelated notes makes no claim about imports, a later import
  leaves the latest local outcome visible, and an unverified chain or unreadable local record is handled as
  before.

- **The Python duplicate dictionary key finding points at the key that overwrites the earlier value.** The
  finding carried only the line where the dictionary opened, so in a dense or multiline dictionary a reviewer
  had to hunt for the repeated key. `python-duplicate-dict-key` now reports the line of the later key and its
  exact range. `synapse-cli quality --sarif` writes that range as `startColumn`/`endColumn` in UTF-16 code
  units, read from the scanned file; a record from an older sidecar, or a line the exporter cannot read,
  keeps a line-only region. A multiline dictionary whose repeated key is on a later line now reports that
  line, so its finding identity moves from the opening line to the key's line once.
  Because findings are reported at the repeated key's line, a repeated key in a nested dictionary on the
  same line as a repeated outer key now merges into one finding, and dictionaries that open on one line with
  repeats on different lines can now produce separate findings.

- **A pnpm project link keeps the version the project requested (#2146).** Each direct link from a
  pnpm project now lists its importer declarations with the declared name, manifest group, resolved target
  and literal request, so a pin such as `0.8.3` is told apart from a range such as `^19.3.1` even when both
  select one version. Two declarations of one package stay separate, and `RequestedRanges` names a target
  only when they agree. Local paths, git and tarball URLs and hosted shorthands still resolve but carry no
  request. The producer identity moves to `ownsbom/0.25.0`, so a pnpm graph cached before this change is
  regenerated. The CycloneDX dependency row is unchanged and carries only its endpoints.

- **Engagement scans waiting for a worker no longer read as running (#2168).** The engagement list now
  carries `last_scan_stage`. A running job still at the admission stage `queued` shows **Waiting for
  worker** in the list, and its time reads as the submission time. The detail action reads **Queued…**,
  and the progress area says the scan is waiting, with an empty bar and no percentage. Once a worker
  records a pipeline stage, both views show **Scanning** with the recorded progress. A running job with
  no recorded stage reads as pending or submitted, never as executing. Polling continues and duplicate
  submission stays blocked while the job waits. The playground fixtures are regenerated from the
  current OpenAPI document.

- **A Go module keeps the content checksum its `go.sum` records (#2175).** The owned SBOM read `go.mod` and
  dropped every `h1:` module content checksum, so two inventories could not be compared on module content
  without the source checkout. Each Go component now carries `GoModule.ContentH1` from the `go.sum` beside its
  manifest, matched on the exact module path and version. When the offline build list raises a requirement,
  the checksum is taken for the selected version, never carried from the older minimum. A `/go.mod` line,
  a malformed or contradicted value, a replaced module and a missing `go.sum` all leave it empty. CycloneDX
  exports it as the `synapse:go:module-content-h1` property with a `go.sum (recorded, not verified)` source,
  not as a component hash: the value covers the module file tree, not artifact bytes, and nothing fetches
  or verifies the module. The producer version moves to `ownsbom/0.24.0`, so an SBOM cached under 0.23.0 is
  regenerated.

- **PDF finding titles stay inside their rows (#2164).** Each top remediation priority now grows to fit its
  wrapped title, so neighbouring items and the next section no longer overlap. A token wider than its column,
  such as a long package reference, breaks at the column edge in the priority list and the findings table
  instead of running past the page edge. Every character stays in the PDF; only line breaks are added.

- **Code-health CLI gates reject nonfinite thresholds (#2349).** Coverage and duplication commands exit `2`
  for `NaN` or infinite percentages.

- **A Project gate no longer passes an overall duplication limit without a duplication report (#2169).**
  An analysis imported with no duplication report now leaves `duplication_density` out of the gate
  snapshot, the same way a missing coverage report leaves out `coverage`. A condition such as
  `duplication_density <= 3` then fails closed and is marked `unmeasured`, and the persisted gate fails,
  instead of passing on a 0 nobody measured. The import itself is still recorded, and Overview and
  Measures already report the percentage as unavailable. A supplied report is a measured value: 20
  duplicated lines out of 100 is 20%, and a report that covered no eligible code line is a measured 0,
  matching the measures snapshot. Gates without an overall duplication condition, and stored analyses
  and their decisions, are unchanged. To clear the condition, import the analysis again with its
  duplication report.

- **Hyphenated license notices such as `LICENSE-SQLITE_VEC` and `LICENSE-GO` are now read.** The offline
  license inventory only recognised `LICENSE` and dotted names, so a vendored module's scoped notices were
  never discovered. A dotted or hyphenated suffix that names a bundled part now scopes the grant to that
  part in the recorded evidence, with the original path and line range, and marks the package for review.
  A suffix that names a license (`LICENSE-MIT`, `COPYING.LESSER`) still covers the whole package, and
  documentation, artwork and aggregate notices (`LICENSE.docs`, `LICENSE-LOGO`, `LICENSE-3RD-PARTY.md`) are
  kept as evidence without licensing the code. Repeated grants keep each evidence path and one identifier.

- **Go dependency findings name conflicting advisory ranges for the installed version (#2167).** Merging
  keeps every source record's affected range, and one matching range is enough for a match, so a Go
  vulnerability database range of `>= 0.43.0, < 0.52.0` and a GitHub range of `< 0.52.0` both stood behind a
  Critical finding for `golang.org/x/crypto v0.36.0` with nothing to show which one applied. The finding is
  kept with its severity, and its description now names the ranges that include and exclude the version.
  Ranges are compared only when they share a lower or upper bound, so disjoint intervals within one advisory
  stay valid, and a record with no range data never counts as saying the version is unaffected. Findings in
  other ecosystems are unchanged.

- **An empty sensor coverage observation no longer blocks later health reports (#2142).** The agent
  refused to build a report from a coverage record with no classes, so that record and every health
  record queued behind it stayed in the P0 spool while heartbeats kept succeeding. Delivery now ships an
  empty or null observation under its original report ID and observation time as one `failed` gap per
  class with an explicit unobserved reason, so the missing interval is recorded and no class reads as
  active. Records already queued before the upgrade are delivered the same way. Malformed records still
  stop delivery with the WAL retained.

- **An advisory range that opens at `introduced: 0` now starts before every version (#1991).** The
  matcher rewrote the OSV open start to the literal release `0.0.0`. A pre-release, a Go
  pseudo-version, a PEP 440 dev release or a distro tilde version of zero sorts below `0.0.0`, so
  those versions fell outside a range that covers them. A Go range closed by a pseudo-version fix,
  such as `[0, 0.0.0-20210101000000-abcdef123456)`, sorted its fix first and re-opened at `0.0.0`,
  so every tagged release was reported as vulnerable. The open start is now an unbounded lower
  bound. An explicit zero release such as `0.0.0` stays an ordinary version.

- **PyPI range matching reads the local segment of a private build (#1992).** A `fixed` bound on a local
  build such as `1.0+ubuntu.2` no longer clears an earlier build of the same lineage or a plain `1.0`.
  Builds of one lineage are ordered by their numeric segments. A relation the matcher cannot order, such
  as `2.0+cpu` against `2.0+cu118`, stays affected and is counted as unmatchable, including when a later
  interval of the same range has closed below the version. Bounds without a local segment behave as
  before.

- **Recon results show the recorded HTTP status and certificate trust separately (#2024).** A
  recon run's results were only lines in its live log, where an `httpx` result read `200 · Title`
  and said nothing about the certificate. The new **Recorded results** panel and
  `GET /api/v1/engagements/{id}/recon/runs/{rid}/results` re-read a succeeded run's sealed tool output
  and return each URL's recorded status next to a certificate verdict of `verified`, `failed` or
  `unchecked`, judged from the record alone. A `200` without certificate data stays `unchecked`, and
  explicit `httpx` failure flags become `failed` with their codes. Historical runs gain the verdict
  without re-running anything, and a run whose output cannot be read reports why.

- **A finding on a rendered kustomization points at the line that set the field (#1935).** Every
  finding on a resource used to name the kind line of the manifest that declared it, so a field an
  overlay patch added was reported against the base file. The location is now the last patch that
  set the field (strategic merge, JSON 6902 or inline literal), or the base line when no patch
  touched it. When a patch adds to a block the base declares, such as `env`, `capabilities` or
  `annotations`, the finding points at the patch only if the base block alone would not trigger it.
  Bases referenced as directories are followed through `namePrefix`, `nameSuffix` and
  `namespace`. A finding about the resource as a whole, a field a selector-targeted or component
  patch reaches, a block two patches write into, or a value a transformer changed keeps the
  declaration and its description says so. So does every block after the 64th patched block of one
  resource, which bounds the extra work on a large render.
  A value set by a folded inline patch points at that patch's entry in the kustomization, labelled
  as a patch location. A generated resource is reported against the kustomization and labelled as
  such. Rules, severities and resources do not change. A re-scan gives kustomize findings new dedup
  keys, because the key includes the line, the render and the resource. Two overlays over one base
  keep one stored finding each even when both point at the same base line.

- **A recon run with no in-scope results says why the count is empty.** A succeeded run stored only the
  in-scope result count, so the Recon tab showed "0 in-scope" whether the tool reported nothing or every result
  it reported was out of scope and dropped. Runs now also store how many results the tool reported before the
  scope filter (migration 0291, `observed_count`), and the runs list names the state: no results reported, all
  results out of scope, or results with the number dropped. Runs stored before this change carry no such
  count and are labelled "outcome not recorded" instead of being read as empty. A failed run shows its stage
  and a one-line reason. The list reads saved records only and starts no work.

- **A `/.well-known/` keyword match no longer confirms a sensitive public artifact.** The passive DAST
  check proposed a `sensitive-public-artifact` claim for any served `/.well-known/` document whose body
  contained `source` or `private`, and the scan confirmed it at the same bar as a source map whose
  document shape was checked. Ordinary public documents such as `security.txt` and OpenID discovery
  documents were then reported as established exposure. A claim is now confirmed only when its stored
  proof records structural evidence (`source_map_document`). The source-map shape also requires the
  body to be a JSON object with a `version` key and a string `mappings` value, so an HTML fallback page
  or a JSON error body at a `.map` path is no longer reported. Keyword matches stay proposed as
  `unverified`, and artifact proofs stored as version 1 or 2 read as `unknown`. A version 3 proof
  stored by an earlier release was made with the looser shape check and still reads as `supported`;
  the proof version is unchanged because its hash is the finding's dedup fingerprint. Every proof is
  still sealed with its judgment. The scan response lists the eligibility of each proof under
  `claims`, without response content, and the console's API client maps it onto each proof. Findings
  confirmed before this change are not reclassified.

- **Red Hat EUS, AUS, TUS and E4S advisories bind to their release (#1989).** The CSAF importer
  accepted only `enterprise_linux` platform CPEs, so a RHEL 9.4 EUS document
  (`cpe:/o:redhat:rhel_eus:9.4::baseos`) produced no package binding at all. Release-stream platforms
  now key to their exact minor release (`Red Hat:9.4`) and never to the major-wide `Red Hat:9` key, so
  a neighbouring stream or the main 9.x line does not inherit an EUS fix. `sync-advisories --csaf`
  prints a warning for every Red Hat package binding it read but could not associate (a stream without
  one minor release, an unsupported platform family, a modular package, a release that contradicts its
  platform), counted once per binding however often documents repeat it. When the warning hits its
  bound it keeps the platforms and bindings that sort first, so the reported rows and total are the same
  in any document order. An advisory identical to the latest delivery of its id is ingested once, so
  identical copies across documents add no count. Revisions of one id that differ (a changed title, for
  example) are each delivered in lexical path order, and the last revision the writer accepts is the
  current one; a later revision the writer skips as conflicting leaves the earlier one current. The
  import prints the delivery count, the distinct advisory ids, and the records persisted and skipped
  separately, and counts the ids whose last delivered revision was skipped.

- **A self-contradictory DAST proof is no longer shown as verified (#2022).** The passive proof
  verifier accepted records whose own fields contradicted the claim: a body digest that was not hex,
  a `body:` predicate on a HEAD, 1xx, 204, 205 or 304 response or on the empty-body digest, and a
  header claim on a version 2 proof that records no captured headers. These now fail verification
  with a reason naming the contradiction. A judgment confirmed before this check is held to it on
  read: `GET /judgments` re-verifies the sealed proof behind each confirmed passive DAST judgment and
  returns `presented_state: unsupported` with a closed `presentation_reason` when the proof is
  missing, unreadable or inconsistent, and the console shows that state. The stored judgment and the
  sealed proof are never rewritten. Version 1 proofs predate the capture field, so their capture
  state stays unknown and they verify as before. A scan no longer emits a body claim that its recorded
  response cannot carry, such as an excerpt a client kept for a 205 or a 101 upgrade, so it never
  produces a proof the verifier rejects.

- **DAST records keep what they can support about HSTS and cookie policy (#2020).** The helper stored
  the `Strict-Transport-Security` header as its name alone and a cookie as bare attribute names, so a
  disabled (`max-age=0`), malformed or conflicting HSTS policy and a `SameSite=None` cookie read the
  same as a working one. The helper now stores a state token for each header line and a
  `samesite=<class>`, never the value. A completed scan returns `policy_status` and seals it as
  `dast_policy_status` evidence: per endpoint, `supported`, `weak`, `absent`, `malformed`,
  `conflicting`, `not_applicable` (HSTS over plain HTTP), `not_captured` or `unassessable` (older
  records). The passive checks fire exactly as before.

- **Open-network Terraform findings name the rule, protocol, ports and service (#2004).** The
  `terraform-open-cidr`, `terraform-open-egress` and `terraform-azure-nsg-open` findings said only that
  "the port" was exposed. Each now names the rule's own resource (and sub-block line) and states the
  address family, protocol and ports read from that rule block alone. A service label such as SSH or
  RDP appears only when the block declares a literal TCP or UDP protocol and a single well-known port;
  all-protocol rules, port ranges, ICMP, missing fields and unresolved references stay unclassified,
  with the reason. A rule never takes a service label from a sibling rule. Finding identity is
  unchanged.

- **Kubernetes scans evaluate ephemeral containers (#2005).** A Pod's `spec.ephemeralContainers` was
  never read, so an ephemeral container's `allowPrivilegeEscalation: true` (or `privileged`, root user,
  added capability) produced no finding. Ephemeral containers now go through the same container rules,
  labelled `ephemeralContainer=<name>` and placed on that container's own lines. Resource, probe and
  port rules are not evaluated for them because the API rejects those fields. The legacy
  `EphemeralContainers` update object is read too; it has no pod spec, so a setting the pod could
  supply (runAsNonRoot, runAsUser, runAsGroup, seccomp) is left unevaluated there. App, init
  and Job findings are unchanged.

- **Active DAST records separate shared preparation from check work (#2018).** The active phase
  sends one unmodified baseline per request shape before it knows whether a selected check applies,
  so a parameter no check applies to still raised `requests` with no check exchange. The run result
  and the sealed `dast_active_proofs` evidence now carry `accounting` (preparation and check requests,
  and checked, not applicable, already confirmed, and not reached insertion points) and an
  `activity` projection. A record without accounting, or one that does not add up, stays `unknown`,
  keeps its request count, and earns no check credit. Live requests are unchanged.

- **The capability catalog reports DAST history, verification and execution separately.** `dast`
  was one `enabled` flag, so a dispatch-only API that accepts durable verifier runs but never runs
  the scanner advertised the whole feature, and the DAST tab offered a scan whose routes were not
  registered. `GET /api/v1/capabilities` now carries `operations` for `dast`, each `available`,
  `unavailable` or `unknown` with a closed-set reason, resolved from the same conditions that
  register the routes. The DAST tab disables an action that is not `available` and names the
  reason, and treats an unreported state as not offered. A catalog that does not list `dast`,
  duplicate rows that disagree in either order, and an `available` row that also carries a reason,
  offer nothing and say why. Recorded outcomes stay readable when
  new work is unavailable. The field never grants a permission.

- **`gate --new-code-only` reaches a verdict on a repository whose backlog fills the SAST finding budget
  (#2101).** The static analysis ran over the whole tree and applied its finding cap before the new-code
  filter, so a backlog file with 60 weak-hash calls capped the analysis and a clean change got "no verdict"
  (exit `3`) on every run. With `--new-code-only` the analysis now keeps and counts only findings on the
  changed lines; a weakness the change adds still fails the gate, and a whole-codebase gate still reports the
  cap. The finding budget is configurable with `SYNAPSE_SAST_MAX_FINDINGS` (default 500) and
  `SYNAPSE_SAST_MAX_FINDINGS_PER_FILE` (default 50), bounded at 2000. The API and worker refuse to start with
  a value outside the range, and `synapse-cli gate`, `rating` and `scan` exit `2` before reading the target
  (`scan` also before connecting to the database). `gate` and `rating` now also exit `2` when any boolean,
  duration or integer `SYNAPSE_*` setting does not parse, so a malformed budget no longer runs on the default. A
  scoped run cannot count a whole-codebase metric, so under `--new-code-only` a `total_critical` condition
  whose verdict findings outside the change could still change is open: a passed `total_critical <= 0`, for
  example. The gate then exits `3` unless another condition has already failed, which exits `1`. A failed
  `total_critical <= 0` still exits `1`, and `total_critical >= 0` passes at any count. The text output and
  the Markdown summary mark every open condition `UNRESOLVED`, whether it currently passes or fails, and the
  failure message counts only settled failures.

- **The `full` image ships the AST, Helm and Kustomize helpers (#1921).** `synapse-cli scan` inside the
  image built by `deploy/docker-compose.full.yml` found no `synapse-ast`, `helm` or `kustomize`, so it
  reported AST complexity, Helm charts and Kustomize overlays as unprocessed unless the operator mounted
  the binaries from the host. The `full` target now carries `synapse-ast` built against bookworm's glibc
  (the trixie build the production image uses does not start on bookworm), Helm v4.3.3 and Kustomize
  v5.8.3, each archive checked against its published SHA-256 for amd64 and arm64, and sets
  `SYNAPSE_AST_BIN`. The download architecture is read from the build stage's own platform, so a
  builder without `TARGETARCH` cannot install amd64 binaries on an arm64 image, and a `TARGETARCH`
  that disagrees with the stage fails the build. The API in the sandbox-off Compose stack still leaves chart and overlay rendering
  off and says so per input. The production target is unchanged.

- **JVM reachability keeps overloads apart and says what its root and match are worth (#2001).** The
  bytecode analyzer matched an affected method by owner and name only, so a subject naming
  `decode(Ljava/lang/String;)V` was reported reachable when only another `decode` overload was called,
  and the witness path printed every overload the same way. A subject that carries a JVM descriptor now
  matches only the method with that descriptor on the owner the subject names, and every frame of the
  path shows its descriptor. Two packages that share a simple class name, such as `com.lib.Codec` and
  `other.lib.Codec`, are no longer labelled exact for each other. A subject without a descriptor, with a
  source-style parameter list such as `(String)`, with a descriptor the artifact does not declare, or
  whose owner package matches no candidate still matches by name, and the path labels that identity as
  approximate. The first frame names its root category: a `public static main(String[])` is an
  application entry, a static `main(String[])` with another access level is named as not a Java 8
  launcher entry, and any other application method is an assumed entry that supports the path only if
  something outside calls it. The chosen witness no longer depends on class or archive order.

- **A function named `fetch` is no longer reported as a server-side request (#2103).**
  `ssrf-fetch-user-url` matched the declaration `func fetch(url string)` in Go or Swift,
  `def fetch(url):` in Python, `function fetch(url)` in JavaScript and `fun fetch(url: String)` in
  Kotlin, so each was a high-severity CWE-918 finding although the line fetches nothing. A line whose
  only match is a declaration is now skipped; real calls such as `fetch(url)`, `fetch(req.query.u)`
  and `axios.get(target)` are still reported, including a one-line declaration whose body calls
  fetch. `generic-ssrf-request-url` gets the same treatment for a PHP function declared as
  `file_get_contents` in a namespace and a Ruby `def URI.open(url)`.

- **Kubernetes container findings point at their own container (#2056).** The IaC scanner located a
  container finding by searching the whole document for the key, so in a pod with two containers that
  both set `privileged: true`, the second container's finding pointed at the first container's line.
  Each app and init container's keys are now searched within its own list entry, and a missing-setting
  finding falls back to that container's entry instead of the document's `kind` line. Entries are
  paired the way the decoder reads the list: a null item (`-`, `~`, `null`) is skipped, aliases and
  merge keys are followed, and a container left without an entry uses the list's line rather than a
  sibling's key. Rendered Helm and Kustomize documents keep their remapped line.

- **The git-history secret scan keeps each value written at one location (#1995).** The history scan
  deduplicated across revisions on rule, path and line, so when a later commit wrote a different credential
  at the same line, only the first value was reported and the later leak was dropped. Each distinct value
  now survives with its own introducing commit. The same value seen again still collapses to its earliest
  sighting, and two values on one line of one revision stay one finding. The value identity used for this
  is the existing one-way fingerprint, held only in memory during the scan; it is not added to any dedup
  key, ID or output.
- **CloudFormation IAM wildcard check reads single-object `Statement` blocks (#1851).**
  `cloudformation-iam-wildcard` iterated `Statement` only as a list, so an `AWS::IAM::Policy`,
  `AWS::IAM::ManagedPolicy` or `AWS::IAM::Role` inline policy written as `Statement: { ... }` (valid
  IAM grammar) was never checked, and a wildcard Allow passed a `--fail-on medium` gate. Both forms
  now produce the same medium finding in YAML and JSON templates; `AssumeRolePolicyDocument` stays
  excluded.

- **The `iac` engine outcome keeps its unrendered chart count when overlays were also left unrendered.** A scan
  that left both a Helm chart and a Kustomize overlay unrendered recorded `files_unscanned` and dropped
  `unrendered_charts`, because the second outcome update replaced the first one's counts. The outcome now
  carries both, so its counts agree with the inputs the result names.

- **Encoded secrets in git history collapse to one finding per credential (#2057).** The secret
  decode pass, which finds a credential wrapped in base64 or hex, left the finding's fingerprint
  empty. The finding layer groups history sightings by that fingerprint, so the same encoded
  credential committed in several places came out as one finding per sighting. The decode pass now
  fingerprints the decoded value with the same one-way digest as a plain match: every history copy
  of one credential becomes one finding, and an encoded copy shares an identity with a plain copy.
  The fingerprint stays out of reports and dedup keys. The representative sighting is the earliest
  by instant rather than by date text, so a sighting dated `2026-01-01T01:00:00+03:00` precedes one
  dated `2025-12-31T23:00:00Z`, and the earliest date shown is the representative's own.

- **An advisory re-keyed by a later record keeps its ranges, whatever the input order (#1990).** When a
  GHSA-only advisory was stored first and a later record joined it to a CVE, the materializer rejected the
  later record as an alias conflict, so its ranges were lost in that order and kept in the reverse one. The
  merge now retires the GHSA canonical with a withdrawn revision that names its successor and keeps its own
  history, and the CVE canonical holds both source range sets. Reconciliation handles the retirement first,
  so occurrences leave the retired id before the successor raises them. A lookup of a stored advisory
  revision follows an alias only when the requested ID has no history of its own and returns no result
  if that history exists but lacks the revision. The withdrawn revision is linked to
  the sync run that delivered the re-keying record, so the run lists it next to the successor's revision,
  and it stores an empty alias list that the catalog search reads like any other. A record that names two
  CVEs is still rejected. `sync-advisories` now prints a disposition line for each rejected record with its
  reason, identities and every range set it carried, and its summary ends with `status: complete` or
  `status: partial`. Online sync samples now include the conflict reason.

- **The Hosts search hint stays readable on narrow screens (#2181).** On a 390 px viewport, the single
  long placeholder on the Hosts search input clipped mid-word and hid OS and cloud instance search.
  The input now keeps the `"Search hosts"` accessible name with a short `"Search hosts"` placeholder
  and wraps its supported-field guidance (`host, machine ID, agent, OS, and cloud instance`) in
  visible help text associated via `aria-describedby`, without changing search matching.

- **A hosted Dart package keeps the SHA-256 its `pubspec.lock` declares (#2134).** The owned SBOM read each
  hosted package's name, version and registry from `pubspec.lock` but dropped the `sha256` in its
  description, so a Dart inventory carried no checksum where the Cargo, npm and pnpm inventories did. A
  hosted package now carries that digest as a `SHA256` checksum, in the native document and in the CycloneDX
  `hashes`, whether the lockfile quotes the value or not. Only 64 hexadecimal characters count, and the value
  is stored in lowercase. A missing, short, long, non-hex or base64 value gives no checksum and the package
  stays in the inventory. A Git, path or SDK record never gets one even if a `sha256` line appears in it, and
  a value is not carried over from one record to the next. The digest is what the lockfile declares and was
  not checked against the package archive. Registry, version, scope, Git revision and the root-to-direct
  links are unchanged. The owned producer is now `ownsbom/0.23.0`, so an SBOM cached under 0.22.0, which has
  no checksum on any Dart package, is regenerated.

- **Severity words in PDF reports meet WCAG AA contrast on the white page (#2151).** The bold severity
  labels in the executive counters, priorities, severity table and findings detail used saturated colors
  that measured 1.6-4.0:1 against the white page, below the 4.5:1 AA minimum for normal text. They now
  use the same darkened text tokens as the web light theme: Critical `#c0243c`, High `#a94a15`, Medium
  `#8e5d0b`, Low `#175cd3`, all 5.6-6.0:1, while the words, counts, dispositions and ordering stay
  unchanged. Critical and High previously shared one red and now have different colors, and Low turns blue.

- **A `bun.lock` package keeps the integrity digest its lockfile declares (#2127).** The owned SBOM read
  every package from a `bun.lock` but dropped its integrity value, so a Bun inventory carried no checksum
  where the same dependencies from `pnpm-lock.yaml`, `package-lock.json` and `yarn.lock` did. A package
  now carries the digest of its entry, as `SHA512` and in the CycloneDX `hashes`, the same way the other
  npm readers do. Only a value that is base64 of a recognized algorithm's exact size counts, so a short,
  malformed, hex or non-string value gives no checksum and the package stays in the inventory. A version
  that sits in several slots (hoisted, nested under a workspace, or installed under an alias) carries one
  digest when every slot that declares one agrees; a slot with no digest does not count against it. When
  two slots declare different digests for the same algorithm the package carries none, and which slot the
  walk meets first does not decide it. The digest is what the lockfile declares and was not checked
  against the package contents. The owned producer is now `ownsbom/0.22.0`, so an SBOM cached under
  0.21.0, which has no checksum on any Bun package, is regenerated.
- **One-row table footers say “1 row”, not “1 rows” (#2182).** The shared table footer now uses the
  singular label when one row is displayed, both alone and in the filtered-total form, which reads
  “1 row shown · 3 total after current filters”. Plural counts and number formatting are unchanged.

- **The PDF severity table says it includes closed findings (#2126).** The “Findings by severity” table
  counts every current record, including closed ones, while the executive summary counts open findings
  only, and the table said neither. Its heading now reads “Findings by severity (including closed
  findings)” and a note under it states that closed dispositions (remediated or false positive) are
  included and first-party historical advisories stay excluded. Counted populations, the open-only
  executive summary, the detail statuses and the historical-advisory section are unchanged.

- **Fleet correlation docs explain how timeline references count toward the incident limit (#2138).**
  The configuration reference and the Go configuration comment described
  `SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT` as a detection count, but the correlator shares one
  limit across the initial signal, detection signals and distinct detection–timeline event pairs.
  The guide now shows how two detections linked to one timeline event make four candidate signals,
  how a small detection count can reach the default cap of 100, and how suppressed assignments are
  recorded in the ledger and summarized per incident and page. It also keeps the separate
  per-detection and per-page timeline reference limits distinct from that cap.

- **Scan results say which admitted languages pattern SAST actually evaluated.** A repository holding Swift,
  Dart and Objective-C files produced zero SAST findings with the engine reported complete, which read the
  same as a clean evaluation although no rule targets Swift and the Dart and Objective-C rules cover only a
  few weaknesses. `--json` and server scan results now carry `sast_language_coverage`: per admitted source
  language, the files admitted, evaluated, unsupported and missing, the language-specific and
  language-agnostic security rule counts, the CWE identifiers the catalogue's language rules can
  evaluate (`available_properties`) and those confirmed on completed files (`properties`).
  A file that stopped early counts in both `files_evaluated` and `files_partial`. When no file
  completed evaluation, the row omits `properties`. Languages with no rule of their own read
  `unsupported`. Missing or incomplete files yield `partial` or `not_evaluated` for supported
  languages. Each of these states prints a source warning. A fully evaluated language with no
  findings reads `evaluated` with no warning. A licenses-only refresh that keeps the
  earlier SAST findings and their language warnings keeps the matching `sast_language_coverage` rows too;
  a record stored before the rows existed gains none.

- **HTML and DOCX summaries say “dependency confidence” (#2176).** The executive summary of the HTML and
  DOCX reports labelled the scan's dependency completeness “analysis confidence”, while the PDF already
  labels it “Dependency confidence”, so a reader of the summary could take the stored flag for a verdict
  on the whole assessment. The sentence now reads “(dependency confidence: confident)” or “(dependency
  confidence: preliminary)”, still driven by the same stored flag. Counts, coverage, the import warning
  and the posture line are unchanged, and repeat exports of fixed inputs stay byte-identical.

- **A DAST approval is consumed only together with its consumption receipt (#2009).** A synchronous
  safe-probe or scan run marked its approval consumed and then sealed the `agent_approval_consumed`
  evidence as a separate write. When the receipt write failed, the approval stayed consumed without a
  receipt, and the operator's retry was refused as "already consumed". Both writes now commit in one
  tenant transaction: a failed receipt leaves the approval approved and no receipt, racing consumers
  commit one consumption and one receipt, and the probe runs only after that commit. The in-memory
  evidence store now rolls back with its tenant transaction like the Postgres one, and the API wires
  the in-memory transaction runner for the DAST workflow when it runs without Postgres.
- **A durable DAST run's outcome stays readable after a lost reply or a restart (#2010).** A worker
  that died after consuming the approval left the run `running`, and the redelivery recorded it as
  `failed`/`interrupted` whether the approval had been consumed, the probe had finished, or neither.
  The verdict was sealed under a random id, so nothing linked it back to the run. A durable run now
  seals its verdict under a stable run-bound id, and `GET /api/v1/engagements/{id}/dast/runs/{rid}`
  adds an `outcome` resolved from the run's custody: `committed` when the verdict is sealed,
  `unresolved` when the approval consumption receipt exists without a verdict, and `failed` only when
  the stored approval is unconsumed or consumed by another run. A run whose approval was consumed
  without a bound run (a receipt sealed under a generated id by an earlier release) stays
  `unresolved` with reason `legacy_custody`. The record is read again after its custody, so a queued
  record is never returned beside a receipt that committed in between. The response carries the
  receipt id. The read has no side effects, and a redelivery still never re-executes the probe. The
  interrupted record now links the sealed verdict. The approval is read only when its state can decide
  the outcome, so a recorded failure stays readable when its approval row is absent, and an interrupted
  run without a receipt or an approval row stays `unresolved` with reason `approval_unavailable`.
  A failed record with an absent or blank error code names no cause, so custody decides it as for an
  interrupted run: a receipt without a verdict stays `unresolved` with reason
  `consumed_without_result` instead of reading as `recorded_failure`.

- **The VB.NET contextual rules respect the per-file finding share (#2092).** `vb:empty-catch` and
  `vb:idisposable-not-disposed` bypassed the per-class budget: the pass stopped when the file's combined
  findings equalled the share and ran without limit once they were already past it. One file could keep 62
  quality findings against a share of 50, and dropped matches were neither counted nor marked truncated.
  The pass now goes through the same budget and dedupe as the line rules. A contextual match the quality
  share refuses is dropped and counted exactly, and the file keeps being evaluated: a file with 49 security
  findings, 2 line-rule quality findings and 60 empty catches keeps 99 results (49 security, 50 quality),
  counts 12 exact omissions and is not reported as stopped. Only a security share that refuses a match
  stops the file.

- **A capped static-analysis result says what it left out (#1994).** SAST keeps at most 500 findings, and a
  scan that reached the limit only said its findings were "a lower bound". On a 15-file fixture the scan
  kept 500 findings, ran its rules over 10 of the 15 files and dropped 250 further matches without saying
  so. The scan result now has a `result_accounting` entry for SAST with the files retained, evaluated and
  not evaluated, the files where a per-file class share refused at least one match (a share holding exactly
  its limit is not counted) and how many of them stopped early, the findings retained, the limit, the
  findings omitted (with `omissions_exact` false when the count is a lower bound) and the completeness
  verdict. The `sast` engine outcome also carries `files_seen` and
  `files_parsed`. An incomplete result adds one warning line with the same counts to the report and to the
  `--json` stderr summary. A complete result that reached the limit prints the same counts as a note, so
  the reached limit and the zero omissions show without marking the scan incomplete. Completeness is
  reported apart from the number shown: exactly 500 findings over a fully evaluated tree is complete.

- **A passive DAST crawl that stops early is recorded (#2089).** When a crawl stopped at its page or
  request limit, the wall clock, a lost session or a refused request, the passive phase rightly made
  no claim, but it also sealed nothing. A report could not tell that scan from one that never ran.
  The approver now seals a `dast_passive_incomplete` record with the stop reason from a closed set and
  the request and skipped counts, with no response content and no judgment. Reports show it as an
  incomplete passive phase, with `-` for the insertion-point and proof counts it does not store. A
  crawl stopped by a cancelled request still records its partial outcome: that one write runs on a
  context detached from the cancellation and bounded to 10 seconds. Complete crawls are unchanged.

- **SBOM cache lookups fingerprint the workspace in one streaming pass (#2156).** The cache key now
  hashes each regular file's relative path, size and modification time in walk order without
  building, sorting and joining a full record list, cutting lookup allocations; lookups are also
  slightly faster. Workspace walk or metadata errors and cancellation after the walk now abort the
  key instead of risking a partial fingerprint, a cache hit is rechecked against cancellation, and
  entries from the previous digest format miss until a fresh result is stored under the new key.
  The key is still workspace metadata plus producer version, never file contents; an empty or
  over-300,000-file tree still skips caching.

- **Interrupted license scans of imported SBOMs can now resume after sealing (#1981).**
  The worker verifies the sealed run against the original job, SBOM, inventory generation,
  component details and license verdicts. It preserves finding statuses, assignees and newer
  cached results. It queues a missed comparison if the original baseline is still eligible.
  Older evidence remains readable. Start a new license scan if an interrupted job lacks its
  inventory admission generation or the evidence cannot verify the original components and verdicts.
  The recovery window starts at job admission. During that window, temporary errors reading
  required inputs or confirming a successful scan's final write leave the job queued without
  consuming an attempt. The worker can also requeue a late first delivery once without
  consuming an attempt. Further read or write failures after the window closes count
  toward the retry limit.
  Once the worker holds the lease, missing or corrupt job records count toward the retry
  limit. Missing or invalid scan inputs fail the job. The worker saves the final status and
  acknowledges the delivery together.

- **Project Overview shows failed new-code gate conditions instead of an error (#2170).** The
  overview parser rejected the new-code metrics the API reports in `failed_conditions`, so a
  gate failing on `new_duplication` blanked the page behind "Project Overview data is
  unavailable." The parser now accepts `new_duplication`, `new_coverage`,
  `security_hotspots_reviewed` and `new_security_hotspots_reviewed`, names them like the gate
  editor, and formats their evidence values as percentages. An unmeasured failed condition
  renders as "no data" on the overview, and in the Project Comparison banner instead of
  "Actual: 0%".

- **The warm telemetry down-sample keeps privilege and file events.** When `telemetry_events` rows
  protected by `telemetry.MustNotShed` enter the warm tier, they keep their stored sample rate.
  They still expire at the warm cutoff. The sweep records no new sampling loss for these classes.
  An earlier loss can still make a query window incomplete. A carried count from an older writer
  does not extend replay protection for these classes. Without an earlier `sampled` loss, replay can
  restore expired events once the sweep prunes their expiry record. (#2079)

- **The retained event store reports warm sampling in hunt results (#2051).** This applies to
  `telemetry_events`. The shipped retro-hunt API reads `endpoint_timeline`, and the worker manages
  `telemetry_batch_events` separately. For classes other than privilege and file, the sweep doubles
  each survivor's sample rate once, capped at the integer limit. Both stores double 1073741823 to
  2147483646. A 1-in-10 sample becomes 1-in-20.
  A window containing only thinned events now reports `sampled=true`, `complete=false` and a minimum
  rate of 2 because the batch's `sampled` loss records the dropped span without the agent's rate.
  The loss counts each even index once, including direct expiry from hot. Replays skip thinned indexes.
  The sweep protects expired indexes for one warm period after the latest expiry. It extends that
  protection for non-exempt batches with a live event and a count awaiting the first sampled loss,
  whether an event or the expiry record holds the count. On pruning, a sampled loss retains the highest
  expired index so a longer prefix can still add new events.
  Ingest rejects asset changes while an event, sampled loss or expiry record identifies the batch.
  If assets disagree or a live index appears in the list of dropped or expired indexes, the sweep
  leaves that batch intact for reconciliation and processes the others. Postgres serializes ingest per
  batch. Ingest and store queries share a tenant lock that sweeps take exclusively. Ingest and sweeps
  require `READ COMMITTED`. Drain retained-store writers and sweepers before enabling the new sweep
  and before rolling back binaries. Older binaries lack replay checks.
  Migration 0292 adds the `sampled` disposition, `dropped_idx` and `expired_through` to `telemetry_losses`,
  `telemetry_events.carried_kept` and the `telemetry_expired_survivors` table. It leaves older warm rates
  unchanged and creates no historical losses. Rollback removes the sampled losses, three columns and
  expiry table.

- **`GET /api/v1/capabilities` no longer presents a switched-on subsystem as ready (#2014).** The
  catalog reported configuration only, so with `SYNAPSE_SANDBOX_ENABLED=true` and judgments on, `dast`
  answered `enabled: true` while the API had logged `DAST execution workflows DISABLED` and served none
  of its routes. Every entry now carries `readiness`: `state` (`available`, `unavailable` or
  `unknown`), `source`, a fixed one-line `reason`, and `observed_at` with `observed_age_seconds` when an
  observation exists. `dast` reports `unavailable` when its routes were not wired, and `js_reachability`
  when startup skipped it because judgments are off. `sandbox`, `dast` and
  `cspm` report `unknown` when their work runs on `synapse-worker`, and `agent`, `ai_triage` and `taint`
  report `unknown` because this server records no model-provider or helper readiness. `available`
  means this API process wired the subsystem. The console gates navigation on `unavailable`, and its new
  `capabilityActionable` helper offers an action only for `available`. Readiness outside the published
  contract (an unsupported pairing, a missing `reason`, a partial date, a calendar date that does not
  exist such as 2026-02-29, a fractional age, a blank or multiline `reason`) reads as `unknown`. The
  notification channel Test button on the Alerting page and on the Messaging card of the
  Integrations page uses the action check, so it is disabled while `notifications` readiness is not
  `available`, or when a reported catalog does not list `notifications`; the channel list stays open.
  A server without the field keeps the old behaviour.

- **Accepted raw telemetry now expires (#2052).** The agent ingest path stores every accepted event in
  `telemetry_batch_events`, and nothing ever deleted those rows, so the table grew for the life of the
  deployment. The worker now deletes events older than `SYNAPSE_TELEMETRY_BATCH_RETENTION` (default
  `720h`, `0` turns it off) every 15 minutes, 1,000 events per step and at most one minute per tenant per
  run. Each deleting step commits its `telemetry.batch_retention` audit obligation with the deletion, so a
  failed audit write or a worker stop never loses the counts; the next run delivers it. Each committed batch
  gets its own obligation, keyed by the rows it deleted as well as its start and end positions, so an exact
  replay that deletes other events records them separately and the audit counts equal the events deleted,
  even when a retained row ends both steps. The setting is read like every typed setting:
  surrounding whitespace is trimmed and a blank value keeps `720h`. A value that is not a Go duration, such
  as `365d`, stops the worker at startup instead of falling back to `720h`. An event
  that a detection provenance transition references is never deleted; the delete statement carries that
  guard, and reference resolution takes a shared lock against it. The guard reads the tenant's
  referencing transitions once per step instead of once per examined event, and 0290 no longer builds a
  GIN index on `telemetry_refs`, which RLS kept it from using. Retention counts from the server's receipt time (migration 0290 adds `received_at`), not
  from the time the agent reports. Events stored before the upgrade count from the upgrade. The store
  footprint counts this table and `telemetry_events` once each. The one-minute tenant budget covers the
  tenant's audit deliveries as well as its steps, so a blocked audit sink delays only that tenant; a step
  the budget cuts off is reported as an unknown outcome and its intent, if it committed, stays pending.

- **`synapse-cli gate` and `rating` no longer grade a capped static analysis as complete.** Both read the
  static-analysis findings but ignored its completeness flag. When the analysis stopped at a safety cap (the
  per-file or whole-report finding budget, the source budget or the walk limit), the gate evaluated its
  conditions and rating graded security over a partial finding set. A Go file whose 60 weak-hash calls filled
  the per-file share hid a hardcoded AWS key id below them: the gate passed `new_critical <= 0` and rating
  graded security C, while the same key alone fails the gate and grades E. Both commands now say the analysis
  was capped. **Behaviour change:** a gate condition the missed findings could still flip (a passed `<=`, for
  example) no longer passes. The gate exits `3` with no verdict, renders and decorates as failed, and names the
  open conditions. A failure the missed findings cannot undo still exits `1`, and conditions static analysis
  cannot raise keep their verdict. Under a cap, `rating` prints the security grade as `<grade> or worse`, adds
  `security_best_case` and `incomplete_reason` to `--json`, and exits `3` when `--fail-below` would pass only
  on that best case. An E grade is already the worst, so it prints as `E` and `--json` omits both fields. The gate also never set `total_critical`, so it read as 0 and `total_critical <= 0`
  passed with a critical finding in the tree. It now counts every critical finding the analysis produced,
  and under a cap a `total_critical` failure the missed findings cannot undo stays a failure: a counted
  critical fails `total_critical <= 0` and the gate exits `1`. A condition the missed findings could still
  satisfy stays undecided: a measured 1 against `total_critical >= 2` exits `3`. Refs #2091.

- **The DAST tab shows the latest stored scan outcome when it opens (#2017).** The tab showed a
  scan result only for a scan run in the same session, so an operator returning to an engagement
  could not see that the last active phase stopped incomplete, or why. It now reads the newest
  server-sealed DAST record from the engagement's evidence ledger on entry and shows its phase,
  complete or incomplete state, bounded reason and counts. Records that arrived in an imported
  bundle are not shown as this instance's outcome. An active record that omits its proof list or a
  count, or stores one as null, reads as unreadable with its evidence id and an unknown status, the
  same verdict the report gives, instead of a complete card or a zero. A proof list holding anything
  other than proofs with a check id and a hash reads as unreadable, and an empty list reads as zero
  proofs. A count above the largest safe integer, such as `1e20`, reads as unreadable too. The
  history shows a record only when the server reports the chain with an explicit `intact: true`;
  a missing, null or non-boolean verdict reads as unverified, and the Evidence tab shows it as not
  verified rather than intact or tampered. The DAST card withholds the record with a neutral "not
  verified" message and the stated reason, so a missing verdict is never described as a failed
  check. The panel needs only view access, does not depend on whether a new scan can be started,
  and starts no work. A chain that fails verification, an unreadable record, an empty history and
  a failed read each show their own state, and a pending read from the previous engagement is
  discarded on switch.

- **A pnpm project owns its direct dependencies (#1965).** The pnpm reader used importer declarations
  only for scope, so a scanned application had no project links: the frontend lockfile at 8182c72e
  produced 908 package pairs and zero of its 46 declared external dependencies as direct. The reader
  now links the project, named by the `package.json` beside the lock, to each external package its
  own `.` importer declares, resolved through aliases and peer contexts, with development and optional
  markers kept. Other workspace importers, local links and declarations without a collected package
  add no project link. An unnamed project keeps the previous rootless graph. A pnpm 7 package ID with
  a peer suffix, such as `/plugin/1.0.0_react@18.2.0`, now reads as `plugin@1.0.0` instead of a
  package named `plugin/1.0.0_react`. A plain pnpm 7 direct dependency in a peer context, such as
  `plugin: 1.0.0_react@18.2.0`, now resolves to that package row instead of being dropped; with no
  matching row it still adds no link. A lock without importers also needs that peer-qualified row:
  the base `plugin@1.0.0` row alone no longer stands in for it. This applies only to such pnpm 7
  peer values; a pnpm 8 or 9 peer group (`bytes: 3.1.2(supports-color@8.1.1)`) still links to its
  base row. The owned producer is now `ownsbom/0.21.0`, so an SBOM cached
  under 0.20.0 without these links is regenerated.
- **An approval blocked by a response halt answers 409 instead of 500 (#1919).** After the kill switch
  latched a tenant's response dispatch, approving a pending response action cancelled it with no
  execution attempt but answered HTTP 500, so the operator could not tell a halt from a server fault.
  The apply, decide and revert routes now answer 409 with code `conflict` that names the halt, only
  after the cancellation is stored. A storage failure while recording it, or a stored state other than
  cancelled, still answers 500. A reversal blocked the same way, on the revert route or approved
  through decide, journals no rollback attempt and leaves the action's state unchanged. The halt
  refusal only shows that the blocked request started nothing, so the server reads the attempt journal
  before saying more: when an overlapping request already journaled an attempt for the same action or
  reversal, the 409 names that attempt's state, and neither the attempt nor the stored action is
  rewritten. The response console keeps the server's explanation on screen and reloads the
  action into its stored state. A 409 from Apply reloads the actions ledger too, so a cancelled
  record shows up even when the page had no outstanding row and was not polling. After a decision, a reversal or a conflict, the row offers no control
  until a read that started after the change completes; a pending or failed read keeps it inactive.

- **A judgment acceptance commits with its audit obligation (#1911).** Accepting an ungated
  judgment changed its state and then wrote a plain audit entry. If that write failed, the judgment
  stayed confirmed with no audit record and nothing left to retry it. The state change and an
  immutable pending audit entry, keyed by the committed version, now commit in one transaction in
  the Postgres and in-memory stores. The governance reconciler delivers a pending acceptance exactly
  once through the idempotent audit log, and a retry by the same reviewer completes delivery
  without a second transition. A different reviewer gets a conflict. The pending entry and the
  delivered `judgment.accepted` event carry `evidence_id`, the sealed acceptance link of the
  attempt that committed, so a seal from a rolled-back attempt is never named. No migration: acceptances
  reuse the judgment transition outbox from migration 0087 under the `judgment.accepted` action.
  Promotion recovery scope discovery now reads the tenant list and releases its connection before
  opening per-tenant transactions, so recovery reaches pending acceptances with a one-connection
  Postgres pool instead of stalling.
- **Reports show the stored outcome of each DAST phase (#2012).** A sealed active phase that stopped
  at its request budget, wall clock or a refused request kept `incomplete` and its reason in
  evidence, but no report format printed them. PDF, HTML and DOCX reports now list each recorded
  phase with its evidence id, state, reason and request counts. An undecodable record reads as
  `unreadable`, never as complete. Reports without DAST records are unchanged.

- **Go build metadata resolves dependency coverage on its own (#1977).** An image holding only a
  Go executable reported `dependency_resolution` partial with "Only 29 of 29 components have pinned
  versions; some dependencies are unresolved", and failed `--require-complete`. Adding one unrelated
  installed Debian package made the same Go modules complete, citing only `os-package-db`. The build
  metadata embedded in a Go executable lists every linked module at its exact version, so it is now
  the resolving source for those modules (`go-build-metadata` in `completeness.lockfiles`) with or
  without OS packages. Because it records no requirement edges, the result notes that dependency
  paths for those modules are not reported. It vouches only for the modules it lists: a pinned
  component of another ecosystem still needs a lockfile, also when the image has installed OS
  packages, and a missing OS package inventory still
  fails the gate. When every version is pinned but no source records how application components
  were resolved, the warning now says that instead of calling the versions unresolved.

- **Go reachability results say whether a path starts in a program or in an exported library symbol.** The
  owned Go call-graph builder treats every exported first-party symbol as a root, so a library's public surface
  is never reported unreachable. That also made a symbol reached only by an export nothing calls look the same
  as one the program runs, and a path to a called symbol could start at the export instead of at `main`. Each
  root now carries a kind: `program_main`, `program_init` (an initializer of package `main`), `package_init`,
  `route_handler` or `exported_api`. A reachability result keeps its existing path and verdict, adds the kind
  of root that path starts at, and adds an executable path when `main` or a program initializer reaches the
  symbol. A route handler is executable when the function that registers it is. A module without package
  `main`, whose roots are all classified, reports its executable view as unavailable. A call graph with no
  known executable root and any root left without a usable kind (a builder that records no kinds, such as
  govulncheck or an older `synapse-callgraph` binary, or a kind the reader does not recognize) reports it as
  unclassified; neither makes an executable claim. The root set itself is unchanged, so no verdict moves. (#2000)

- **A read-only Terraform validation of the staging stack works on Linux (#2177).** The staging
  dependency lockfile recorded package hashes for Windows but none for Linux, so on a Linux host
  `terraform init -backend=false -input=false -lockfile=readonly` succeeded and the subsequent
  `validate` and `test` rejected the cached AWS and TLS providers. The lockfile now also carries
  the `linux_amd64` and `linux_arm64` hashes Terraform derived from the pinned AWS 6.61.0 and
  TLS 4.3.0 packages after verifying them against HashiCorp's signed checksums, and every
  previously recorded hash, version and constraint is intact.

- **.NET reachability attributes a namespace only to types other assemblies can reference (#2002).**
  The assembly reader counted the namespace of every TypeDef, so an internal helper type, such as an
  embedded copy of a third-party utility, tied the package to an unrelated namespace and made it look
  reachable whenever source used that namespace. A namespace now counts only when a public top-level
  type, or a public or protected nested type whose whole enclosing chain is visible, declares it. An
  assembly that references or defines `System.Runtime.CompilerServices.InternalsVisibleToAttribute`
  by exact name keeps its nonpublic namespaces, because the scanned project may be a friend assembly. Missing or inconsistent nesting metadata makes the reading
  incomplete, so the package is never concluded unreachable from it.
- **OSV fix suggestions honor `limit` events (#2037).** When the OSV source checked a fixed-version
  candidate, it rebuilt the advisory ranges without their `limit` events. A range capped by a limit
  then read as open, so a real fix at or past the cap counted as still affected and was rejected, and
  the finding lost its remediation version. The candidate check now keeps the cap. Detection is
  unchanged, and a limit is never offered as a fix.
- **Advisory merge keeps OSV `limit` events (#2035).** Merging advisory observations kept only
  `introduced`, `fixed` and `last_affected` events and dropped `limit`, the exclusive upper bound the
  matcher uses to cap a range. A capped range therefore matched every version at or beyond its limit.
  Merge now trims and keeps `limit` events, so the capped range stays capped in the stored advisory.

- **A response halt reports durable dispatch apart from pending verification (#1918).** A halt that stored
  the response dispatch fence and cancelled every pending action still answered 500 with `halted: false`
  when an earlier command awaited independent verification, and the body said nothing about the response
  layer. The body now carries `response_halt`: `dispatch_halt` (`confirmed`, `absent` or `unknown`), the
  commands awaiting verification, and outright failures. The aggregate `halted` flag and status code are
  unchanged. `GET /api/v1/blueteam/response/halt` reads the stored state back after a restart, and a read
  that fails answers 503 with `unknown` rather than claiming a halt or its absence. The Response
  operations page shows the stored halt and the pending commands. A newer read that leaves the halt
  state incomplete keeps the last confirmed generation on screen and marks it as no longer current. A
  failed read that started before the newest returned read is ignored, whichever settles first. An
  unresolved command from before the halt that the halt did not touch is listed in `response_halt` and the
  readback but leaves the aggregate as it was, so a halt with only such a command still answers 200. A
  halt journal write that fails keeps its record uncertain in both places: an interrupted dispatch is
  listed as pending, and an issued attempt reports `verification_known: false`.

- **An async repository scan resumes after an interruption that followed its native seal (#2117).**
  A queued scan interrupted after its native scan run committed left the job running, and the
  redelivery failed with `scan run ... already exists`, so a finished scan ended as failed. The
  redelivery now reuses the committed run when its tenant, assessment, lane target and stored
  hashes match the rerun, and republishes findings and the lifecycle projection without a second
  evidence link, run or SBOM snapshot. A queued job without an admitted inventory generation is
  refused instead of resumed. A resumed delivery leaves the cached result alone, so a newer result
  is never overwritten, and does not re-apply stored VEX decisions, so an operator edit made after
  the first delivery is kept. A mismatch, such as a repository that moved to another commit, fails the
  job with the check that failed. When retries run out, the dead-letter hook names this case for
  any async scan whose native run is sealed, including an imported SBOM scan outside license mode.
  Both reasons tell the operator to start a new scan. The stale-scan sweeper still reads runs only
  for imported SBOM jobs that may be license-only: a sealed license-only run gets the license
  reason, any other sealed run the generic sealed-scan reason, and every other job keeps the
  sweeper's default reason. A scan whose terminal write does not commit is released for retry
  within its recovery window, as an imported license job is, instead of being left for the sweeper.
  A redelivery checks its own job by id before it runs, so a job the sweeper or the dead-letter
  hook already failed stays failed with its reason, even after a newer scan started for the same
  assessment. A claimed delivery whose job read fails temporarily is released without spending an
  attempt until the recovery window closes. That includes a deferred webhook delivery, which reads
  its job earlier, during worker admission. A missing, denied or undecodable job record spends the
  attempt, and a changed identity or an unknown stored state still fails the delivery as invalid.

- **Regenerating the language packs no longer brings back the `u""` prefix false positive (#2066).**
  #1639 fixed `python-redundant-u-prefix` by editing the generated `patterns_langpack.go` by hand, so
  `python3 scripts/langpack/genrules.py` restored the old line skip and the rule fired again on
  identifiers ending in `u` before a quote. The skip now lives in the spec. A new test regenerates
  both language-pack files with `genrules.py --out-dir` and fails when the committed Go differs.

- **A failed evidence verification blocks reports at every record count (#1910).** The report and
  document publication gates blocked a broken custody chain only when it held at least one record,
  so a failed or missing verification over an empty ledger (for example a fully truncated chain)
  could still publish PDF, HTML, DOCX and project documents. The stored verdict now decides alone:
  an intact empty ledger still publishes, and a failed or absent verdict blocks every format before
  any renderer runs. The PDF and document custody lines report such a ledger as broken, not as
  "no evidence recorded".
- **The two OpenAPI authentication rules report under OWASP A07:2021 (#2028).**
  `openapi-no-global-security` and `openapi-operation-security-empty` flag CWE-306 (Missing
  Authentication for Critical Function) but were tagged `A01:2021`. The OWASP Top 10 2021 lists
  CWE-306 only under A07:2021 Identification and Authentication Failures, where the catalog's other
  CWE-306 rules already sit. Their findings now count in the A07 bucket of OWASP views and exports.

- **An offline license-only scan runs without a detection source (#1968).** `synapse-cli scan --mode licenses`
  matches no vulnerability, but the CLI resolved detection sources first, so with no `SYNAPSE_DB_DSN` and no
  `SYNAPSE_DETECTION_SOURCES` an `--offline` run exited 3 with no output in both `--json` and `--sbom`. License
  mode now builds no detection source and opens no advisory database. `full` and `vulnerabilities` still stop
  with `no detection sources resolved` when none is available.

- **`python-duplicate-dict-key` recognizes grouped, signed and escaped dictionary keys (#2107).**
  The rule read key source text, so `{(0x20): a, 32: b}`, `{- 32: a, -32: b}` and
  `{'\x61': a, 'a': b}` went unreported. It now evaluates the parsed key expression, unwrapping
  grouping and nested unary numeric signs, folding signs into booleans, and decoding common, octal,
  fixed-width hex and Unicode escapes in plain and Unicode-prefixed text literals, including
  triple-quoted keys, while raw strings keep backslashes verbatim. Adjacent text literals are
  joined after each part is decoded, and line breaks inside a key read as `\n` whatever the file's
  line endings. Unsupported expressions and bare bytes or f-string literals stay unclassified. A
  text key whose escapes cannot be decoded, or adjacent literals with such a part or a bytes or
  f-string part, still matches only its identical source spelling, kept apart from decoded text;
  only an interpolated part keeps such a key unclassified. In a file whose PEP 263 declaration names
  an encoding other than UTF-8, text keys match only an identical spelling.

- **The `full` image runs from a directory its user can write (#2061).** The target dropped to the
  `synapse` user without a `WORKDIR`, so the API ran from `/`. In in-memory mode the default
  `SYNAPSE_AUP_FILE` and `SYNAPSE_AUDIT_FILE` are relative (`data/...`), resolved under `/data`, and
  the first AUP acceptance returned 500 with `mkdir data: permission denied`. The target now runs from
  `/home/synapse`, like the `control` and `production` targets. The `api` target already started in
  `/home/nonroot` through its distroless base and now states that `WORKDIR` explicitly. Deployments
  that set absolute paths are unaffected.

- **The telemetry store ADR and fleet guide describe the shipped storage (#1908).** ADR 0001 described a
  time-partitioned PostgreSQL tier with `SYNAPSE_TELEMETRY_HOT` and `SYNAPSE_TELEMETRY_WARM` settings. A
  freshly migrated database has no partitioned table, those settings do not exist, and no binary wires the
  retained `telemetry_events` store or its retention sweep. Delivered raw events land in
  `telemetry_batch_events`, which has no time index and no retention. The ADR now has a verified current
  state section: both relations with their keys, indexes and lifecycle, the exact sweep cutoffs and audit
  counts, and which measurements are still missing. The fleet guide states where delivered telemetry is
  stored and how to size it.
- **Fleet client certificate lifetime docs match the issued certificates (#1903).** The fleet guide,
  the configuration reference and `.env.example` listed `24h` for `SYNAPSE_FLEET_CERT_TTL`; the packaged
  default is `720h`. The guide now explains how `notBefore` (60 seconds before issuance) and `notAfter`
  are set, how to read an agent's actual expiry from `credential.json`, and how the client certificate
  differs from the telemetry signing key. See
  [client certificate lifetime](docs/guide/fleet-blue-team.md#client-certificate-lifetime).
- **OWASP Top 10 2021 tags follow the published category lists (#1896).** A CWE-295 finding
  (improper certificate validation) was tagged A02:2021; OWASP lists it under A07:2021, which the
  finding now carries. Eleven more CWEs the AppSec Baseline joins on now carry their published
  category (CWE-95, 90, 643 in A03; 611 in A05; 326, 338, 347, 916 in A02; 284, 601, 639 in A01).
  Those rows add the OWASP tag only; their PCI DSS and ISO 27001 tags are unchanged. The memberships
  are checked against the OWASP/Top10 repository at a pinned revision, exposed as
  `compliance.OWASPReference`.
- **Rule OWASP Top 10 2021 tags follow the published CWE lists (#2040).** 206 of
  3384 catalog rules carried an OWASP 2021 category that the "List of Mapped CWEs"
  on the OWASP pages contradicts for the rule's CWE, for example SSRF rules under
  A01 instead of A10, log-injection taint rules under A03 instead of A09, and
  hard-coded private keys (CWE-321) under A07 instead of A02. The rule API, rule
  search and SARIF `properties.tags` exposed the wrong category. The metadata
  audit also copied any rule's explicit tag onto every untagged rule with the same
  CWE, so one wrong tag spread across the catalog. The audit now fills untagged
  rules from the published lists (OWASP/Top10 revision `3a31f353`, pinned in
  `rulecatalog/testdata`) and falls back to the reviewed table only for CWEs OWASP
  does not list. A catalog-wide test fails when a tagged rule with a listed CWE
  disagrees with the published categories. Rule IDs and severities are unchanged.
  Tags on CWEs that OWASP does not list stay as review decisions.

- **`synapse-mcp` reads the configured engagement under its recorded owner (#1938).** With PostgreSQL
  configured, the server bound no tenant to a tool call, so every row-level-security read failed and
  `list_findings` and `list_evidence` returned an error instead of the stored records. At startup the server
  now looks up the tenant recorded on `SYNAPSE_MCP_ENGAGEMENT_ID` and binds it to every tool call; an
  engagement no tenant owns stops startup. A read the store cannot complete returns a fixed "temporarily
  unavailable" tool error with no driver, host or SQL detail, and an engagement with no records still returns
  a successful empty list. A proposal whose commit status is uncertain returns a fixed "outcome is unknown"
  error instead of retry advice, so a client does not record it twice. This includes a proposal saved before
  its audit delivery failed, even when that failure wraps a conflict or validation error. Startup refuses a pool with fewer than
  two connections, because the single-instance lock holds one. Evidence stays metadata only, and the server
  still only reads and proposes.

- **A missing required pnpm selection scores dependency resolution partial (#2166).** When a pnpm
  lock's own project declares a direct, nonoptional external package whose selected snapshot the lock
  cannot supply, `dependency_resolution` now reports `partial` with `dependency_unresolved` and
  `--require-complete` exits 1, while the packages the lock could read stay in the inventory with their
  pinned confidence and license decisions. The per-generation flag is independent of warning text and
  is never cached; optional-only, workspace-link and other-importer declarations remain complete.

- **Queued agent detections keep the identity of the telemetry they came from (#1914).** The agent's
  detection queue stored a detection without any reference to the raw observations behind it, so a
  queued detection could not be traced to its source events. Two distinct observations with identical
  content at the same instant also produced the same queue id and collapsed into one record. The
  durable sensor now hands the detection engine the id and digest of the telemetry record each event was
  persisted as, and the queue record keeps that source beside every evidence event across restarts and
  retries. An event the telemetry spool refused is recorded as `telemetry_not_durable` instead of naming
  a source. Records queued by earlier releases still ship unchanged and are classified as `legacy`. The
  transported detection and its content hash do not change. A source entry is either an event id with
  the 64-character lowercase hex SHA-256 digest of that record, or a gap reason with no id or digest. A
  queued record with any entry outside those shapes, a source list of the wrong JSON type, or one event
  id bound to two digests is classified `inconsistent` and still ships with its detection.
- **BREAKING CHANGE: the forward upgrade wrapper grants the halt writer (#1816).**
  `deploy/operations/recovery/forward-upgrade.sh` ran `synapse-migrate` without
  `SYNAPSE_DB_HALT_WRITER_DSN`. Since #1807 the migrator grants the halt-writer role only when it
  receives that DSN, so an upgraded database left the role without privileges on the halt tables, and
  the current API's kill switch could not write its fences. The wrapper now requires
  `--halt-writer-pg-dsn-env NAME`, refuses to run without it, and passes the DSN to the migrator. Add
  the flag to existing invocations, and create the halt-writer role with its grant to the migration
  role first, as [backup, restore, and upgrade](docs/guide/backup-restore-upgrade.md) describes.
- **`python-duplicate-dict-key` compares integer keys by value (#1901).** The rule read numeric keys
  through a float conversion that rejects base prefixes, so `{0x10: a, 16: b}` went unreported, and
  integers above 2**53 that differ by one were reported as duplicates. It now evaluates Python int
  literals exactly, with `0x`, `0o` and `0b` prefixes in either case and underscore separators, and
  compares an integral float such as `16.0` with the int of the same value. Names such as `inf` and
  `nan`, which the float conversion parsed as numbers, are no longer given a value.

- **The first host of a new staging stack waits for its launch gate (#1816).** The worker Auto Scaling
  group was created before its lifecycle hooks, so on an AWS drill the first host was `InService` 5
  seconds after launch without passing its gate. The group now creates both hooks as
  `initial_lifecycle_hook` before it sets its capacity, and the worker role's health and lifecycle
  policies name the group by its name, so they exist before it and the first host can complete its hook.
  The group ignores later changes to `initial_lifecycle_hook`, which would replace it; the standalone
  hook resources still carry them, so a stack that exists keeps its group and hooks. Not yet run on AWS.
- **Scan engines report an unreadable directory as partial coverage and keep what they read (#1823).**
  With `src/private` unreadable to the scanning user, SAST missed the findings there and still reported
  complete coverage, and IaC skipped the directory the same way. The dependency inventory failed on any
  unreadable directory it reads, build output included, so SCA did not run (`sca not_run
  (upstream_failure)`). Every engine that meets a directory or file it would read and cannot now skips
  it, keeps what it read, and reports partial coverage: SAST, secret scanning, IaC and code quality in a
  project scan with the reason `truncated`, as the secret scan already did, and the dependency inventory
  with `analysis_incomplete`, as for an unreadable image root-filesystem entry.
  A source warning per engine names the first 20 paths, relative to the target, with the total. The
  inventory keeps its components, dependency matching runs over them, and an inventory that missed a
  path is not cached. A directory an engine skips by name stays silent, and an unreadable target still
  fails. `quality`, `rating` and `gate` still exit 3 on a path code analysis cannot read, and now name
  it; `rating` and `gate` also exit 3 on a path SAST cannot read, where they used to grade without it.
- **The staging worker AMI snapshot is encrypted with the stack's key (#1559).** An AWS drill found the
  Image Builder output snapshot `Encrypted=false` although the distribution sets `kms_key_id`; every
  launched root volume already used the governed key. The image recipe now builds on an encrypted `gp3` volume with `aws_kms_key.staging`, and
  `deploy/aws/staging/tests/static.sh` requires it. The recipe is immutable, so apply this with a new
  `worker_image_definition_version`, as the staging README says for any build-control change.
- **`synapse-cli doctor` skips a directory it cannot read and reports it, instead of failing (#59).**
  Doctor exited 3 on an unreadable directory, in the source tree or under build output, and reported
  nothing at all, while a scan of the same tree completes and reports itself incomplete. It now lists
  the first 20 such directories (`unreadable`, with `unreadable_total`, in `--json`; one line in the text
  report) and says what it could not search:
  - SCA readiness is partial wherever the directory is, build output included, since the scan's
    dependency inventory reads it;
  - SAST, secret, misconfig and code-quality readiness is partial when that scanner reads the
    directory: a scan of the same tree reports that engine's coverage partial;
  - a tree with no dependency manifest and an unreadable directory is partial, not unavailable.

  A target that cannot be read at all still fails.

- **The deployment guide explains how to account for pending imported SBOM license jobs during an
  upgrade (#1980).** A scan of an imported SBOM (license-only, and also `full` or `vulnerabilities` with
  an empty target) queued by a build without #1889 (commit 8daa08d7, in no release tag) carries no
  admitted document digest and fails after the upgrade with
  `admitted SBOM is no longer available for this scan`. The new "Upgrading with pending imported SBOM
  license jobs" section of the deployment guide says how to pause, record the intended digest from the
  artifact, reconcile each job, compare `GET /api/v1/engagements/{id}/sbom` before resubmitting, tell
  a sealed run from a terminal job and a snapshot, and finalize explicitly with `If-Match`. The
  imported-SBOM passages of the governed-assessment, troubleshooting and CLI guides link to it.

- **Deletes that a foreign key blocks return a conflict on PostgreSQL 18.** PostgreSQL 18 reports an
  `ON DELETE RESTRICT` foreign key as SQLSTATE `23001` instead of `23503`, and the persistence layer
  mapped only `23503`. On a PostgreSQL 18 database, such as the staging RDS, deleting a project that an
  assessment engagement, an assessment cycle or a document link still references, deleting an
  engagement with retained scan runs or ticket intents, and deleting a source package that a later
  version reuses or that a scan job or scan run is bound to answered 500 instead of 409. Both codes
  now map to the conflict, and an insert that names a missing parent keeps its own mapping.

- **Reconciling pending detections reads them a page at a time.** Every pass loaded all the
  pending detections of a tenant, each with its durable input, before reconciling the first. The store
  now returns pages of 100 by engagement and detection id, after a cursor, so a pass holds one page.
  Migration 0285 adds an index of the pending detections only, so a page reads the rows it returns;
  on a large table it can be built ahead of the upgrade (see the deployment guide).
  In a tenant of 200,000 detections with 100 pending, a page read through the primary key filtered out
  199,900 complete rows and took 115 to 156 ms; through the new index it reads 100 rows in under 1 ms.
  A detection that completes or fails while the pass runs does not shift the pages after it, and if a
  later page cannot be read the pass keeps and correlates what the earlier pages completed before it
  reports the failure.

- **A detection batch reads only its engagement's pending detections (#1822).** Every v2 detection batch
  listed every provenance row of its engagement, complete ones included, each with its durable input, to
  find the pending ones. It now reads them in pages of 100 through the pending-only index of migration
  0285. In an engagement of 10,100 detections with 101 pending, the whole-engagement read took 5.3 ms warm
  (21.7 ms cold) over 2,590 buffers; a page takes 0.12 to 0.15 ms over 102 buffers. A one-detection batch
  into an engagement of 10,000 detections went from 141 to 154 ms and 26 MB allocated to 32 to 34 ms and
  125 KB.

- **Telemetry batches of one tenant share a detection reconciliation pass (#1822).** Every durable
  telemetry batch ran the tenant's whole pending-detection pass itself, so N batches in flight ran N
  passes. At most one pass now runs per tenant, and the batches that commit while it runs wait together
  for one pass started after it: 8 concurrent batches run 2 passes instead of 8. Each batch still gets the
  result of a pass that started after its telemetry became durable, so a failure reaches the agent as it
  did before. A batch that commits while a pass runs waits for the rest of it and for the next one, up to
  two passes where it used to wait for one.

- **Worker package builds check prerequisites before clearing staging output (#2329).** An unsupported
  native Go target or an unusable required tool file leaves the previous staging directory intact.

- **A versioned Go `replace` carries the replacement's recorded content checksum and effective source (#2175).**
  A Go SBOM now records `GoModule.ContentModule` for a module supplied by a versioned `replace` from another
  path or version, and a CycloneDX SBOM exports `synapse:go:module-content-h1:module` beside the recorded
  `h1:` checksum. The `go.sum` checksum for the replacement coordinate is used only when the build selects
  that replacement. A local or unresolved replacement keeps the checksum and source empty, and a version
  raised beyond a version-specific replacement takes its own recorded checksum with no source. Selected
  build lists supply effective replacements, so cached Go SBOMs regenerate after the bump to
  `ownsbom/0.31.0`.

- **A native worker host built from the package now starts its egress broker (#1559).** Nothing on
  the host set `net.ipv4.ip_forward=1`, which the broker requires, so on the staging AMI the broker hit
  its start limit 25 seconds after boot, the worker never ran its launch gate, and the health hook
  marked the host `Unhealthy`. The package ships `/usr/lib/sysctl.d/90-synapse-worker.conf`, and the staging AMI
  build checks that it applies.

- **The filesystem object store removes the directories a delete empties (#59).** `DeleteObject` removed
  only the file, so each capture the retention sweep deleted left its tenant, project and analysis
  directories behind, and every later sweep read them again. A delete now removes the directory it
  empties and each parent left empty, never the root. An upload that has just made a directory makes
  it again if a delete removed it first, up to ten attempts with a short wait, so uploads and deletes in
  one directory do not fail each other.
- **An import through an npm alias is matched to the version its own lockfile entry records.** When one
  importer installs a package under its own name and again under an alias (`"ms": "2.0.0"` and
  `"msalias": "npm:ms@2.1.3"`), `import "msalias"` was given the version of the plain `ms`, 2.0.0, because
  the lockfile was asked about the alias target's name. The alias is now looked up by its own key in the
  importer that declares it, and only when that entry installs the declared package. `package-lock.json`
  records that, so the import resolves to 2.1.3. The pnpm and Yarn readers record nothing for an alias, so
  there the import is reported as ambiguous, where it used to resolve to the wrong version without any
  signal.

- **`synapse-cli inventory help` inventories a directory named `help` (#2344).** The top-level `help`
  command and explicit `-h` and `--help` flags still print usage.

### Security

- **The diff of a project no longer returns text that the Code page does not show.** The Code page shows source
  code only and never a file such as `.env`, but the diff route returned the changed lines of every file to anyone
  who could view the project. The old version of a deleted configuration file could be opened too, and the route
  for the latest analysis returned the stored diff. The server no longer returns this text, also for older
  analyses, and new analyses do not store it. The Code page lists such a file as changed and says why its text is
  missing. A file name such as `[.]env` can no longer record the lines of another file. **Action needed:** older analyses still hold the text in the
  database and the artifact store, so replace a credential that was committed.

- **DAST evidence and the audit log keep fewer private values from a target.** Evidence of verifier probes
  and DAST scans could hold page text, cookies or tokens, and the audit log could hold path parameters such as
  `;jsessionid=...`. New records leave these values out. A secret in a plain path segment or a parameter name
  stays visible, and the URL submitted for approval is still recorded as it is. **Action needed:** older
  records keep all these values. If you ran DAST scans or verifier probes with 0.5.0 or earlier, end the
  sessions on the target, rotate the credentials and tokens that the scans could see, and restrict access to the
  old evidence, backups and exports.
  Do not edit or delete the records, because reports need an unbroken evidence chain. See
  `docs/guide/dast.md`.

- **`synapse-cli publish-source` keeps the project key and analysis id in one path segment (#2290).**
  The publish and readback URLs joined both identifiers into the request path unescaped, so a `/` added a
  segment and a `..` removed one, letting a crafted key reach another route on the Synapse API. Each
  identifier is now escaped as a single segment, and a key or id that is exactly `.` or `..` is refused
  before any request.

- **Recon run records are bound to their engagement's tenant in storage (#2007).** `recon_runs` had no
  tenant column, and the PostgreSQL store read a run by id or by engagement on the raw pool with no
  tenant predicate. The HTTP routes checked the engagement first, but any other caller of the store,
  in any tenant or none, could read another tenant's run history. Migration 0289 adds `tenant_id`,
  backfills it from the owning engagement, fills and checks it by trigger on every write, and adds a
  composite `(tenant_id, engagement_id)` key to `engagements`. The store now reads and writes inside
  the caller's tenant, answers a foreign run as not found, refuses an unbound read, and refuses a run
  id already stored for another tenant or engagement. The in-memory store matches. Forced row-level
  security on `recon_runs` follows in a later release, once no deployed binary reads it outside a
  bound tenant.
- **synapse-mcp refuses a database role that bypasses row level security.** The API, the worker and
  the backfill tools already checked their runtime role at startup; synapse-mcp did not. Its finding and
  evidence reads filter by engagement and rely on row level security for the tenant boundary, so a
  SUPERUSER or BYPASSRLS `SYNAPSE_DB_DSN` served them with no tenant filter at all.
  Startup now exits with `the mcp DB role cannot enforce row level security` for such a role (#2058).
- **AI triage requests no longer send link credentials to the model provider.** The advisory request
  carried a finding's title, detail and source excerpt verbatim, so a link with credentials in its
  userinfo (`https://user:token@host`, a `postgres://` DSN) reached the provider unchanged. All three
  fields now pass through the shared redaction policy before the request is serialized, and the link
  reaches the provider as `https://***@host` with the rest of the text intact. Redaction runs before the
  detail and excerpt are clipped, so a cut cannot leave a partial credential. Stored findings are not
  modified.
- **MCP finding titles drop credentials embedded in links (#1939).** `get_finding_detail` scrubbed
  link userinfo from the description, but the finding title went out verbatim in `list_findings`,
  `get_finding_detail`, `list_sast_validation` and `plan_runtime_verification`, so an `https://user:token@host`
  in a title reached the MCP client. Every title projection now applies the same shared redaction as the
  description (`https://***@host`), the rest of the title is kept, and the stored finding is unchanged.
- **A malformed database DSN no longer prints its password at startup.** With live response enabled, the
  role-separation check parses the migration, runtime and halt-writer DSNs. A URL that did not parse, such
  as one with an unescaped character in the password or a space in the host, returned Go's `*url.Error`,
  which quotes the whole URL, and the API logged it. The error now says the DSN is not a valid URL and
  quotes nothing.

### Removed

- **BREAKING CHANGE: the deployment-wide legacy incident alert webhook is removed (#1792).** Tenant
  `incident.created` notification rules replace it (#1347). `SYNAPSE_ALERT_WEBHOOK_URL`,
  `SYNAPSE_ALERT_WEBHOOK_SECRET`, `SYNAPSE_ALERT_WEBHOOK_ALLOW_PRIVATE`,
  `SYNAPSE_ALERT_WEBHOOK_ALLOW_UNSIGNED` and `SYNAPSE_ALERT_MIN_SEVERITY` no longer configure anything,
  `POST /api/v1/alerts/test` is gone, `GET /api/v1/capabilities` no longer returns
  `legacy_alert_webhook`, and **Settings > Alerting** drops the legacy test card and the overlap
  warning on the `incident.created` rule form. `synapse-api` and `synapse-worker` refuse to start while
  `SYNAPSE_ALERT_WEBHOOK_URL` is still set, so a deployment that skipped the deprecation warning does
  not lose incident alerts silently; the error never prints the URL. Upgrade step: before deploying
  0.6.0, create a channel and an `incident.created` rule under **Settings > Alerting** with the
  severity floor the webhook used, then unset every `SYNAPSE_ALERT_WEBHOOK_*` variable and
  `SYNAPSE_ALERT_MIN_SEVERITY` on the API and the worker. See
  [Removed legacy incident webhook](docs/guide/notifications.md#removed-legacy-incident-webhook).

### Security

- **Detection ingest refuses an engagement of another tenant (#1825).** `POST /api/v1/fleet/detections`
  took the batch's engagement id from the body and checked only that the batch named the authenticated
  agent. The detection tables reference `engagements(id)`, and PostgreSQL checks that key outside
  row-level security, so an agent of tenant A could write provenance rows that named tenant B's
  engagement. Tenant B could then not delete that engagement, and the answer (200, or a 500 from the
  foreign key) told the agent whether an engagement id existed in any tenant. After the signature
  verifies, the ledger now reads the engagement under the agent's tenant, before it writes anything. Any
  other id gets `403`, audited as `detection.v2_batch_rejected` with reason `engagement_not_in_tenant`,
  and an id of another tenant gets the same answer as an id that exists nowhere. Migration 0286 adds
  `(tenant_id, engagement_id)` keys to `detections`, `detection_provenance_current` and
  `detection_provenance_transitions`, so the database refuses such a row as well. The keys are
  `NOT VALID`: rows written before this release are neither checked nor removed. To find such rows, run
  this as a role that bypasses row-level security, and likewise for the other two tables:
  `SELECT tenant_id, engagement_id, count(*) FROM detection_provenance_current p WHERE NOT EXISTS (SELECT 1
  FROM engagements e WHERE e.tenant_id = p.tenant_id AND e.id = p.engagement_id) GROUP BY 1, 2`. An agent
  whose `SYNAPSE_DETECTION_ENGAGEMENT_ID` names an engagement outside its tenant now gets `403` on every
  batch; its shipper rotates the signing key once and then stops the detection lane. Set it to an
  engagement of the agent's tenant. A check that fails answers a retryable `500` with a generic body.
- **A reconciliation failure of another agent's detection no longer reaches the agent as a 4xx on
  `POST /api/v1/fleet/detections` (#1825).** A v2 batch runs its engagement's reconciliation pass, which
  also repairs the pending detections other agents sent. A failure there came back to the sending agent
  with its status and message, which could name the other agent, and the shipper read a `403` as a
  rejected signing key. The agent now gets a retryable `500` with a generic body, and the server logs the
  cause.
- **Correlation runs are keyed by tenant and engagement (#1825).** The correlate-on-ingest coalescer keyed
  its runs by engagement id alone, and its run goroutine read the rerun's context and actor outside the
  lock that guarded their writes. Runs of two tenants no longer coalesce, and the rerun request is read
  under the lock.

## [0.5.0] - 2026-12-01

### Added

- **The execution sandbox runs on linux/arm64 (#59).** The seccomp filter existed only for
  linux/amd64, so on arm64 `sandbox.NewRunner` failed closed and the sandbox, live recon, and every
  sandboxed helper stayed off. `seccomp_linux_arm64.go` adds the arm64 allowlist: the amd64 list
  minus the 34 legacy syscalls the arm64 table never had (`open`, `stat`, `vfork`, `pipe`, `poll`
  and the rest), each of whose `*at` or newer replacement both lists already allow, and nothing
  added. The program checks `AUDIT_ARCH_AARCH64` and kills AArch32 compat calls, answers `clone3`
  with ENOSYS, and denies `clone` with any `CLONE_NEW*` flag, as on amd64. The amd64 filter is
  byte-identical to before. `synapse-sandbox-check` now probes ptrace by its native number, so its
  seccomp check passes on arm64 instead of reporting ENOSYS. On a Graviton t4g.small running
  Ubuntu 24.04, `synapse-sandbox-check -mode=full -strict` passed all 12 checks, and the sandbox,
  recon (naabu), syft, grype and git-acquire integration suites passed with no skips.
- **Active DAST checks (#59).** An authenticated DAST scan can now carry an `active` suite that
  sends benign payloads into the parameters the crawler discovered: reflected XSS with a
  non-executing marker element and an HTML-tokenizer context check, error-based and
  boolean-differential SQL injection, path traversal confirmed by the `os-release` or `win.ini`
  signature lines only, open redirect to a reserved `.invalid` host, and server-side template
  injection with an arithmetic marker. No time-based, stacked, or extracting payload is sent, and
  redirects are never followed. Each scan is bounded per parameter and in total, rate-limited, timed
  out per request and overall, capped per response, and stops each check at its first confirmation
  per request. An active scan is its own `RiskIntrusive` approval, which its proposer cannot grant through any route;
  scope and the authorization window are checked at admission, again before the helper starts, and
  for every helper request, and the helper refuses any host outside the crawl origin. Each proof is
  redacted in the helper, sealed into the hash-chained evidence, proposed as a judgment, and
  confirmed only when a distinct verifier re-derives the predicate from the sealed record. Crawled
  values never reach evidence. The suite needs the new `SYNAPSE_DAST_ACTIVE_ENABLED` opt-in, runs
  under its own `dast_active` rules-of-engagement class, and production composition never enables
  it (ADR 0008). See `docs/guide/dast.md`.
- **Maven profiles, version ranges and mirrors are resolved by the owned parser (#59).** Profiles are
  evaluated as Maven 3 evaluates them: `activeByDefault` per POM, `<property>` activation against the
  build's `-D` properties, `<file>` activation against the checked-out tree, and explicit `-P` from
  `.mvn/maven.config`, the new `SYNAPSE_MAVEN_PROFILES` and settings.xml `<activeProfiles>`; active
  profiles merge their properties, dependencies and dependencyManagement into the model before
  inheritance. `<jdk>`, `<os>` and machine-property activation cannot be decided statically, so those
  profiles' dependencies are reported as possibly active and named in the scan's warnings rather than
  dropped. Version ranges resolve to the highest release in range from repository
  `maven-metadata.xml`, with the declared range kept on the dependency edge; offline or without
  metadata, or when a repository could not be asked, the component is reported unresolved, never
  resolved to its lower bound. A child POM's dependency now replaces the parent's entry for the same
  artifact instead of losing to it under nearest-wins. Mirrors from the
  operator's settings.xml (`SYNAPSE_MAVEN_SETTINGS`) route POM and metadata fetches, matching
  `mirrorOf` patterns as Maven does; no repository credential is read or sent. `SYNAPSE_MAVEN_PROPERTIES`
  supplies `-D` properties for activation. The fetcher's request budget, negative cache, blocked hosts
  and warnings are now per scan, so a long-running server no longer carries one tenant's repository
  refusals or host names into another tenant's scan; a coordinate with path, query or escape characters
  is refused before any request or file read, and only POMs from Central or an operator mirror are
  written to the on-disk cache. See `docs/guide/scan-coverage.md`.

- **Four Terraform rules from the `terraform-aws-eks` coverage gap (#59).**
  `terraform-eks-partial-logging` (low) reports an EKS cluster whose `enabled_cluster_log_types`
  resolves to a literal list that omits any of `api`, `audit`, `authenticator`, `controllerManager`
  and `scheduler`, and names the missing types; an empty list now reports
  `terraform-eks-no-logging`. `terraform-eks-public-cidr-open` (high) reports a public API endpoint
  whose `public_access_cidrs` allows `0.0.0.0/0` or `::/0`, or is left at that AWS default; an unset
  `endpoint_public_access` counts as public.
  `terraform-sg-rule-no-description` (info) covers `aws_security_group_rule`, the
  `aws_vpc_security_group_*_rule` resources and inline or dynamic `ingress`/`egress` blocks.
  `terraform-instance-volume-unencrypted` (medium) reports an `aws_instance` root or EBS block device
  without `encrypted`, unless it is restored from a snapshot or default EBS encryption is enabled. A value that did not resolve is not judged by any of them. The benchmark
  disposition is in `docs/guide/source-repository-benchmark.md`.
- **Automated closure and reproducible publication in the benchmark core (#1640, work package G).**
  `synapse-benchcore closure` evaluates a manifest against a directory of artefacts: it runs the
  control suites itself, verifies the succession chain back to revision 1 (including undisclosed
  work package, lane and profile narrowing), validates one report per enrolled engine against the
  manifest and the frozen truth, and recomputes every comparison over those closure runs. Each
  required profile is `passed`, `failed_quality`, `descriptive`, `not_executed`, `blocked` or
  `invalid`; a missing, blocked or invalid profile, a required lane that did not execute, a failed
  control, an unverified chain or an unentered work package blocks closure (exit 3), while an
  engine that fails its criteria stays a valid result.
  `synapse-benchcore publish` writes a byte-deterministic bundle (directory or ustar archive,
  `SOURCE_DATE_EPOCH` member times) with the manifest, the closure report, every validated report
  and comparison, a methodology generated from the manifest, a validity document kept apart from
  engine grades, results with failures and gaps, claims and reproduction commands with digests. It
  publishes no truth set or observation, names engines in Markdown only by neutral labels, and states
  a comparative claim only for a decision `compare` made under a preregistered plan in a reproduced,
  complete comparison. `digest` also takes `-kind observations` and `-kind receipt`. See
  `docs/guide/benchmark-core.md`.
- **Operational measurement in the benchmark core (#1640, work package F).** A manifest profile can
  publish an operational protocol before any run: workload and assets by digest, runner class, cold
  and warm conditions with concurrency, repetitions, a fixed, crossover or randomized order with a
  seed, setup treatment, metrics, per-run budgets and criteria. `synapse-benchcore schedule` prints
  the preregistered run order. `synapse-benchcore measure` runs nothing: it ingests the run
  measurement files an operator's runner wrote and fails closed when a scheduled run, repetition or
  asset is missing or a run disagrees with the protocol, receipt, engine, tool or runner.
  `scorecard -measurements` adds a performance section with medians, Tukey hinges and a seeded
  bootstrap interval, budget compliance with every breach listed, first-run order effects, and its
  own validity and grade; without criteria or budget it grades `no_criteria_published`. `compare`
  marks measured participants on different runner classes or budgets incomparable. Closure manifest
  revision 4 publishes a protocol for the SCA profile with no criteria and no budget. Reports without
  measurements stay valid and report `not_measured`. See `docs/guide/benchmark-core.md`.
- **Standalone benchmark scorecards and optional comparisons (#1640, work package C).**
  `synapse-benchcore scorecard` builds one engine's standalone report from its receipt, truth and
  observations: per-kind recall and precision with Wilson intervals, coverage states kept apart
  (assessed, unsupported, unknown, not executed, incomplete, execution failed), each absolute
  criterion with its observed value, and evidence validity as a separate section from the engine
  grade. It writes JSON or Markdown and needs no other engine. `synapse-benchcore compare` runs a
  multi-engine comparison or a previous-version regression over those reports, held to the frozen
  truth: a missing, rejected or invalid participant makes the comparison incomplete (exit 3), and
  mixed tracks make it incomparable. Differences use a paired cluster bootstrap over subjects with a
  recorded seed, Bonferroni over the requested tests, and margins preregistered in the manifest; a
  superiority, noninferiority or equivalence claim needs the favored side to pass its absolute
  criteria. A profile with no recall or precision floor now grades `no_criteria_published`.
  Closure manifest revision 3 moves the SCA profile's scorer to version 3 and preregisters no
  comparison plan, so comparisons on it stay descriptive. See `docs/guide/benchmark-core.md`.
- **Topology cutover runbook and amended ADRs (#1559).** `docs/guide/topology-cutover.md` gives the
  preconditions, canary order, operator commands, signals, abort thresholds, rollback floor and recovery
  for moving to the dispatch-only API, the control worker and native execution hosts.
  `docs/docs_topology_cutover_drift_test.go` fails when a variable, metric, Helm value, Terraform name,
  unit, command flag, lease or log line the runbook names no longer exists. ADRs 0005, 0007 and 0008 carry
  a dated amendment for the control-background tier, the control image, the migration-only owner
  credential, captured source in the object store, the rollback floor and the native host lifecycle.
- **Captured source read-back and lost-capture retirement (#1559).** `synapse-source-backfill
  verify-objects` reads every analysis whose source is in the object store back through the API's reader
  after a restore: the stored manifest must hold each recorded entry and every blob must match its digest
  and size. It reports missing and mismatched objects per analysis, reads at most `-concurrency` objects
  at once, and exits `2` on any. `synapse-source-backfill retire-lost -tenant <id> -analysis <id> -actor
  <operator> -reason <text>` checks an analysis's local capture and, with `-apply`, marks its source
  `not_retained` under compare-and-set with a `project.source.retire_lost` audit entry that keeps the
  reason. It refuses a capture that reads back intact and deletes nothing, and the backfill then exits
  `0`. No migration: both change only the analysis payload.
- **Source store input for native hosts (#1559).** `SYNAPSE_PROJECT_SOURCE_STORE` in
  `/etc/synapse-worker/bootstrap.env`, set by the staging Terraform variable `worker_project_source_store`,
  is written into `runtime.env` when it is `object` or `local`; any other value stops the renderer.
  Empty, the default, leaves `worker.env` in charge. The worker secret still refuses the key.
- **Role-labelled worker telemetry (#1559).** Every `synapse-worker` role now opens the metrics
  listener when `SYNAPSE_METRICS_ENABLED=true`, before its database wait. Before, a worker opened it
  only when its notification or SIEM composition did, so `execution` and `lifecycle` workers exported
  nothing. The new `synapse_worker_*` series carry a constant `role` label and count
  claims by outcome and latency, claimed jobs and run results by registered kind, run duration, runs
  in flight and by drain phase (`running`, `draining`, `cleanup`), queue publication and recovery
  failures by transition, readiness, stopping, each launch gate check's status, singleton leadership,
  the singleton group and singleton task restarts. A job kind outside the registered kind set is
  counted as `other`, and every other label is a closed set, so an `execution` worker exports under 300
  series. The claim path resolves its series once per role and does no allocation per job. The
  metric list is in [configuration](docs/guide/configuration.md#observability). A worker that shares
  the API's environment file and metrics port now fails at start on that port even with notifications
  off; give it its own `SYNAPSE_METRICS_ADDR`.
- **A control image, a migration-only DDL credential and a production topology overlay (#1559).**
  `deploy/Dockerfile --target control` builds `synapse-control`: `synapse-api`, `synapse-worker`,
  `synapse-migrate`, the backfills, the rollout gate, the integrity check and
  `synapse-verify-restore`, with no egress broker, sandbox helper, bubblewrap, git or scanner.
  `deploy/control_image_test.go` fails when the target copies a binary outside that allowlist, and the
  release workflow publishes the image. In the Helm chart, `controlImage.digest` moves the API, a
  data-only worker and the migration Job onto it; left empty, every workload keeps `image`.
  `execution.mode=externalNative` now renders the worker Deployment for a data-only profile, so the
  control-background tier runs on Kubernetes beside the API while execution stays on native hosts.
  `singletonOwner` sets `SYNAPSE_SINGLETON_OWNER` on the API and the worker, and the render refuses
  `control` outside `externalNative` or without a control worker. The worker now receives
  `SYNAPSE_TOOL_EXECUTION_MODE=worker` instead of the API's `dispatch-only`, which it refuses, and
  `TestRenderedRolesPassStartupValidation` runs every rendered API and worker environment through the
  binaries' startup checks. `api.database.maxConns` and `worker.database.maxConns` set a
  connection budget per role, a control worker with more than one replica gets a
  PodDisruptionBudget, and its startupProbe waits for the ready file the worker now writes once a
  data-only role is composed. `values-production.yaml` states the final topology as an overlay. The
  cutover order is in [deployment](docs/guide/deployment.md#control-image-and-role-cutover).

- **Native execution hosts answer Auto Scaling lifecycle hooks and refresh launch before terminate
  (#1559).** The worker package adds `synapse-asg-lifecycle.service`, which runs as the new
  `synapse-lifecycle` user with no capabilities. It completes the group's launch hook only after the
  worker's launch gate passed (`SYNAPSE_WORKER_LAUNCH_READY_FILE=/run/synapse/launch-ready`), and on
  termination it stops the worker through `synapse-worker-drain.path` and
  `synapse-worker-drain.service` (a conflict with the worker unit), waits until the unit is inactive,
  and then completes the termination hook. It sends no heartbeat. `SYNAPSE_ASG_LIFECYCLE=asg` in
  `bootstrap.env` turns it on. The staging Terraform adds a 1920s launch hook (`ABANDON`), a 240s
  termination hook (`CONTINUE`) and `autoscaling:CompleteLifecycleAction` on the worker group, and
  sets instance refresh and the instance maintenance policy to 100% minimum and 200% maximum healthy.
  `worker_max_size` must now exceed `worker_desired_size`, so a tfvars file with equal values fails
  validation; an existing stack needs the hooks created and imported before the apply (see the
  deployment guide). Before, a refresh could terminate the only claim-ready host before its
  replacement passed the gate, and a scale-in did not wait for the drain.
- **Native execution hosts bound their restarts and report a persistent local failure (#1559).**
  `synapse-worker.service` now allows 4 starts in 30 minutes and `synapse-egress-broker.service` 5 in
  10 minutes. When either exhausts its start limit, or the sandbox conformance unit fails, the new
  `synapse-host-unhealthy@.service` sets the instance `Unhealthy` in its Auto Scaling group through
  IMDSv2 and `aws autoscaling set-instance-health`, when `bootstrap.env` sets
  `SYNAPSE_HOST_HEALTH_REPORT=asg` (the staging Terraform does, and grants
  `autoscaling:SetInstanceHealth` on the worker group only). The hook runs as the new
  `synapse-health` system user and acts only on a unit left `failed/failed` after its restarts ran
  out. A database or object store outage at startup no longer
  exits the worker at once: it claims nothing and retries with jitter for
  `SYNAPSE_WORKER_DB_WAIT_TIMEOUT` (default `10m`, the production floor), then exits with status 75,
  so restarts during a shared
  outage stay below every host's start limit and the hook never replaces a host whose last exit was
  75. Before, the worker exited at once on a database failure and restarted every 5 seconds without
  a limit, and nothing took a host whose worker could never start out of service. On Helm, the
  worker's startupProbe now tests a file the launch gate writes only after every check passed
  (`worker.startupProbe.launchReadyFile`, `SYNAPSE_WORKER_LAUNCH_READY_FILE`) instead of running the
  conformance suite a second time beside the worker, so a rollout waits for the gate. The probe
  budget defaults to 1200s and the chart refuses less than 1020s.
- **Execution workers pass a launch gate before their first claim (#1559).** A worker with the
  `execution` or `all` profile now checks the host after composition and before any claim loop
  starts: the systemd units in `SYNAPSE_WORKER_LAUNCH_UNITS` are active, the egress broker answers a
  probe, the full strict sandbox conformance suite reports exactly every check as passed, and every
  binary an enabled engine runs exists and matches its `SYNAPSE_TOOL_HASHES` pin. The gate takes
  those paths from the same settings the worker hands each engine (synapse-ast, syft and grype when
  selected, the mvn, gradle and npm resolvers when enabled, the CSPM helper), so Helm workers get
  the check too; `SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS` adds extra tools such as the recon binaries.
  The native package now pins every binary it ships at build time and merges those pins into
  `SYNAPSE_TOOL_HASHES`, and production with pins requires the conformance helper pinned. The
  broker now refuses every request, the probe included, until it has finished startup recovery, so
  a probe answer proves replay recovery completed. A failed check exits the worker with status 3
  before it claims anything. Production always enforces: `SYNAPSE_WORKER_LAUNCH_GATE=report` is a
  startup error there. Before, a Kubernetes worker started claiming while its sandbox startup probe
  was still running, and a native worker relied only on unit ordering. The `control` role skips the
  gate. The native package's `worker.env` declares the units and shipped tools. An upgrade keeps
  the existing `worker.env`, and a production worker under systemd with no declared units fails
  the gate, so merge the new launch gate lines from `worker.env.example` before upgrading a host.
- **`synapse-worker` drains in-flight jobs on SIGTERM within finite bounds (#1559).** The signal
  stops claims at once. A job in flight keeps its heartbeat and limits for up to
  `SYNAPSE_WORKER_DRAIN_TIMEOUT` (default `60s`) and completes normally if it finishes in time.
  When the drain deadline passes, the worker cancels the run, which kills the tool's process group,
  and releases the job through its fence without spending a delivery attempt. Before, SIGTERM
  cancelled the run at once and counted the interruption as a failed attempt, which could dead-letter
  a job on its last delivery. Lease loss still cancels the run at once. A cancelled run that does not
  stop within `SYNAPSE_WORKER_CLEANUP_TIMEOUT` (default `20s`) publishes nothing and stops the whole
  process: the other claim loops drain under the same bounds and the process exits with status 1.
  Queue transitions after a run end by the stop time plus D + C, and every shutdown step shares one
  deadline taken when the stop begins; a watchdog exits the process at that deadline. Once the drain
  starts, each claim's lease ends exactly at the shutdown deadline, so a run that outlives the cleanup
  bound keeps its claim until the process exits. The systemd unit sets `KillMode=mixed`, so SIGTERM
  reaches the worker alone instead of killing its tools before the drain. A recon run cut off by
  the drain is audited as `drain_expired` and left non-terminal for redelivery. The worker refuses to
  start unless the two bounds add up to less than 85s, the 90s stop timeout minus a 5s exit margin.
  The Helm chart now sets the worker's `terminationGracePeriodSeconds` to 90 (the Kubernetes default
  was 30s), and the Jenkins integration compose file sets `stop_grace_period: 90s`. The API's
  in-process workers keep cancelling a run at once on shutdown, with the same retry and attempt
  accounting as before.

- **`SYNAPSE_SINGLETON_OWNER` moves the API's global periodic work to the control worker (#1559).**
  The default `legacy` changes nothing. Under `control`, the leader of the `control` worker runs
  identity cleanup and recovery alert delivery, fleet audit reconciliation, the approval sweeper, the
  stale-scan and stale-run sweepers and the vulnerability scheduler, and the API keeps only its
  startup barriers and per-replica loops, such as the identity writer heartbeat. The API's own
  vulnerability scheduler and the `all`, `integrations`, `lifecycle` and `notifications` worker
  profiles refuse to start under `control`, which also requires PostgreSQL, leader election and a
  positive approval timeout, and the API logs an error while no control worker holds the lease. Response
  reconciliation moves to the control worker too (see below).

- **The control worker runs promotion and detection reconciliation under `SYNAPSE_SINGLETON_OWNER=control` (#1559).**
  The periodic `loop:promotion-reconcile` and `loop:detection-reconcile` move from every API replica
  to the leader of the `control` worker. The API still runs both startup barriers under either owner,
  and `legacy` changes nothing. Both binaries build the runners from shared composition packages, so a
  detection repaired in the worker is still correlated into incidents, risk-scored and alerted, and
  the legal hold still guards it. The worker reads the same judgment, fleet, correlation, tri-score
  and alert webhook settings as the API; set them identically on both. A deployment already on
  `control` must set them on the control worker before upgrading, since the API no longer runs these
  loops; the worker warns for each loop it does not compose. A new leader runs one repair
  pass at once instead of waiting a full interval. At most four engagements correlate at once per
  process, so a repair pass that touches many engagements cannot drain the connection pool that lease
  renewal shares. `loop:response-reconcile` moves the same way, and the API keeps its response startup
  barrier, which still stops the API when live execution is on and the run fails. Both binaries build
  the response service from `internal/composition/responsecompose`. With
  `SYNAPSE_RESPONSE_EXECUTION_ENABLED` on, the control worker signs replayed halts and re-dispatched
  attempts itself, so it needs the API's fleet transport and response timing settings,
  `SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE` and `SYNAPSE_FLEET_SIGNER_KEY`, and refuses to start
  without them; it needs no halt-writer DSN. A simulation worker reconciles only attempts its own
  executor journaled, so it never verifies, redispatches or reverts a live attempt; past an attempt's
  deadline it still terminalizes it from the journal, which needs no executor; a live worker
  reconciles every attempt, as a live API does. As a
  deliberate exception, an API with live execution on keeps its periodic response loop under
  `control`, because only it holds the live executor posture; the overlap is safe, as it was across API
  replicas. Publishing the executor posture so control owns the loop alone is a follow-up. Both
  binaries log the evidence attestation key id the response verifier trusts.

- **Worker singletons stop as a group within a bound (#1559).** A worker that leads its maintenance
  lease now supervises its singletons together. Losing the lease or shutting down cancels the whole
  group and waits for it within `SYNAPSE_LEADER_STOP_BOUND` (default `5s`); a group that does not stop
  in time exits the process. Leadership ends a poll, that bound and a 2s clock-skew allowance before
  the last renewal expires, so a hung renewal stops the group before another worker can take the
  lease while host clocks agree within 2s, and shutdown resigns the lease only after the group has
  stopped. A singleton that returns or panics is restarted alone with a backoff; after three failures
  in ten minutes the worker relinquishes the lease once, with a hold-off that grows on repeats, and a
  task that escalates again is quarantined, and retried every 30s, while the others keep running. A
  failed renewal is retried after a fifth of the renew interval, and `SYNAPSE_LEADER_RENEW` now
  defaults to `3s` (was `5s`) so two slow renewals in a row still fit. The worker refuses a bound
  that, with renew, one retry, poll and skew, does not fit inside the lease term.

- **`synapse-source-backfill` moves retained Project source to the object store (#1559).** It copies
  each analysis's head and base captures from the local volume, verifies every blob against the
  analysis record and again after the copy, and switches the analysis to the object backend under
  compare-and-set with a `project.source.relocate` audit entry. It is resumable, copies blobs
  concurrently, never deletes the local copy, keeps each copy on its analysis's retention clock, and
  streams one JSON line per analysis, with a reason for each one it leaves behind.

- **Project source can live in the object store (#1559).** `SYNAPSE_PROJECT_SOURCE_STORE=object` writes
  captured Project source to the object store under `project-source/`, from the API and from the
  worker, so a worker-run analysis keeps its source and its comparison base, and the API and the
  workers no longer need a shared volume for it. The default, `local`, keeps today's directory. Each
  analysis records the backend holding its source and is read back only from that one, so captures
  made before a switch stay readable; the API, Project deletion, retention and CSPM drift expectations
  cover both backends. Captures are written create-if-absent with the manifest last, under the same
  retention policy as the local store.
- **Benchmark core: oracle-isolation control and closure manifest revision 2 (#1640).** A third
  control suite keeps the observations fixed and swaps only the oracle's labels: the normalized
  observations stay byte-identical and every cell moves exactly as the swap implies. Through the CLI,
  the adapter step produces the same output with the oracle at its corpus path rewritten, unreadable
  or absent, a static guard keeps the observe path from naming, opening or embedding the oracle,
  `observe-scabench` refuses an `-oracle` flag, and `score` refuses a truth the manifest did not
  freeze. Revision 2 supersedes revision
  1 by digest, adds this suite and moves the scorer identity to version 2; a later revision may not
  drop a control suite without disclosing it.

- **Worker roles `control` and `execution` (#1559).** `SYNAPSE_WORKER_PROFILE=control` claims every
  data-only queue kind (integrations, assessment lifecycle, ownership routing, notifications,
  vulnerability intelligence) and runs the control singletons, including the agent session reconciler,
  the approval sweeper, both stale-work sweepers, the accuracy regression and SIEM export, under its own
  `-worker-control-maintenance` lease; stop the legacy worker profiles before starting it, since the
  two leases do not exclude each other. It starts without
  a sandbox or egress-grant credentials, as the other data-only profiles now also do, and the Helm
  chart renders every data-only profile without the grant token, the broker socket or the sandbox
  startup probe. `execution` claims only the kinds that run a tool, runs no singleton and campaigns for
  no lease. The two kind sets are disjoint and cover every kind a producer can enqueue (`internal/composition/workerroles`), and a role refuses to start
  when its handlers claim another role's kind or leave an enabled kind unclaimed. The background
  ownership inventory in `docs/guide/background-ownership.md` lists every consumer, singleton, replica
  loop and startup barrier with its owner today and its target owner; a drift test holds it to the
  code. A queued job whose kind no handler in the process serves is dead-lettered instead of completed.

- **Engine-neutral benchmark core (#1640).** `internal/usecase/benchcore` scores any engine an adapter
  describes through one scorer that never sees engine identity: a closure manifest freezes each
  profile's corpus, truth, scorer, matching policy, thresholds, minimum truth support and enrolled
  engines by digest; scorecards compute their own cells, run the two control suites (15 hand-derived
  known-outcome cases and an identity-invariance check) and bind to the manifest, receipt, truth and
  subject digests; closure needs a valid scorecard for every enrolled engine. `synapse-benchcore` runs
  the flow, and the SCA bridge reproduces the legacy reduction's counts for all four engines. Revision 1 of
  `docs/benchmarks/closure-manifest-v1.json` enters the SCA oracle with four enrolled engines, which
  grade `descriptive` because each unit kind has fewer than 30 labelled positives. See
  `docs/guide/benchmark-core.md`.

### Fixed

- **`make kind-smoke` reaches a ready API again (#1805).** `deploy/kind/values-kind.yaml` set
  `objectStore.useSSL: false`, which the chart schema pins to `true`, so `helm install` failed validation.
  The in-cluster S3 now serves TLS on 443 with a certificate from a throwaway CA, which the API trusts
  through `SSL_CERT_DIR`; the schema and its production posture are unchanged. The script now creates
  the `synapse-db-halt-writer` Secret and the `synapse_halt` role it names. With both fixed, the API still
  never listened: the chart's namespace-wide default-deny NetworkPolicy, which kindnet enforces, also
  covered the Postgres and S3 pods in the release namespace, so the API hung in its database connect
  until the liveness probe restarted it. Postgres and S3 now run in the `synapse-deps` namespace, as
  external dependencies do in production, and the smoke probe calls the API from there. `KIND_CLUSTER`
  and the new `KIND_IMAGE_TAG` select the cluster and the image tag. The Helm render test now renders
  the kind overlay and refuses `useSSL: false` on it.
- **The Compose stacks create the halt-writer role the API requires (#1805).** `synapse-api` opens a pool
  as the response halt writer whenever `SYNAPSE_DB_DSN` is set, but neither Compose file created that role
  and the full profile set no `SYNAPSE_DB_HALT_WRITER_DSN`, so it exited with
  `halt-writer database connect failed`. The native `make dev` setup in README and the quickstart failed the
  same way. `postgres-init` now creates `synapse_halt` in both stacks. The full profile requires
  `DB_HALT_PASSWORD` and `SYNAPSE_DB_HALT_WRITER_DSN` in its env file: add both lines to an existing
  `deploy/.env.local` and rerun `postgres-init`. The dev stack defaults the password to `synapse-halt`.
  `docs/guide/configuration.md` no longer says the DSN is needed only with live response execution.
- **The backup and restore wrappers use the AWS CLI instead of the archived MinIO client (#1805).**
  `deploy/operations/recovery/backup.sh` and `restore.sh` called `mc mirror`, and `mc` is archived upstream.
  They now copy objects with `aws s3 sync` (AWS CLI v2) and never pass `--delete`, check that a restore
  target is empty with `aws s3api list-objects-v2`, and take `--object-source` and `--object-target` as
  `s3://bucket[/prefix]` URIs instead of `mc` aliases. Credentials and a non-AWS endpoint
  (`AWS_ENDPOINT_URL_S3`) come from the environment. The wrappers were also committed without the
  executable bit, so the runbook's `deploy/operations/recovery/backup.sh` failed with `Permission denied`.
  `go test ./deploy/` now runs their checks and asserts the mode.

- **BREAKING CHANGE: the kill switch works on a Helm install without live response, and the migration
  role needs ADMIN OPTION on the halt-writer role in every posture (#1805).** `synapse-api` always
  opens the halt-writer pool, and with `fleet.enabled` the kill switch (`POST /api/v1/redteam/halt`)
  writes response halt fences through it with `responseExecution.enabled=false` too. The migration Job
  received `SYNAPSE_DB_HALT_WRITER_DSN`, and so granted that role, only with live response on. With it
  off, every halt answered 500 with `halted: false`, and the API logged
  `permission denied for table response_halt_fences`, after cancelling the work orders. The Job now always
  receives the halt-writer DSN, `synapse-migrate` checks the three database users apart whenever it is
  given one, and `GrantRuntimePrivileges` refuses a halt-writer user equal to the runtime or migration
  user, which used to revoke the runtime role's table privileges. Upgrade note: the migration role now
  needs `GRANT <halt_writer_role> TO <migration_role> WITH ADMIN OPTION` in every posture, not only with
  live response; without it the Job applies the schema and then exits naming that grant.
- **`synapse-cli doctor` reads the lockfiles under build output that the scan reads.** `doctor` skipped
  `dist`, `build`, `target`, `coverage`, `.next`, `.gradle` and `__pycache__`, but the owned SBOM producer
  reads lockfiles there. A `dist/bun.lockb` marked the scan incomplete while `doctor` said SCA was ready, and
  a `build/package-lock.json` beside a lockfile-less root `package.json` was read by the scan while `doctor`
  asked for a lockfile. `doctor` now searches those directories for dependency markers, after the rest of
  the tree, so a large one cannot use up the traversal limit before the source tree is read. Render inputs
  and source languages are still counted only outside them. A build output tree past the limit now makes
  `doctor` report the inventory as truncated.
- **A worker crash loop near a manual restart now marks the host unhealthy (#1559).** The health hook
  required `NRestarts` to reach `StartLimitBurst`, but the start limit also counts the boot start and
  manual starts. On AL2023 (systemd 252) a launch-gate loop that began after `systemctl restart` hit
  the limit with `NRestarts=3` of 4, and the host stayed in service with a failed worker. The hook now
  requires at least one automatic restart together with the existing `failed/failed` state and 1s
  exit-to-inactive gap; status 75 still never marks a host.
  the tree, so a large one cannot use up the traversal limit before the source tree is read. Source
  languages are still counted only outside them. A build output tree past the limit now makes `doctor`
  report the inventory as truncated. An unreadable directory under build output now makes `doctor` fail,
  as one in the source tree already did; a scan of the same tree completes with partial engine coverage.
- **`synapse-cli doctor` looks for render inputs where the misconfig scanner reads them, and SCA readiness
  says when the inventory was truncated.**
  - Doctor counted a Helm chart or kustomization under `.venv`, `venv` or `bin`, which the scanner skips, so
    a virtualenv shipping a `kustomization.yaml` made it ask for kustomize. It also never looked in
    `coverage` or `.next`, which the scanner reads. It now uses the scanner's own skip list
    (`misconfig.SkipDir`). Misconfig readiness turns partial only when truncation stopped the walk before a
    directory the scanner reads.
  - The misconfig scanner rendered a kustomization in any directory, including the ones its raw scan skips
    (`node_modules`, `vendor`, `.git`, `.venv`, `dist` and the rest of that list). It now skips them for
    rendering too, so it renders the kustomizations the raw scan would read, and doctor's count matches
    what the scan renders.
  - SCA readiness ignored truncation: a source tree cut off after its first lockfile reported full, and one
    cut off before any manifest reported unavailable. Truncation in the source tree now makes SCA partial.
    Truncation inside build output only is noted in the reason, so a large `target/` or `.next/` does not
    make every such project partial; doctor can then report full while a manifest in the unsearched build
    output has a gap the scan reports.
- **SAST stops walking a huge tree and reports the scan as partial (#59).** The SAST walk capped
  retained source at 100,000 files but kept visiting every entry after that, so a Rust `target/`
  tree with millions of entries scanned as the root was walked to the end. The walk now stops after
  1,000,000 entries, the same cap the misconfig scanner uses. A capped scan reports SAST coverage
  as partial with a warning that names the cap and states that the unscanned-file count is a lower
  bound, so it never reads as a clean result.
- **A pending detection that keeps failing no longer holds back the rest of its tenant (#1559).**
  Reconciling pending detections stopped at the first detection that returned an error, and the
  store lists them in the same order on every pass. A detection whose telemetry could not be read, or
  whose signing key no longer resolved, kept every later pending detection in the tenant from
  completing, and the detections completed before it in that pass were never correlated. The pass
  now reconciles every detection it can and correlates what it completed. It returns the first failure,
  unchanged when it is the only one, with a count of the others, and still stops at once when
  cancelled.
- **A directory name above the scan root no longer exempts findings from the gate (#59).** Scope
  classification read every segment of the absolute manifest path, so a project checked out at
  `/home/runner/work/demo/app` or `/builds/team/test/app` had every dependency classified as example
  or test scope, and `synapse-cli scan --fail-on high` exited 0 on high findings. Scope now comes
  from the path below the scan root only, for SCA components on the CLI and the server workspace
  path alike; a `demo/` or `test/` directory inside the project still classifies as before. SAST
  and misconfig scans also no longer skip the whole tree when the scan root itself is named
  `vendor`, `build`, `dist` or `target`.
- **A vulnerability is routed to the owners of every file the owned producer reads (#59).** Ownership
  routing accepted a component's location only from a fixed list of manifest names. That list left out
  `bun.lock`, `pubspec.lock`, `Package.resolved`, `mix.lock`, `renv.lock`, `conan.lock`,
  `conanfile.txt`, `environment.yml`, `environment.yaml`, `libs.versions.toml`, `Manifest.toml`,
  `project.assets.json`, GitHub Actions workflows and `action.yml`, so a vulnerability in a component
  read from one of them carried no ownership path. All of them count now, and a test fails when the
  owned producer gains a manifest file name the list does not accept. The opt-in Syft path also
  ranks `bun.lock` and `deno.lock` like the other hoisted JavaScript lockfiles when it chooses a
  component's location.
- **A cached SBOM reports the directory that was scanned (#59).** The SBOM cache is keyed by
  content, so scanning the same tree at another path reused the entry together with the first
  directory's `TargetRef` and manifest locations. Cached paths are now stored relative to the
  scan root and rebased onto the current one on load, and entries written by earlier builds are
  ignored.
- **A canceled walk of an S3-compatible object store makes no more callbacks (#1559).** The listing
  goroutine could already hold the next object when the walk's context was canceled, so the callback
  ran once or twice more: 90 of 200 runs against an S3 gateway. The walk now checks the context
  before each callback. A contract test now runs the same order, prefix, cursor, error and
  cancellation cases against the filesystem store, and against an S3-compatible server when
  `SYNAPSE_TEST_MINIO_ENDPOINT` is set.
- **Terraform module calls into the repository root were never bound (#59).** An example calling
  the root module with `source = "../.."` resolved to a key the root module is not stored under, so
  the root module was scanned at its own defaults only. The call now binds like any other, and a
  module whose callers disagree on an input is also evaluated once per call site, with the findings
  unioned and the merged value still reported as unresolved. A caller whose `count` is 0 or whose
  `for_each` is empty is skipped, and the root keeps a pass at its own defaults, because a module
  repository's root is also applied directly. Modules below the pinned one take their inputs from
  callers inside the pass. Callers with identical inputs share one pass, the passes are bounded by
  the work they do and run cheapest first, and every site past the bound is named in the coverage
  gap.
- **A resource's `for_each` instances were never evaluated (#59).** An attribute reading
  `each.value` stayed unknown, so a rule map entry with `cidr_ipv4 = "0.0.0.0/0"` never reached the
  open-network rules. A resource or data block whose `for_each` resolves to a known map or set is now
  evaluated per instance, with the resource's own direction, and `each` stays unknown everywhere else.
  Declared variable types are applied before evaluation, and `toset` and `tomap` are available, so a
  `set(string)` variable or `toset(var.names)` iterates.
- **`terraform-ebs-unencrypted` ignored `aws_ebs_encryption_by_default` (#59).** A module's volumes
  are no longer reported when every root that may instantiate it certainly enables default EBS
  encryption, under the base resolution and every variable-file scenario.
- **`terraform-eks-public-endpoint` skipped a `vpc_config` that leaves `endpoint_public_access` unset
  (#59),** which the provider defaults to `true`.
- **`terraform-imdsv2-not-required` reported instances with the metadata service disabled (#59).**
  `http_endpoint = "disabled"` now satisfies it, and a `http_tokens` or `http_endpoint` value that
  did not resolve, such as a dynamic block reading an iterator, is not judged.
- **The Grype opt-in example in `Dockerfile.cli` and the Helm chart README named a source that does not
  exist.** `SYNAPSE_DETECTION_SOURCES=owned,grype` stops a scan at startup with "unknown
  SYNAPSE_DETECTION_SOURCES entry \"owned\"". Both now give `osv,grype,advisory-store`, and a docs test runs
  every documented value through the resolver the binaries use.

- **A rollback to the legacy singleton owner waits for the control leader (#1559).** Under
  `SYNAPSE_SINGLETON_OWNER=legacy`, a worker that runs singletons and the API's legacy periodic loops and
  elector now start only once no pod holds `<resource>-worker-control-owner`, as a control worker already
  waits for the legacy leases. Before, a rolling change from `control` to `legacy` ran the moved
  singletons under both owners while the control leader still ran. The API keeps serving and runs its
  startup barriers during the wait.

- **The singleton owner waits no longer open in a standby's takeover gap, and keep watching (#1559).**
  The waits of the worker and the API opened on the first check that found the other owner's lease free
  and then stopped watching. With two control replicas, a check that landed in the gap of up to one
  `SYNAPSE_LEADER_RENEW` between a leader resigning and its standby taking over let the legacy and
  control owners run their singletons side by side; legacy replicas handing over did the same to a
  waiting control worker. A wait now opens only after two consecutive checks find every lease free.
  The checks run once per lease term, raised above the takeover gap (2s clock skew plus three
  `SYNAPSE_LEADER_RENEW`) when the renew interval is long, so a legacy owner with no control worker now
  starts its singletons one term after startup. The wait keeps checking while the singletons run. When
  the other owner's lease is held again, or cannot be read on two checks in a row, the worker stops its
  singleton group within `SYNAPSE_LEADER_STOP_BOUND` before it resigns its lease, the API cancels its
  legacy loops and its elector, and each logs the yield once and waits again; a worker without election
  or an API whose cancelled work outlives that bound exits. The checks add no query on the request path:
  one lease read per lease per check, bounded by the interval and shared by every gated loop.

- **A Bun project's scan says what it read.**
  - **`bun.lock` now counts as a committed lockfile** for completeness and for `synapse-cli doctor`. Before, a
    fully locked Bun project fell into one of two wrong messages. Without the npm resolver it read "Only 1 of
    1 components have pinned versions; some dependencies are unresolved". With the resolver it was told its
    versions were resolved at scan time and to commit a lockfile. `doctor` also asked for a lockfile.
  - **The npm resolver no longer runs beside `bun.lock`.** Resolving `package.json` there added npm's newest
    match for each range next to the version Bun installed. A `^4.17.20` range put both lodash 4.17.20 and
    4.18.1 in the inventory, and only the first was installed.
  - **A `bun.lockb` that no `bun.lock` covers reports `bun` as unresolved.** That is Bun's binary lockfile,
    which nothing but Bun can read. A `bun.lock` covers it from the same directory, or from the root of a
    workspace whose `workspaces` globs list its directory. The warning and `doctor` name it and give the fix,
    `bun install --save-text-lockfile`, or deleting a leftover `bun.lockb` in a workspace member. When the
    npm resolver supplied the versions, the warning also says they were resolved at scan time. Before, the
    scan never mentioned the file, and was confident on the versions npm resolved instead.
  - **Lockfiles under `node_modules`, `vendor` and `.git` no longer count for completeness.** The owned
    producer never reads them. A `yarn.lock` or `bun.lock` inside an installed package made a project with
    no lockfile report a confident result with 0 components, and a `bun.lockb` there marked a locked
    project incomplete. A `package.json` there no longer marks that package as a first-party module.

- **OIDC sign-in no longer fails with "unknown key refresh is cooling down" for a key just fetched.**
  A login whose ID token named a new signing key could miss the key cache just before another login's
  refresh stored that key, then find the refresh cooldown running and be refused. The key set now
  checks its cache again before reporting the cooldown; it still verifies only against fetched keys.

- **Concurrent API startups no longer fail the bootstrap administrator seed.** The seed inserted
  with `ON CONFLICT (id) DO NOTHING`, which does not arbitrate the `api_key_hash` unique index, so
  two replicas seeding the same administrator at once could fail with `23505` on
  `idx_users_api_key_hash`. The seed now takes a per-user transaction lock first.

- **Concurrent migrators no longer deadlock on a concurrent index build.** A process waiting for the
  migration lock blocked inside `pg_advisory_lock`, a running statement with a snapshot, while the lock
  holder ran a migration such as `CREATE INDEX CONCURRENTLY` that waits for every older snapshot to end;
  PostgreSQL reported a deadlock and the waiting process failed to start. Waiters now poll the lock and
  hold no statement between polls.

- **A late approval decision can no longer approve an expired action.** The fail-closed approval
  timeout was enforced only by the periodic sweeper, so a human who decided after the window but
  before the next sweep could still approve the action. A decision now checks the window first: an
  expired action is denied on timeout, its session is re-driven, and the decision is refused with a
  conflict. A proposal without a time starts its window when it is requested.

- **Cloud posture drift reads the Terraform of the engagement's linked Project.** IaC-to-live drift
  looked up the Project through the hidden analysis-context field, which a visible engagement never
  carries since the Assessment Project link moved to its own column, so no run produced a
  `cloud-iac-live-drift` finding. Drift now follows the engagement's Assessment Project.

- **A recon or CSPM delivery that lost its claim no longer overwrites the run (#1559).** A worker paused
  past its lease could, on resuming, mark failed, cancelled, requeued or succeeded a run another
  worker had reclaimed and was executing; a review reproduced each case. Queued recon and CSPM runs now
  write through `internal/usecase/jobcompletion`: running and requeued states only while the claim is
  current (`VerifyClaim`), the terminal state together with the queue acknowledgement. A delivery that
  lost its claim writes nothing and the worker abandons it. A delivery that cannot take the run lock,
  or loses the run lease, releases the job for redelivery instead of acknowledging it with the run
  unfinished. A finished recon run can no longer be moved by a late write, and a CSPM delivery that is
  stopped no longer records the run cancelled.

- **A queued scan commits its outcome and its queue acknowledgement together (#1559).** The worker
  wrote the Project analysis, then the scan's terminal record, then acknowledged the queue job, each in
  its own transaction, so a worker that lost its lease mid-way could still publish, and a crash between
  the writes left them disagreeing. The scan now acknowledges the job (`CompleteLeased`: claimed at its
  fence, lease unexpired by the database clock), publishes the analysis and records its terminal state in
  one tenant transaction. A lost claim writes nothing and the worker does not acknowledge the job, so it
  is redelivered. A failed publication rolls back and the scan is committed as failed in a second
  transaction with its own deadline. An unknown commit outcome is settled by reading the scan job back.
  Retention pruning and PR decoration run after the commit, never inside it, and the worker stops
  heartbeating while the commit holds the job's row. Recording reads only the hotspots the analysis
  touches instead of paging the Project's whole hotspot history, and locks them in key order.

- **A Project scan run by the worker publishes its analysis (#1559).** The API is dispatch-only in
  production, so every Project scan runs on the worker, and the worker had no Project analysis
  recorder: the scan reported success and the Project never received the analysis. The worker now
  configures the recorder and the code-quality engine through the same functions as the API
  (`internal/composition/projectcompose`, `scacompose.CodeQuality`), so the analysis carries the same
  issues, hotspots, quality gate, profiles and code-quality data. A process with no recorder now fails a
  Project scan before running it instead of reporting success. Captured source and the comparison
  source need storage the API can read and arrive with object storage; until then a worker analysis
  records source as not retained, and its PR decoration has no inline annotations and no new-code
  coverage.

- **Two assessment-cycle closes may reuse one `Idempotency-Key` (#1733).** The closure and reopen
  commits recorded the client's key unchanged as the audit entry's idempotency key, and the audit log
  deduplicates on tenant, action and key, so a second actor or a second cycle reusing a key failed with
  a conflict on the audit write and the commit rolled back. The recorded key is now a hash over the
  cycle, the actor, the cycle version and the client key, so none of them can collide with another, and
  a close after a reopen of the same cycle gets its own key. A retry of the same commit still records
  one entry.

- **An engagement bundle whose evidence is tied to a finding can be imported (#1722).** An import gives
  every finding a new id and pointed each evidence link at it, but a link's hash binds the finding id it
  was sealed with, so every such bundle was refused as a tampered chain. The import now keeps the sealed
  finding id on the link's import marker (`evidence_imports.sealed_finding_id`, migration 0283), the
  hash is computed over that id, and the evidence row's `finding_id` names the finding on this instance.
  A link sealed on this instance has no marker and keeps binding its `finding_id`. A link whose finding
  is absent from the bundle lands unlinked and still verifies. A bundle that carries such a link is
  exported as `synapse.engagement-bundle/v3`; import accepts v1, v2 and v3, and refuses a label older
  than its links need. The marker table is append-only now. **Rollout:** a v0.4.0 binary reading an
  engagement that this release imported reports its chain as not intact until it is replaced; that
  direction fails closed.

- **An engagement import commits as one transaction.** On Postgres the evidence chain is append-only,
  so an import that failed after writing evidence could not delete the engagement again, and a failed
  audit append left an engagement without its `engagement.imported` record. The engagement, findings,
  comments, evidence and audit entry now commit together or not at all.

### Changed

- **The dev and kind object store runs versitygw instead of MinIO (#1799).** The `minio/minio` and
  `minio/mc` images were archived upstream and no longer pull, so `make docker-up`, the full Compose
  profile and `make kind-smoke` could not start an object store. All three now run
  `versity/versitygw:v1.11.0` (Apache-2.0) with its POSIX backend and bucket versioning, pinned by
  digest, as the service `s3` on port 9000. The `minio-init` container and the `minio-mkbucket` Job
  are gone because the API creates its evidence bucket on startup. The S3 console on port 9001 is
  gone too. The dev credentials stay `synapse`/`synapse-secret`, and the kind profile now uses them as
  well. Synapse still uses the minio-go client, so production S3 configuration is unchanged. The old
  `miniodata` volume is not mounted any more; remove it and the orphaned `minio` container by hand.

- **The project source retention sweep streams a filesystem object store too (#1559).** The filesystem
  store had no streaming walk, so the sweep fell back to listing every captured object into memory and
  sorting it on each pass, and a sweep resuming from its cursor listed the objects it had already settled
  as well. The store now walks one directory at a time in the key order S3 lists. It skips the subtrees
  before the cursor and the ones outside the prefix, and passes over a directory removed while it walks.
  On 50,000 objects in 200 directories it allocates half as much as the listing did. A sweep resuming
  near the end reads only what is left.

- **The legacy alert webhook removal moves to 0.6.0 (#1347).** 0.4.0 shipped with
  `SYNAPSE_ALERT_WEBHOOK_*` still working while the startup warning, the console and the docs said 0.4.0
  removed it. The warning, the Settings > Alerting notice, the OpenAPI description and the guides now name
  0.6.0. Move incident alerts to an `incident.created` notification rule before then. A docs test fails
  when the stated release is not after the newest release in this changelog.
- **The GitHub Action installs Grype only when a scan selects it (#59).** `install-grype` now defaults
  to `auto`, which installs Grype and sets `SYNAPSE_GRYPE_BIN` only when `SYNAPSE_DETECTION_SOURCES` in
  the job or workflow environment lists `grype`. The default sources do not, so a default scan no longer
  runs a `curl | sh` installer for a scanner it never calls. `true` and `false` force either way, and any
  other value fails the job instead of skipping a source the scan asked for.

- **BREAKING CHANGE: the native worker package defaults to the execution role, and the staging
  Terraform chooses the host role (#1559).** `worker.env` now ships `SYNAPSE_WORKER_PROFILE=execution` and
  `SYNAPSE_SINGLETON_OWNER=control` instead of `all`. A new install claims only tool-running kinds and
  needs a control worker for data-only jobs and singletons. On upgrade, rpm and dpkg replace a
  `worker.env` the operator never edited, so such a host also moves to `execution`; an edited file is
  kept. `SYNAPSE_WORKER_PROFILE` in `bootstrap.env` now overrides it at every boot: the runtime
  renderer writes the role with its owner (`execution` with `control`, `all` with `legacy`) into
  `runtime.env`, which systemd reads after `worker.env`, and refuses any other value. The staging
  stack adds `worker_profile` (default `execution`, validated to `execution` or `all`) and writes it to
  `bootstrap.env` from the launch template user data. A staging stack without a control worker must set
  `worker_profile = "all"` before it applies or upgrades the package. The migration steps are in
  [deployment](docs/guide/deployment.md#control-image-and-role-cutover).
- **BREAKING CHANGE: only the Helm migration Job receives the owner DSN, and the chart's role
  boundaries are stricter (#1559).** `SYNAPSE_DB_MIGRATION_DSN` is no longer set on the API or worker
  pods. With `responseExecution.enabled`, deploy this chart with the API image of the same release: an
  older API compared the owner and runtime users from that variable and refuses to start without it;
  this API compares the runtime and halt-writer users when it holds no owner DSN. The migration Job's
  environment is now only the runtime and owner DSNs, the halt-writer DSN when live response is on
  (so the Job now grants the halt writer its privileges), and the new `migration.extraEnv`; move any
  setting the Job read from the chart-wide `extraEnv` there; the render now fails when `extraEnv`
  names `SYNAPSE_DB_MIGRATION_DSN`. NetworkPolicies split per role: ingress from the ingress
  controller reaches only the API and web pods, and from the second release on the Job may reach only
  DNS and PostgreSQL. `allowInternetEgress` no longer applies to a data-only worker; list its provider
  CIDRs in the new `networkPolicy.controlWorkerEgress`. A data-only worker (`control`, `integrations`, `lifecycle`, `notifications`) inherits
  `api.nodeSelector` and `api.tolerations` when its own are empty, must sit in the API's governed
  region or the render fails, and gets a startupProbe that needs a worker of this release.
- **The import-marker backfill runs again (#1734).** Migration 0284 repeats the 0280 backfill, so
  engagements that a v0.3.0 binary imported after 0280 had run get their evidence links marked as
  imported. The block is idempotent; engagements 0280 already marked gain nothing. Deploy this release
  only after no v0.3.0 binary serves traffic.

### Security

- **The runtime role check refuses a member of a table owner.** `CheckRLSRuntimeRole` refused a
  superuser, a `BYPASSRLS` role, a table owner and a role with DDL authority, but accepted a role
  granted the owner's role `WITH INHERIT FALSE`: it holds none of the owner's privileges directly, yet
  it can `SET ROLE` to the owner and turn forced row-level security off. The check now refuses any
  direct or indirect member of an RLS table's owner.

## [0.4.0] - 2026-11-27

### Changed

- **Audit and evidence writers use hash scheme 2 (#1703).** v0.3.0 taught every reader the framed
  encoding and kept writing scheme 1. New audit rows and evidence links are now hashed under scheme 2,
  where every field is length-prefixed, so one hash names one record. A binary older than v0.3.0
  recomputes every row as scheme 1 and reads a scheme 2 row as tampered, so a rolling deploy has to
  pass through v0.3.0; a quiesced upgrade (`docs/guide/backup-restore-upgrade.md`) can skip it. Migration
  0279 drops the `hash_scheme` default on `audit_log` and `evidence`, so an insert that omits the
  column fails instead of being stamped scheme 1. An engagement bundle that carries a scheme 2 link is
  exported as `synapse.engagement-bundle/v2`, which importers older than this release refuse by
  version; a bundle of scheme 1 links stays v1, and import accepts both.

### Security

- **Users are isolated by the database (#1697).** Migration 0282 enables forced row-level security on
  `users`, keyed on `ownership_tenant_id`, so a default-tenant user stored with `tenant_id ''` is read
  under `default` and no backfill is needed. The authentication lookup (0278), the identity projection
  writer and the identity backfill's API-key uniqueness count run as owner functions and reach every
  tenant through a policy that admits only the table's owner; the runtime role never owns an RLS table.
  The count moves into `synapse_users_api_key_hash_counts`, which `synapse-migrate` and `synapse-api`
  grant to the runtime role after migrating. The migration stops if those functions are not owned by
  the owner of `users`. **Rollout:** run v0.3.0 or later while 0282 applies, and run
  `synapse-identity-backfill` from this release: the v0.3.0 backfill counts API-key holders in one
  tenant only under the new policy.

- **The engagement secret vault is isolated by the database (#1687).** Migration 0281 enables forced
  row-level security on `credentials` and makes `tenant_id` NOT NULL, the contract half of 0277. A
  secret whose engagement was deleted before 0277 could not be attributed to a tenant and could not be
  resolved by any engagement; the migration deletes those rows. It stops instead if a row without a
  tenant still has its engagement. **Rollout:** run v0.3.0 or later while 0281 applies; v0.3.0 reads
  and writes the vault only inside a bound tenant, while v0.2.4 reads it unscoped and would resolve no
  secret until it is replaced.

- **An imported evidence link no longer authorizes an artifact read.** Artifact blobs are
  content-addressed in one store shared by every tenant, and an engagement could read any blob its
  chain referenced, including through links that arrived in an imported bundle. Only a link sealed on
  this instance authorizes a read now. Migration 0280 adds `evidence_imports` and marks the links of
  engagements imported earlier from their `engagement.imported` audit records; an artifact reached only
  through an imported link returns not found and is left out of report and document exhibits. The
  backfill runs once, so block `POST /api/v1/engagements/import` until no v0.3.0 binary serves traffic:
  an import a v0.3.0 binary handles after the migration is not marked. Imports recorded only on the
  legacy global audit chain (before migration 0086) are not visible to the backfill;
  `docs/guide/backup-restore-upgrade.md` gives the maintenance query that marks them.

### Fixed

- **An advisory that aliases several CVEs is reported under its own id (#1665).** Every detection
  source reported a GHSA under its first CVE alias. A follow-up advisory lists the CVE it supersedes
  first, so `path-to-regexp` 0.1.12 showed as CVE-2024-45296 for GHSA-37ch-88jc-xwx2, whose fix is
  0.1.13 under CVE-2026-4867, and the finding read like a false positive against the older CVE's
  range. An advisory with exactly one CVE alias is still reported under that CVE. One with several,
  such as pillow's GHSA-j7hp-h8jx-5ppr (CVE-2023-4863 and its rejected duplicate CVE-2023-5129), keeps
  its GHSA id. Such a finding gets a new dedup key, so the next scan reports it as a new finding and
  the one stored under the CVE key stops being detected; a status set on the old finding by hand does
  not carry over. KEV and EPSS take the strongest signal across every CVE alias, so pillow keeps its
  KEV flag. In-repo and control-plane VEX statements and both `.synapseignore` formats match an alias
  only when the advisory's ids name at most one CVE: a true `fixed` statement for CVE-2024-45296 must
  not exempt GHSA-37ch-88jc-xwx2, which 0.1.12 still has under CVE-2026-4867. A rule that named one CVE
  of a multi-CVE advisory, such as `CVE-2023-4863` for pillow, no longer applies and has to name the
  advisory id the report shows. Alias matching follows the source's own record and never the
  transitive alias closure. `CorrelationVersion` is 8.

- **An audit entry with invalid UTF-8 now verifies (#1723).** The Postgres and file audit writers hashed
  metadata as given and stored its JSON encoding, which replaces an invalid byte with U+FFFD, so the
  stored row never recomputed to its hash and read as tampered; an idempotent retry of the same entry
  also failed as a conflict. A NUL, which Postgres refuses in text and jsonb, failed the write and left
  the action unaudited. Both writers now replace invalid UTF-8 and NUL in the actor, action, target and
  metadata with U+FFFD before comparing, hashing and storing. Metadata whose keys collide once
  normalized is refused. Rows written before this change keep failing verification.

- **An engagement import that cannot be audited is rolled back.** The imported engagement, findings and
  evidence stayed when the `engagement.imported` audit record failed to write; the import now deletes
  them, as it already did when materializing failed.

- **Ownership notifications name the assignee in the default tenant (#1724).** The before and after
  assignee names were resolved with `users.tenant_id`, which is `''` for default-tenant users while
  ownership decisions carry `'default'`, so both names came back empty. They now resolve through
  `users.ownership_tenant_id`, as every other ownership join does.

## [0.3.0] - 2026-11-27

### Fixed

- **Audit and evidence chains now record the encoding each hash was made with, ahead of an
  unambiguous one (#1703).** The hash preimage terminated each field with a separator but neither
  escaped nor length-prefixed it, so two different records could share a hash: audit metadata
  `{"a=b": "c"}` and `{"a": "b=c"}` both wrote `a=b=c`. Both tables refuse UPDATE and DELETE, so no
  stored row could be swapped, but a sealed hash did not name one attribution. Migrations 0273 and 0274
  add a validated `hash_scheme` column to `audit_log` and `evidence`, and every reader (the audit and
  evidence verifiers, restore verification, the SIEM export, JSONL audit files and transfer bundles)
  recomputes each row under its own scheme. Scheme 2 prefixes a domain tag and writes every field as its
  length and its bytes. This release still writes scheme 1: a binary from before the column reads every
  row as scheme 1, so a scheme 2 row written during a rolling deploy or after a rollback would read to it
  as tampered. Writers move to scheme 2 in the next release. The column is separate from
  `audit_log.hash_version`, which names the chain topology. A link whose scheme no reader knows now
  fails verification even when its stored hash is empty.

- **`VerifyGlobal` can no longer report a filtered read as an intact audit chain (#1703).** It set
  `app.audit_global_read`, which no policy consults, so its visibility depended entirely on the
  connecting role. A role that cannot bypass row-level security read zero rows, and zero rows verified
  as `intact: true`. It now turns `row_security` off for its transaction, which makes Postgres raise an
  error rather than apply a policy, so the verification either sees every row or refuses. Restore
  evidence enumeration does the same. `synapse-verify-restore` now requires a `BYPASSRLS` role or a
  superuser and refuses the database owner at startup, because both tables force their policies on
  the owner.

- **A tenant can no longer make the server read its own disk or probe its private network (#1701).**
  The engagement scope is enforced before execution, but the tenant writes it, so the gate could not
  protect the host from the tenants it serves. A scope of `/srv`, `/home` or `/opt` was accepted, a local
  target was read in the API process, and a git origin at an RFC 1918 address let a tenant map the
  operator's network from `git clone`'s errors. A project could also be created with an `archive` source
  naming any readable file on the host, including another tenant's stored upload. The operator now sets
  the floor: `SYNAPSE_LOCAL_SCAN_ROOTS` lists the directories a local target, a local image archive, a
  local scope entry or a local project source may sit under, judged after resolving symlinks, and
  `SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS` admits private-address git and registry origins, including
  IPv4 addresses carried in NAT64 and 6to4. The acquirer enforces both at execution. Scan submission
  answers `400`, and a scope write or bundle import that adds a local entry outside the roots is refused
  with the same reason. Archive project sources are created only by upload, and an analysis acquires
  only the project's own upload. A root that overlaps a server data directory is refused at startup.

  **Rollout:** both defaults refuse. A deployment that scans local directories must set
  `SYNAPSE_LOCAL_SCAN_ROOTS`, and one that clones from an internal Git server or pulls from an internal
  registry must set `SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS=true`, before upgrading. Existing
  engagements whose scope names a local path outside the roots keep that entry, stay editable, and
  their re-tests may copy it; a scan of that path is refused at execution. A project whose archive
  binding names another project's upload must be uploaded again. `synapse-cli` is unchanged.

- **`scan_runs` is isolated by the database (#1697).** Measured with a role that cannot bypass RLS and
  tenant A bound, `scan_runs` returned tenant B's runs too: its isolation rested on every query
  remembering its predicate. Migrations 0275 and 0276 complete the contract 0144 deferred: `tenant_id` is
  `NOT NULL`, a composite key ties each new run to its engagement's tenant, and forced row-level security
  refuses the cross-tenant read and write. The not-null check is validated without blocking scan writes,
  and neither migration locks `engagements`. **Rollout:** run v0.2.4 or later while it applies. Every
  `scan_runs` statement in v0.2.4 binds its tenant and names `tenant_id`; an older binary does not.

- **The engagement secret vault reads and writes only inside the caller's tenant (#1687).** Migration
  0277 gives every `credentials` row the tenant of its engagement; a trigger fills it for a writer that
  does not name it and refuses one that names another tenant, so a caller in one tenant can no longer
  overwrite another tenant's secret through the `(engagement_id, name)` upsert. The vault binds the
  caller's tenant, filters by it, and refuses a context without one. Forced row-level security on the
  table follows in the next release, once no deployed binary reads it unscoped.

- **The API-key lookup no longer needs an unscoped read of `users` (#1697).** It was the one `users`
  query that could not bind a tenant. Migration 0278 moves it behind a function that runs as the table
  owner, and the bootstrap and the unbound user read now bind their tenant. Forced row-level security on
  `users` follows in the next release.

- **Agent signing-key routes now answer not-found for another tenant's agent (#1702).** `GET
  /api/v1/agents/{id}/keys` took the agent id from the path and no engagement to resolve a tenant from,
  so a foreign agent id read as an agent with no keys: an empty `200` decided by the store's tenant
  partition rather than by the route. The key registry now resolves the agent inside the caller's tenant
  first, for listing and for revoking, and answers `404` when it is not there. Revoke was already refused
  by the store's partition; it now has its own check as well. The hostile harness found the listing case
  once it could address these routes.

- **A failed vulnerability feed request no longer discloses the feed URL or the address it resolved to
  (#1699).** A transport error from an upstream feed was stored verbatim as a sync-run error sample and
  served unchanged. Go's `*url.Error` quotes the whole request URL, and a feed endpoint is operator
  configuration that may carry an API key in its query string, so a sample read
  `Get "https://feeds.internal.corp/v1?apikey=...": dial tcp 10.20.0.11:443: i/o timeout`. Those samples
  sit on a table with no row-level security and are served on a `PermView` route, so a read-only account
  in any tenant read the credential, the internal hostname and the private address. A transport failure
  is now reduced to a cause class, `timeout`, `canceled`, `connection closed` or `network error`, the way
  the KEV catalogue already reports one, and `AddErrorSample` scrubs URL userinfo whichever producer
  wrote it. A status failure still carries its code, because that is what tells an operator what to do.
  The detail needed for diagnosis belongs in the server log, not in a stored sample.

- **Archiving an Assessment Cycle closed through the governed closure now says why it is refused
  (#1712).** The state machine allows `completed -> archived`, but a Cycle carrying an active closure
  manifest cannot be stored as archived: the manifest pins the exact Cycle version the closure
  describes and archiving bumps it, so the aggregate's own invariant and the column check from
  migration 0154 both refuse the row. The request reached the store and came back as a generic
  validation failure, which the route answered `400` with nothing to act on. It is now `409` with the
  code `governed_closure_terminal`. The refusal is about the manifest and not the status: a Cycle
  abandoned while open, or completed through the legacy path with no manifest, is still archivable,
  and that is what archiving is for.

- **The inbox and the template library no longer render about 17,500 px of fixed catalogue (#1704).**
  Delivery preferences hold one row per configurable event per personal channel (132 today), and the
  built-in templates one per event, channel family and language (264). Both rendered every row at
  once. They now go through `VirtualTable`, so each screen stays under two viewports tall and only the
  visible rows are in the DOM.

- **A database password in a JDBC URL or a Spring datasource setting is now reported (#1665).**
  The secret scanner read a database password only from the `scheme://user:password@host` form, so the
  shapes Java applications use were reported by nothing unless the password happened to be 16
  high-entropy characters: a JDBC connection property (`jdbc:sqlserver://…;password=…`,
  `jdbc:postgresql://…?user=…&password=…`, the same in MySQL, MariaDB and DB2 URLs, and `PWD=`), Oracle's
  `jdbc:oracle:thin:user/password@host`, and `spring.datasource.password` in a properties file, a flat YAML
  key, a `-D` system property or `System.setProperty`, or as `SPRING_DATASOURCE_PASSWORD` in an
  environment file. Three rules read them now, `jdbc-connection-string`, `jdbc-oracle-connection-string`
  and `spring-datasource-password`, at high severity and medium confidence like `db-connection-string`,
  and each reports the password alone as the secret. What stands where a password goes is not reported:
  `${DB_PASSWORD}`, `$DB_PASSWORD`, `%DB_PASSWORD%`, `<password>`, `{{password}}`, `%(password)s`,
  `@db.password@`, a `****` mask, an empty value, `ENC(…)` and `{cipher}…` ciphertext, a Terraform or
  Python expression assigned to the environment variable, and a JDBC account written with the words
  themselves (`username/password@`, `user=user;password=password`), which the URI rule already stands down.
  **A scan can now fail where it passed before.** On a fixture holding the issue's three JDBC URLs and its
  `application.properties`, `synapse-cli scan` went from 0 findings and exit 0 to 4 high findings and
  exit 1, with the default gate and with `--fail-on low`; `--min-confidence high` drops them, as it drops
  `db-connection-string`. A high-entropy password in these positions is still reported by `generic-secret`
  as well, so its line carries two findings, as an AWS secret key line already does. Not covered: a nested
  YAML `datasource:` block and the default value in `${DB_PASSWORD:value}`.
- **SARIF results carry a stable fingerprint, and a dependency result points at its manifest by a
  repository path (#1665).** No result carried `partialFingerprints`, so an importer could not tell a
  result it had seen in an earlier run from a new one. Every result now carries
  `partialFingerprints["synapseFindingKey/v1"]`, the SHA-256 of the finding's dedup key: an advisory with
  its component and version, or a rule with a repository-relative file and line. It holds no absolute
  path, run id or time, so the same finding gets the same value in every run and on every runner; two
  results that would share a value get none, because an importer takes a fingerprint as the tool's word
  that two results are one. The SARIF ingest keys an approved observation binding on it, so a decision
  recorded against a result that `synapse-cli scan --server --engagement` pushed follows that finding into
  the next push from any runner; a pushed dependency result, which carries no location, could not be bound
  at all before. A
  dependency result took its manifest path from the SBOM with only a leading `/` dropped, and the owned
  producer records an absolute path, so on Linux and macOS the result named `private/tmp/.../pom.xml`, and
  on Windows the path failed validation and the result had no location at all. `synapse-cli scan --sarif`
  now writes the path relative to the scanned directory (`svc/pom.xml`), as secret and SAST results already
  were; a manifest outside the scanned directory gets no location rather than an absolute path. An image
  scan's locations are unchanged.
- **Feed, timestamp, model and fleet clients go through the outbound destination guard (#1698).**
  The KEV, EPSS, NVD, deps.dev, PyPI and jar-hash clients, the RFC-3161 timestamp client, the
  OpenAI-compatible model client and the agent's fleet client used Go's default client. It follows up
  to ten redirects, honours `HTTP_PROXY` and dials any address, so an upstream answering
  `302 Location: http://169.254.169.254/...` was followed. They now use `safehttp`: no redirect, no
  proxy, and no cloud metadata or other special-purpose address. A feed left at its public default
  reaches only public addresses, and a URL the operator sets may still be on the host or an internal
  network. The OSV bulk, Alpine secdb and GitLab advisory feeds drop a hand-rolled guard that let
  through the metadata endpoints in shared (`100.100.100.200`), unique-local (`fd00:ec2::254`) and
  NAT64 space. A GitLab vulnerability source now reaches a private address only with
  `allow_private_network`, as an OSV source already did. A deployment that reaches these services
  only through an egress proxy, or at a `100.64.0.0/10` address, can no longer reach them.

- **Restore verification no longer reports every healthy multi-tenant database as tampered.**
  Since migration 0085 each tenant's audit entries form their own hash chain, enforced by
  `audit_chain_link_v2_uniq (tenant_id, previous_hash)`, so every chain starts at an empty
  previous hash. `VerifyGlobal` read the table as one sequence, so `synapse-verify-restore` answered
  `Intact: false` with "audit chain broken" at the first entry of the second tenant on a database
  nobody had touched. A genuinely forged entry produced the same message, so the alarm could not be
  read. Verification now runs per chain, and a break names the chain it happened in.

- **The RFC-3161 anchor is append-only.** `timestamp_tokens` holds the external timestamps that make
  a custody chain tamper-proof, and is named as the out-of-band detection in
  `migrations/0033_evidence_audit_append_only.sql`. It was the one custody table with no trigger, no
  row-level security and no revoke, so the runtime role could rewrite or delete the anchors for a
  chain and leave the truncation check with nothing to compare against. Migration `0272` refuses
  UPDATE, DELETE and TRUNCATE on it, as `evidence` and `audit_log` already do.

### Added

- **The actions a repository's CI runs are dependencies (#1665).** Every action a workflow in the root
  `.github/workflows` or a composite `action.yml` uses (a job step, or a job's reusable workflow) becomes a
  component (`pkg:githubactions/owner/repo@version`, lower-cased), scoped development, so OSV's GitHub
  Actions advisories match. The workflow is read as YAML, so text inside `run:` scripts and `with:` inputs
  is not mistaken for a step. OSV.dev does not version-match that ecosystem, so the adapter queries the
  action by name and places the version against each advisory's range itself. Only a release tag with at
  least `major.minor` is a version: a commit SHA, a branch or a floating tag such as `v4` stays visible and
  matches nothing, rather than being guessed into a range, and actions do not count toward the
  completeness ratio, so pinning by SHA never marks a scan incomplete. Matching needs the live OSV source:
  the owned advisory store does not sync this ecosystem, so an `--offline` scan lists the actions without
  matching them. This can change an exit code: a workflow pinned to a vulnerable action release is a
  gated finding. Measured against live OSV: `actions/download-artifact@v4.1.2` reports
  GHSA-cxww-7g56-2vh6 (fixed in 4.1.3), and `@v4.1.3` reports nothing.

- **An external observation no longer merges with a first-party finding on a coincidence of line number (#1184).**
  The SARIF deduplicator sets an imported finding's `finding_id` when a result lands on the same file and
  line as a first-party finding, and every reader treated that as a management decision, so two
  remediation workflows merged with nobody asked. That match is now reported as what it is. The
  imported-finding read carries `binding`: `approved` when a person recorded the decision, `candidate`
  for the deduplicator's match, `none` for no link at all, and the console's Imported findings tab shows
  the three apart and carries an Approve action, so a decision can be recorded without leaving the
  console. `POST /api/v1/engagements/{id}/imported-findings/{observationId}/binding` records a decision
  with its actor and a reason, and `GET /api/v1/engagements/{id}/observation-bindings` returns every
  version, newest first, marking any whose identity no longer matches an observation as `orphaned`. A
  decision is keyed on the tool and an identity of the result rather than the row id, so it survives
  re-importing the report: the tool's own fingerprint when it supplies one, otherwise the rule, the
  location, the column and a digest of the result's words. A result with neither cannot be bound.
  Attack-path attribution still reads the deduplicator's match directly and is unchanged.
  Re-approving the same finding is idempotent;
  approving a different one needs `expected_version`, and a stale value is refused rather than applied.
  Superseded versions are kept, and the decision itself cannot be rewritten. Migration `0271` adds
  `observation_finding_bindings` with forced row-level security, composite foreign keys that carry the
  tenant and the engagement, and a partial unique index that resolves concurrent adoption to one binding.

- **A SARIF import now leaves a durable receipt, and the run id comes back in the response (#1183).**
  Importing a third-party report wrote findings, an audit entry and attribution bindings with no record
  tying them to one run, so a request that failed after the rows landed left no way to tell what had been
  done. Each import now opens a receipt keyed on tenant, engagement, source and document digest, and the
  rows, their audit entry, their attribution effects and the receipt's outcome commit in one PostgreSQL
  transaction. The outcome is `complete` when nothing was refused, `partial` when some results were
  refused and some landed, `failed` when every result was refused, and `pending` while a run is
  unfinished: a pending receipt is the repair obligation, and re-posting the same document adopts it
  instead of opening a second run. `POST /api/v1/engagements/{id}/sarif` returns the run in the additive
  `X-Synapse-Import-Run-Id` header; the 200 body is unchanged. A replay keeps the original run's counters
  rather than overwriting them with a view in which nothing was accepted. A deployment with no database
  leaves the ledger unwired, because the in-memory stores cannot roll back alongside the receipt.

- `notion` destination-managed snapshot publication, enabled only by the explicit
  `destination_managed_snapshot_v1` integration profile. Each manual publish creates a new page
  with the stored report PDF and summary; unpublish moves only the current page to recoverable
  Trash. Notion sharing remains workspace-owner managed, so Synapse does not claim effective ACL
  verification or permanent deletion, and the profile is excluded from schedules.
- `report.generated` notification event for a sealed report artifact, with built-in English
  and Vietnamese templates in every channel family, a published JSON schema and fixture, and
  capture from engagement, project-quality and assessment-cycle report generation. The outbox
  key is the report kind and its content digest, so rebuilding a report and releasing it later
  announce it once.
- Private GitHub Issues, confidential GitLab Issues, Azure Boards, ServiceNow and
  Linear ticket destinations with frozen native previews, tenant-scoped credentials,
  and polling observations. ServiceNow descriptions render readable plain text;
  Azure Boards descriptions preserve safe HTML formatting and typed links.
  Forge destinations reuse existing SCM connectors.
- Restricted Google Drive and SharePoint/OneDrive Business publication through the
  shared document release workflow, with opaque revision fences and guarded permanent
  unpublish.
- Governed publication to a restricted prefix of an S3-compatible bucket. The bucket
  policy is the access authority: exactly one reader principal for the publication
  prefix, versioning required, a public grant reported as a lost restriction, and an
  unreadable policy refusing the release. Unpublish removes every object version and
  delete marker, and refuses a publication held by Object Lock.

- Jira Cloud and Data Center finding synchronization, Project vulnerability grouping,
  proposal-only inbound status/comment observations, and bounded reconciliation.
  Per-ticket refusals remain isolated from unrelated ticket creation.
- Governed Confluence Cloud and Data Center PDF publication, update and permanent
  unpublish with group-only sharing checks before content upload, periodic sharing
  drift observations, and weekly PDF delivery to verified email destinations.
  Delivery retains tenant permissions, legal holds, durable idempotency and an
  explicit uncertain state when a remote acknowledgement is lost.
- The GitHub Action takes an `args` input and an `install-grype` input (#1665).
  `args` appends flags such as `--json` or `--require-complete` to `synapse-cli scan`.
  It is split on whitespace into argv words with no quoting, expansion or shell parsing,
  so a value such as `; id` is passed to the CLI as text and never run. A flag that has
  its own input (`--fail-on`, `--image`, `--offline`, `--server`, `--project`, `--sarif`,
  `--sarif-out`) is rejected, and `--json` or `--sbom` together with `sarif: true` fails
  the step before the scan, because the CLI takes only one of them. `install-grype: false`
  skips the Grype download for a workflow that does not select Grype; the default stays
  `true`, so existing workflows install it as before.

### Changed

- **`synapse-cli` exits `3` when it cannot complete, and `1` only for a gate result (#1665).** A
  pipeline could not tell "findings over threshold" from "the scanner broke" without parsing the
  output, because both exited `1`. A gate result keeps `1`: a finding at or above `--fail-on`,
  incomplete coverage under `--require-complete`, a failed quality gate, coverage or rating below its
  threshold, a failed rule-pack gate or replay, complexity or duplication over its limit, or SARIF results
  refused by `validate-sarif`. A runtime failure is now `3`. Usage errors stay `2`, and an option error in
  any subcommand now exits `2` as well instead of `1`. A
  pipeline that treats any non-zero exit as a failure is unaffected; one that matched `1` to mean
  "scanner error" must match `3`.

- **A scan that pinned versions itself says so (#1665).** With only a `package.json`, the npm resolver
  pins versions at scan time and the result read `confident: true` with no caveat; the notice reached
  stderr only. The completeness record now carries `resolved_at_scan` naming each ecosystem resolved
  that way, and a warning that the versions are today's resolution of the manifest's ranges rather than
  a committed lockfile. The scan stays confident about the versions it scanned; the CLI report prints it as
  a note under the confident line rather than as an incomplete scan.

- **`--sarif-out` combines with `--json` or `--sbom` (#1665).** `--sarif-out` writes a file, so one scan
  can print the JSON result or the SBOM and still write the SARIF for a code-scanning upload. The
  GitHub Action accepts `--json` or `--sbom` in `args` together with `sarif: true`.

- **A Gradle dependency used only by test configurations is now test scope, as a Maven
  `<scope>test</scope>` dependency is, so the gate exempts it. This can change an exit code
  (#1692).** Both Gradle parsers gave such a dependency development scope, which `--fail-on`
  counts, while the Maven parser gives a test-scope dependency test scope, which it exempts, so the
  same test-only `junit:junit:4.12` failed the gate in a Gradle build and passed it in a Maven one. A
  coordinate a build script declares only under test configurations (`testImplementation`,
  `testRuntimeOnly`, `androidTestImplementation`, `kaptTest`, their build-type and flavor variants,
  and custom test suites such as `integrationTestImplementation` and `functionalTestImplementation`),
  and a module a `gradle.lockfile` resolves only on test classpaths, is now test scope. A scan whose
  only gating finding is on such a dependency now exits 0: the finding is still reported, and stderr
  counts it as a background/test-scope finding exempt from the gate; its impact is `background` and
  its priority drops from P4 to P5. `--include-test` gates it again. A dependency that a
  production configuration also names, in the same build script or in another module, stays
  production. Measured with `scan --json --fail-on low`: a `build.gradle`
  holding only `testImplementation 'junit:junit:4.12'` exited 1 and now exits 0, and 1 with
  `--include-test`; the same holds for `integrationTestImplementation`; two modules declaring junit
  under `testImplementation` and `implementation` exit 1 in either walk order. The owned producer
  version is `ownsbom/0.11.0`, so SBOMs cached under the previous version are not reused.

- New DAST public-artifact proofs use v3 and include the version in the proof
  hash. Existing v1 and v2 proofs remain verifiable. In a mixed-version rollout,
  update proof readers and verifiers before deploying producers that emit v3 (#1638).

- `synapse-cli doctor` reports misconfiguration readiness as Partial when
  discovered Helm or Kustomize inputs need a missing or unusable renderer, or
  when the target inventory is truncated (#1638).

- HTML, DOCX and PDF scan reports include stored IaC and installed-package
  inventory coverage warnings (#1638).

- **The syslog sink's RFC 5424 timestamp was out of specification (#1458).** `TIME-SECFRAC` is bounded at six digits and the sink wrote nine, because it formatted with `time.RFC3339Nano` and `time.Now` has nanosecond resolution on Linux. Every message a nanosecond clock produced was malformed. The timestamp is now capped at six fractional digits; nothing else about the frame changes, and a receiver that tolerated the nine-digit form keeps working.

- A blocked or throttled Splunk sink now reads plainly in the console. The driver's own wording started with `splunk `, which the diagnostic scrubber treats as a credential marker, so "splunk rejected the credential" reached the operator as "[secret] the credential" (#1459).

- **BREAKING CHANGE: default notification webhooks use a class-filtered envelope.** Receivers now get `synapse.notification.v1` with declared, scrubbed variables, lists and trusted console links instead of the raw event. Update receivers before upgrading notification workers. An administrator can explicitly enable `raw_event` on a `detail` webhook without a custom body; engagement disclosure limits still apply. Existing channels configured at `detail` also begin receiving finding titles in the `scan.completed` findings list. Review their recipients before rollout. Scan messages use immutable completion snapshots, bounded comparison keys and explicit unavailable deltas; built-in English and Vietnamese templates cover the routable events. Email includes escaped HTML alongside text. Follow the worker compatibility, capture-mode drain and rollback steps in [Notification content and capture rollout](docs/guide/notification-content.md).

- **Starting a host retro-hunt requires the operate permission (#1702).** `POST /fleet/assets/{id}/retro-hunt` was gated `PermView`, so the `readonly` and `integration_admin` roles, which may not write anything, could run a timeline query over a window they chose. It discloses nothing the timeline read does not, but it spends compute the way its siblings, the process report and the behaviour re-baseline, do, and those are `PermOperate`. It is now `PermOperate`, which `reviewer` does not hold either. Reading the timeline stays `PermView`. The host page disables the Hunt button for a role the server would refuse and says why.

### Fixed

- **A package that two manifests declare no longer takes its scope from whichever manifest was read
  first (#1692).** When several manifests named one component (two Gradle modules, two `pom.xml`
  files, one package at two install paths in a lockfile), the owned producer kept the copy it read
  first, and the directory names decided that, so the component's scope was an accident of naming.
  With `a/pom.xml` declaring `junit:junit:4.12` as `<scope>test</scope>` and `b/pom.xml` declaring it
  at compile scope, junit was test scope, its CVE-2020-15250 finding was gate-exempt and
  `scan --json --fail-on low` exited 0; with the two files swapped it exited 1. Both orders now exit 1
  with junit in production scope. One rule now decides the scope wherever copies of a component are
  merged: production wins over every other scope, a scope the gate counts (development) wins over a
  background scope (test, example, fixture, benchmark, documentation, vendored), so a background scope
  survives only when every copy is background, and an empty or unknown scope loses to any known one.
  It applies to the owned producer's merges within one manifest and across manifests, to the SBOM
  de-duplication of Syft output and resolved dependency trees, to the manifest enricher, and to a
  vulnerability's scope when two components share a name and version. The component's `Location` is
  the manifest whose scope won. The two Gradle parsers also now share one rule for test
  configurations, the lockfile's: a configuration is a test configuration when a word of its name is
  `test` or `tests`, and not when one is `fixtures`. A custom test suite declared in a build script
  (`integrationTestImplementation`, `functionalTestImplementation`, Kotlin Multiplatform's
  `jvmTestImplementation`) is therefore a test configuration in both parsers, as its lockfile
  classpath already was, instead of production (the scope it gets is in the Gradle test scope entry
  under Changed). The owned
  producer version is `ownsbom/0.10.0`, so SBOMs cached under the previous version are not reused.

- **A `gradle.lockfile` is now read, and a lockfile that was never read no longer makes a scan
  complete.** The scan counted `gradle.lockfile` as a resolving lockfile but no parser claimed it, so
  a directory holding only that file reported zero components with `completeness.confident` true,
  every engine complete and `--require-complete` exiting 0, while `synapse-cli doctor` said no
  supported manifest was found. Beside a `build.gradle` it reported only the direct dependencies and
  stayed confident, which is where the "generate a lockfile" advice led. The owned producer now reads
  each locked module as a `pkg:maven` component, merged with the build script's own coordinates, and
  gives a module test scope (#1692; development before that) only when every
  configuration it was resolved in is a test classpath (`testRuntimeClasspath`,
  `debugUnitTestRuntimeClasspath`, ...; a name that merely contains the letters "test", such as
  `latestRuntimeClasspath`, is production, and so are the `testFixtures` classpaths). A file in which no line is a
  lock entry or the `empty=` line is an unreadable manifest and fails the inventory, so a garbled
  `gradle.lockfile` now makes the scan incomplete (and `--require-complete` fail) instead of passing;
  a lockfile holding only `empty=` is still a valid, complete, empty lockfile. `doctor` now lists the
  lockfile and stops asking for a JDK or Gradle when it sits beside the build script. The owned
  producer version is `ownsbom/0.9.0`, so inventories cached under the previous version are not reused.
- **A scan that could not read the CISA KEV catalogue no longer reports every vulnerability as not known-exploited (#1665).**
  When the catalogue request failed (an HTTP 403 from a network that blocks the feed, a 5xx, a timeout, an
  answer that is not JSON) the enricher dropped the error, every vulnerability kept `kev: false`,
  `risk_matches.kev` stayed `0`, and the scan looked clean. The scan result now carries
  `risk_unavailable` (`{"kev": "http 403"}`) and a source warning, printed on stderr with `--json`, names the
  cause class without the URL or any response body. The outage does not change engine coverage, so
  `--require-complete` and the exit code are unchanged, and `--offline` still skips the catalogue without
  reporting a failure. An assessment-cycle run records such a scan as `partial`, as it does for any scan
  that carries a source warning. `SYNAPSE_KEV_URL` points the lookup at a mirror the pipeline can reach.
- **The runtime database role no longer holds direct DML on two global lookup tables.**
  `scan_run_engagement_tenants` (the engagement-to-tenant map, migration 0144) and
  `identity_recovery_activation_routes` (every recovery secret digest with its tenant and expiry,
  migration 0211) have no tenant column to carry RLS, so each migration revokes them from PUBLIC
  and routes the runtime role through a `SECURITY DEFINER` function taking an exact key. The
  blanket `GRANT ... ON ALL TABLES IN SCHEMA public` granted them back to the role by name, which a
  `REVOKE ... FROM PUBLIC` does not undo. Both are now revoked explicitly, as the sibling
  `identity_session_switch_retry_routes` already was.
- A notification redrive reason is scrubbed of every channel and provider credential, not only the
  webhook URL and signing secret. A Telegram or Slack `bot_token`, a PagerDuty `routing_key` and a
  JSM `api_key` were never handed to the targeted redactor, and the pattern scrubber only removes a
  keyed form such as `token=`, so a bare credential pasted into the reason reached the append-only
  audit row and the SIEM stream in cleartext.
- An external CI run's URL must be an absolute http(s) URL. Only its length was checked, and the
  console renders it straight into an `href`.
- **An out-of-scope entry written as an IPv4-mapped IPv6 address excluded nothing.**
  `::ffff:203.0.113.5` and `203.0.113.5` are the same host, and `netip` compares them as different:
  neither `Contains` nor `Overlaps` crosses the mapping. A scope exclusion in the mapped form
  matched no request, so the host an operator had explicitly excluded was authorized and scanned
  with no warning. The same split let `::ffff:169.254.169.254/128` past the unreachable floor that
  refuses the dotted form. `NormalizeTarget` now canonicalizes, and every reader of a scope value
  goes through it.
- The snapshot backfill, the comparison backfill and the cycle integrity verifier bind the tenant
  before they audit, as the cycle backfill already does. Without it each one either stops at its
  first audit write under RLS or files the row under the empty tenant.
- **`synapse-assessment-backfill` can run against a database that enforces RLS.** It did not bind
  the tenant to the context it audits under, so the Postgres append path took the legacy statement
  whose `hash_version` defaults to 1, and the `audit_log` policy
  (`hash_version = 2 AND tenant_id = synapse_current_tenant()`) refused the row with SQLSTATE
  42501. The command failed on its first audit write and migrated nothing, on every database that
  enforces the policy. The finding-lineage backfill binds it in the same place.
- The advisory investigation page stops loading once the advisory is reported missing. A failed
  detail fetch left its spinner on screen beside the error for good, so an unknown advisory id
  showed "not found" and "Loading vulnerability detail…" at the same time and the second never
  resolved.
- The project Delete control states why it is unavailable instead of producing a `409` when
  clicked. A project whose analyses sealed evidence cannot be deleted, because the custody chain is
  append-only; the single project read now carries the reason, and the control is disabled with it
  as the accessible name. The list endpoint does not carry it, because answering per row would cost
  one evidence read per project.
- **An engagement scope refuses a target the sandbox would drop, and says why.** The kernel floor
  below made the scope misleading: a target such as `169.254.169.254` was accepted, so the scope
  claimed an authorization the run could never exercise, and the operator saw an empty result with
  nothing explaining it. `NormalizeTarget` now refuses an IP, a wholly-unreachable CIDR or a URL
  whose host is such a literal, naming the range and the reason. A prefix that merely overlaps one
  is still accepted, so `0.0.0.0/0` keeps working and the kernel carves the unreachable parts out
  of it. Private-use space and loopback are unaffected.
- **A sandbox namespace drops the cloud metadata ranges before it reads the engagement's scope.**
  Scope normalization accepts any address that parses, so a tenant admin could put
  `169.254.169.254` in an engagement and `egress.Compile` turned it into an ACCEPT rule. The
  applier now emits DROP rules for link-local, carrier-grade NAT (holding `100.100.100.200`),
  multicast, reserved and the other special-purpose ranges before any policy rule, and iptables
  matches in order, so no later ACCEPT reaches them however broad its prefix. Loopback and
  private-use space stay reachable: the first is the tool's own inside the namespace, the second is
  what an internal-network engagement is for.
- **An allowed egress domain can no longer open a kernel rule to a cloud metadata address.**
  `ResolveEgressPolicy` resolves the sandbox's allow-domains separately from every earlier check,
  and wrote whatever that lookup returned straight into the namespace as an ALLOW rule, so a host
  whose DNS the other side controls could answer public for an earlier check and a link-local or
  carrier-grade-NAT metadata endpoint for this one. Allowed addresses and pre-resolved pins are
  now judged against the same range table every outbound client uses. Private-use and loopback
  addresses stay admitted, the second because these rules apply inside the sandbox's own network
  namespace. DENY rules are untouched, since filtering one could only widen what gets through.
- Deleting an engagement that owns sealed evidence answers `409` with the reason instead of a
  `500` marked retryable. The custody chain is append-only by design and its trigger raises
  `P0001`, which carries no constraint name, so the refusal reached the client unclassified and
  the console offered a Retry that could never succeed.

- **Maven POM fetches enforce their address policy at dial time (SSRF).** A scanned `pom.xml` can
  name any repository URL, and the policy was applied to a DNS answer taken separately from the one
  `net/http` used to connect, so a host the pom author controls could answer public for the check
  and private for the connection. Fetches now go through a `safehttp` dialer, which checks the
  address it dials and uses no proxy, so `HTTP_PROXY` and `HTTPS_PROXY` can no longer redirect a
  fetch past the policy. The accepted ranges come from the same table as every other outbound
  client, which closes carrier-grade NAT (holding the Alibaba and OpenStack metadata service at
  `100.100.100.200`), `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, NAT64 and `fd00:ec2::/32`.
- The asset and assessment-cycle detail routes carry a page heading in every whole-route state.
  Their loading, error and not-found branches rendered bare, so a Chromium sweep of `/assets/:key`
  and its five sub-tabs found 12 of 12 captures with no heading at all, in both themes and at both
  widths.
- A console screen whose whole content is the "feature is not enabled" state now carries a
  page heading. The title rendered as a paragraph, so `/fleet/hosts`, `/fleet/workloads`,
  `/fleet/agents`, `/fleet/asset-graph` and the AI-triage screens reached a screen reader with
  no heading at all when their subsystem was switched off.
- Kubernetes Workloads names the switch instead of showing `HTTP 404` when the fleet asset model
  is off, and keeps its heading when the fetch fails for any other reason.
- The Findings Over Time axis labels every grid line with a value it actually reaches. Four fixed
  fractions of the maximum rounded to the same number whenever that maximum was below 4, so an
  empty window drew five grid lines reading 0, 0, 1, 1, 1 and put three different heights at the
  same stated count.

- SAST keeps browser HTTP wrappers out of Go SSRF findings while preserving dynamic
  Node.js and Dart destinations. Server context follows supported TypeScript and
  JavaScript path aliases; unresolved context retains SSRF candidates.

- **Terraform IAM wildcard statements are assessed in context (#1655).** `Resource = "*"`
  no longer reports when every action in the statement is an exact, case-insensitive match
  for `ec2:DescribeInstances` or `ec2:DescribeImages`, which have no resource types in the
  EC2 Service Authorization Reference and therefore require the wildcard. A pattern such as
  `ec2:Describe*`, a service wildcard, an unknown action, or any non-exempt action beside an
  exempt one still reports. An explicit `Deny` effect is now read even when a resource
  reference stays unresolved or no resource consumes the policy document, so a `Deny` no
  longer produces an exposure finding in those cases. A JSON `Statement` may now be a single
  object as well as an array; a singleton whose effect is not `Deny` and which is either not
  an `Allow` or carries `NotAction`, `NotResource` or `NotPrincipal` is left to literal
  inspection. Finding counts drop accordingly: a pipeline that failed `--fail-on high` on one
  of these statements now passes. Measured on a 52-case IAM corpus, false positives fall from
  18 to 0 with recall unchanged at 100%.

- **Distroless and usr-merged images are inventoried instead of read as clean (#1619).** An
  image carrying per-package dpkg fragments under `/var/lib/dpkg/status.d/` rather than a single
  `status` file previously returned zero OS packages with a confident, complete result, which is
  a clean verdict on an input nothing assessed. Those fragments are now cataloged, as is
  `/usr/lib/apk/db/installed` on a usr-merged Alpine or Wolfi image. Expect OS package counts and
  OS advisory findings to rise on such images, from zero. Where a database or fragment cannot be
  read, including a fragment that writes an unreadable `Status`, the scan reports a partial
  inventory with an explicit warning rather than an empty one; a genuinely uninstalled package is
  still excluded without comment.

- Grype synthesizes missing CPEs when scanning an SBOM, restoring NVD advisories
  outside distro fix feeds, including unfixed Alpine busybox and zlib CVEs (#1618).
  Existing component CPEs are preserved in reconstructed SBOMs. Unfixed advisories
  remain in the vulnerability inventory; `--ignore-unfixed` suppresses their
  findings and counts them in `unfixed_suppressed`.

- **The release images ship patched scanner binaries (#1642).** `golang.org/x/net` moves to v0.62.0 for CVE-2026-78661 and CVE-2026-97045. The container images no longer copy anchore's published grype and syft binaries, which carry `x/net` v0.61.0 and brotli v1.2.0; they rebuild grype v0.121.2 and syft v1.57.0 from a pinned upstream commit with `x/net` v0.62.0 and brotli v1.2.7. The recorded `tool_versions` therefore move from grype 0.115.0 and syft 1.45.1 to 0.121.2 and 1.57.0, which changes scan output: expect different finding counts against the same target, and rebaseline any stored comparison before reading a delta. `scripts/install-tools.{sh,ps1}` and the published composite action follow the same tags, but download anchore's own builds, so a CI runner using them keeps upstream's dependency versions. The frontend pins `zod` to >= 4.6.6 for CVE-2023-54404; zod is a development dependency only and never reached the shipped bundle.

- **Terraform is evaluated, not pattern-matched (#1638).** Every `.tf` and `.tf.json` file is parsed with the HCL library Terraform is built on, and each attribute is evaluated against the module's variables, locals, automatically loaded variable files and parent module inputs before the rules run. The same `0.0.0.0/0` reported as high when written as a literal is now reported when it arrives through a list variable, a local, a conditional or a module input, while `slice(["0.0.0.0/0", "10.0.0.0/16"], 1, 2)` no longer reports, because the effective list is private. The contract is bounded and documented in [Infrastructure-as-code evaluation](docs/guide/iac-evaluation.md); anything outside it stays unknown, keeps its source text, and is named on the scan report rather than passing as clean. Two pure-Go dependencies are added: `github.com/hashicorp/hcl/v2` (MPL-2.0) and `github.com/zclconf/go-cty` (MIT).

- **AWS policy documents are assessed as statements (#1638).** `Effect`, `Principal`, `Action`, `Resource` and `Condition` are read together, with the policy kind the carrying attribute establishes. An organization-constrained bucket policy is no longer reported as public, a VPC endpoint policy is no longer reported as an account-wide grant, and a scoped principal ARN such as `arn:aws:iam::123456789012:role/app-*` is no longer read as every principal. A condition whose value cannot be established is reported as unknown rather than as safe or as public, and a federated `AssumeRoleWithWebIdentity` or `AssumeRoleWithSAML` statement is assessed on its destination scope, because such a caller carries no `aws:PrincipalOrgID`. `Action = "*"`, `"Action": ["*"]` and `"Resource": ["*"]` are now recognised in every supported spelling.

- **A deny rule is no longer reported as internet exposure (#1638).** `rule_action` on an AWS network ACL, `access` on an Azure network security rule, `action` on a GCP firewall policy and `google_compute_firewall`'s `deny` sub-block decide before a `0.0.0.0/0` literal is reported.

- **`aws_s3_bucket_versioning` binds to the bucket it names (#1638).** An Enabled versioning resource used to suppress the no-versioning finding for every bucket in the file, so a genuinely unversioned bucket beside a versioned one disappeared. It now suppresses that bucket's finding only, by reference or by literal bucket name, across the files of one module.

- **Kubernetes manifests authored as JSON are scanned (#1638).** A privileged Pod written as JSON produced no finding at all, because the sniff recognised only the YAML spelling of `apiVersion`.

- **An input no capability evaluated is reported instead of returning clean (#1638).** A Helm chart left unrendered because rendering is disabled, its binary is absent, or the render failed, and a Kustomize overlay in the same position, now make the `iac` engine's coverage partial with the reason, so `--require-complete` rejects the run. The raw manifests behind them are still scanned, so this is a coverage gap and never a lost scan.

- **Engine selection is separate from adapter availability (#1638).** A semantic taint engine the operator selected whose adapter could not be built reported `not_selected`, which is the outcome for an engine nobody asked for. `synapse-api` and `synapse-worker` now record the configured selection before any adapter is built, so such an engine reports required coverage with reason `unavailable`. The CLI records the same selection as unsupported: semantic taint mints gated judgments and runs in the API and worker, so its engines report `not_applicable` and the CLI names them once on stderr. See [CLI](docs/guide/cli.md#engines-the-cli-does-not-run).

- **The installed-package catalog says what it missed (#1638).** Reaching the file cap or the component cap, or skipping an unreadable root-filesystem entry, returned the packages found so far with no signal. All three now clear the inventory's confidence, mark the `inventory` engine partial and warn with the bound that was reached; every cataloged component is kept.

- **The SBOM cache is keyed by the selected producer (#1638).** Selecting Syft after an ownsbom scan returned the cached ownsbom inventory with `cache_hit=1` and complete coverage. The producer's identity and version are now established before the lookup, and a producer whose identity cannot be established is never served another producer's inventory.

- **Passive DAST predicates read the evidence they claim (#1638).** Cookie attributes are parsed instead of substring-searched, so `Set-Cookie: sid=secure; HttpOnly; SameSite=Strict` is correctly reported as missing `Secure`. A public-artifact finding now requires a successful response with source-map content, so an ordinary 404 on a `.map` path no longer reports. A response with no captured headers is reported as unassessed rather than as a secure response, and proofs carry a version so existing ones stay verifiable.

- **Three lexical rules read their context (#1638).** A Terraform provider checksum in a lockfile is no longer reported as a high-entropy secret, while a real credential elsewhere in the same file still is. The Python redundant-`u`-prefix rule counts the letter only where it opens a string literal, so `subprocess.run(["date", "-u"], check=True)` no longer reports. A secret-named key assigned a hostname is an endpoint mapping, in test and production scope alike.

- **A Gradle dependency declared under a test configuration is development scope, not production (#1665).** Every coordinate in a `build.gradle` or `build.gradle.kts` `dependencies { }` block was scoped as production, so `testImplementation 'junit:junit:4.12'` was reported like a runtime dependency. A coordinate declared under `testImplementation`, `testApi`, `testCompileOnly`, `testRuntimeOnly`, `testAnnotationProcessor`, `testCompile`, `testRuntime`, `kaptTest`, `kspTest`, `androidTestImplementation` and the other `androidTest*` configurations, or their build-type, flavor and Android-variant forms (`debugAndroidTestImplementation`, `testDebugImplementation`), now gets the scope an npm `devDependency` gets, in Groovy and Kotlin DSL alike, including `testImplementation platform(...)` and `"testImplementation"("g:a:1")`. A name that only contains the letters, such as `latestImplementation` or `testing`, stays production, and so do `testFixtures*` (published with the module); custom suites such as `integrationTestImplementation` became development scope later (#1692). Within one build script, a coordinate also declared under a production configuration is production whatever the order. These dependencies are now test scope and gate-exempt, which can change an exit code (#1692, under Changed). The scope shows in the SBOM and the report, and the finding's priority reflects it (for `junit:junit:4.12`, P3 became P4, and test scope makes it P5).

### Added

- **Syslog RFC 5424 over TLS verified against a real receiver (#1458).** An opt-in live contract suite (`SYNAPSE_TEST_SYSLOG_ORIGIN`, `SYNAPSE_TEST_SYSLOG_ADDR`, optionally `SYNAPSE_TEST_SYSLOG_CA`, `SYNAPSE_TEST_SYSLOG_LOG_URL` and `SYNAPSE_TEST_SYSLOG_APP`) delivers the three exported record shapes to a real syslog receiver over TLS and reads the receiver's own parsed output back, asserting the app name, the message id, the priority and the message. It also proves a receiver the sink cannot verify is blocked rather than delivered to. The offline contract tests now pin the RFC 5424 grammar field by field, the RFC 5425 octet count, the `APP-NAME` and `MSGID` rules, the sealed TLS credential shapes and the inputs refused before a connection is opened. [SIEM streaming](docs/guide/siem-stream.md) documents the frame and how to run the suite.

- **Splunk HEC sink verified against a real collector (#1459).** An opt-in live contract suite (`SYNAPSE_TEST_SPLUNK_URL`, `SYNAPSE_TEST_SPLUNK_TOKEN`, optionally `SYNAPSE_TEST_SPLUNK_ACK_TOKEN`, `SYNAPSE_TEST_SPLUNK_CA`, `SYNAPSE_TEST_SPLUNK_MGMT_URL`, `SYNAPSE_TEST_SPLUNK_MGMT_AUTH` and `SYNAPSE_TEST_SPLUNK_INDEX`) delivers the three exported record shapes to a real Splunk over TLS, searches them back through the management API, and exercises the indexer-acknowledgement receipt and poll. The offline contract tests now also pin the collector wire format, the `Splunk` credential scheme, every transport, HEC-code and poll classification, and the inputs refused before a connection is opened. [SIEM streaming](docs/guide/siem-stream.md) documents the token, the `use-ack` pairing and how to run the suite.

- **Elasticsearch bulk sink verified against a real cluster (#1460).** An opt-in live contract suite (`SYNAPSE_TEST_ELASTIC_URL`, `SYNAPSE_TEST_ELASTIC_API_KEY`, optional `SYNAPSE_TEST_ELASTIC_CA` and `SYNAPSE_TEST_ELASTIC_INDEX`) delivers the three exported record shapes to a real Elasticsearch over TLS, reads each document back, and asserts the stored body and the cursor fields a consumer reads to detect a gap. The offline contract tests now also pin the documented bulk wire format, the `ApiKey` credential scheme, every transport and per-item status classification, and the inputs refused before a connection is opened. [SIEM streaming](docs/guide/siem-stream.md) documents the credential form (the base64 `encoded` field of `POST /_security/api_key`, not the bare key), the index-name rules, and how to run the suite.

- Ticketing foundation: tenant-scoped project/engagement mappings, manual finding links, durable idempotent write intents, and a reusable write-intent state machine with explicit uncertain reconciliation (#1423).

- Documentation publishing foundation: tenant-scoped document links and durable, idempotent publish/republish intents on the shared write-intent state machine. A link is the current state of one remote page (page ID, version, URL, content hash) and moves only forward; completing an intent writes its link atomically, never replaces a page's identity and never creates a second page for an existing link. Migration `0241` adds `document_links` and `document_intents` with RLS. No provider, route or UI yet (#1442).

- **Personal notifications by Slack direct message and Microsoft Teams, tenant defaults, and rule recipient roles (#1415, #1418, #1419, #1420).** Part of EPIC #1327 WS4.
  - *Slack (#1419).* A person links a Slack account in My profile with their own member ID in a workspace where the tenant has an enabled Slack app channel (#1383). The API checks the member with that app (`users.info`), stores `team_id:member_id`, and verifies it with an eight-digit code the app sends as a direct message (same expiry, attempt and resend limits as email). No one is ever looked up by email. Personal messages go out as the app's direct message through a new `personal.slack` job, with an **Open in Synapse** link when `SYNAPSE_PUBLIC_BASE_URL` is set. A workspace without an enabled app ends the job with `slack_workspace_unavailable`. New `GET /api/v1/me/personal-channels`; `POST /api/v1/me/contacts` takes `kind: slack` with `team_id` and `member_id`.
  - *Teams (#1420).* The operator registers one Azure Bot (`SYNAPSE_TEAMS_BOT_APP_ID`, `SYNAPSE_TEAMS_BOT_APP_PASSWORD`, optional `SYNAPSE_TEAMS_BOT_TENANT_ID`). A person messages it in a 1:1 chat and gets a one-time, ten-character link code valid for 10 minutes. Entering it at `POST /api/v1/me/contacts/teams` stores a verified Teams contact and the bot's conversation, sealed per tenant and contact. The code lives only as a keyed digest in the global, owner-only `teams_link_offers` table, reached through two `SECURITY DEFINER` functions; at most three codes are live per conversation, and attempts count against the verification quota. The messaging endpoint `POST /api/v1/teams/messages` sits outside human auth and accepts only a Bot Framework JWT (issuer, signing keys, app ID audience, and a `serviceurl` claim matching the activity). Service URLs are pinned to the Teams Bot Connector hosts. Personal messages are Adaptive Cards sent through a `personal.teams` job.
  - *Preferences and tenant defaults (#1418).* People choose in-app, email, Slack or Teams per event type. Precedence is mandatory > person > tenant default > built-in (in-app on, the rest off), and each preference reports its effective `default`. `GET`/`PUT /api/v1/notifications/personal-defaults` (`manage_integrations`, audited) set the tenant defaults for email, Slack and Teams. Every queued personal message is checked again when it runs (person, role, in-app mute, preference, tenant default, engagement override, contact version) and is never retargeted.
  - *Recipient roles (#1415).* Routing rules take `recipient_roles` (`assignee`, `team_member`, `engagement_lead`) besides or instead of channels; `mentioned_user` and `approver` stay refused until a producer records a verified identity. Each role has its own resolver, filtered to enabled users of the tenant whose role can view. The engagement lead is set with `lead_user_id` on `PUT /api/v1/notifications/engagements/{id}/settings` and audited. For events that name no one themselves, the inbox row uses the event's title and summary and links to its engagement.
  - *Rollout.* Upgrade every worker before the API offers Slack linking or Teams: an older worker claims a Slack contact's verification job and ends it without sending the code. Keep `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack_bot` on the API and leave `SYNAPSE_TEAMS_BOT_*` unset there until then; switch both off again before rolling back.
  - *Migration and console.* Migration `0229` extends the preference channels, adds `notification_personal_defaults`, `notification_rules.recipient_roles`, `notification_engagement_settings.lead_user_id`, shape checks for Slack and Teams contacts, `user_teams_conversations` and the Teams link offers. The console adds Slack and Teams linking to My profile, channel labels and defaults to inbox preferences, a **Personal delivery defaults** table and **Engagement leads** to Settings → Alerting, and an **Also notify people** section to the rule form.

- **Slack app notification channels with a bot token (#1383).** A new `slack_bot` channel type posts as a Slack app with `chat.postMessage` on `slack.com`, sending the same Block Kit message as the `slack` type with `unfurl_links` and `unfurl_media` off, and keeps the message `ts` as the delivery's remote reference for threading (#1384). The channel create and `PATCH` take the bot token (`xoxb-…`) in `secret`, the channel in `conversation_id` and an optional `allow_shared_conversation`. Before the administration transaction opens, the API checks the token with `auth.test` and the conversation with `conversations.info`: user and app-level tokens, archived conversations, private ones the app is not in, and Slack Connect or organisation-shared ones (unless allowed) are refused with Slack's error code. The token and the workspace ID are sealed with the channel; the API and audit show only `https://slack.com/…`, and the token is sent only in the `Authorization` header. Before every send the worker re-reads the conversation and refuses one that became shared with `slack_conversation_shared`. Slack's `ok: false` errors are recorded as `slack_<error>`; rate limits and Slack faults are retried and token, scope and conversation errors count towards the automatic pause. New `POST /api/v1/notifications/slack/conversations` (administer) lists the conversations a typed token, or an existing channel's sealed token, can post to for the console's channel picker. Migration `0228` extends the template family guard so a chat template binds to the new type. The Slack header (shared by `slack` and `slack_bot`) now resolves a template title's Markdown-subset escapes instead of showing the backslashes. The type appears in `notifications.channel_types`, as the `slack_bot/slack` worker metric label and in `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED`. Workers have to be upgraded before the API offers the type: an older worker dead-letters a Slack app delivery with `unsupported_channel`. Keep `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack_bot` on the API until every worker runs this release. To roll back, stop this release's workers before anything else, then downgrade the API and start the older workers; do not switch `slack_bot` off on running workers of this release, which would end queued personal Slack messages with `slack_workspace_unavailable`. Part of EPIC #1327.

- **Browser-local learning journey (#1568).** Adds ten guided chapters with prefilled examples, spotlight navigation and synthetic outcomes across setup, code security, quality, AI review, runtime, remediation and Intelligence. Progress is browser-local; no live scan, provider call or cryptographic sealing is performed.

- Bitbucket Cloud inbound `repo:push` and open pull-request creation/update webhooks (#1453), with HMAC-SHA256 verification, request UUID and authenticated-body replay protection, and PostgreSQL transactions covering receipts and durable scan enqueue. Multi-ref pushes and deliveries during an active scan remain queued until a running slot is available; workers recheck scope before executing. Administrators can bind one existing Git Project and configure or rotate the sealed webhook secret in the console. Fork PR scans disable Git credentials and build execution and do not decorate the forge; repository acquisition always uses the Project's stored origin.

### Changed

- **Console review and Intelligence presentation (#1568).** Intelligence prioritizes three metrics with a separate feed-health summary. AI triage adds a recommendation summary and labels rejection “Reject proposal” (still reopens the finding for gates), with the full model, verifier, policy and evidence metadata visible beside the decision. Shared table spacing and tooltip improvements also apply outside playground mode.

### Fixed

- **Telegram no longer re-sends a delivered message whose reply exceeds 4 KiB (#1553).** The chat drivers read at most 4 KiB of a provider's reply. A successful `sendMessage` reply echoes the sent message, so a long or non-Latin message produced a valid reply that was cut short. The cut reply failed to decode and was read as `ok: false`, so the worker retried it as `telegram_not_ok`. It could post up to eight copies before marking the delivery failed. The Telegram driver now reads up to 1 MiB, which is enough for the longest message and the one it replies to, and keeps the `message_id`. A `2xx` reply that is still cut short is final with `telegram_response_too_large`, and one that is not a Bot API JSON object with a boolean `ok` (including `null`, `{}` and a missing or null `ok`) is final with `telegram_response_invalid`; neither is retried. With `ok: true`, a `message_id` that is missing or not a positive integer still counts as delivered, without a reference. An explicit `ok: false`, `429` with `retry_after`, migrated chats and credential redaction behave as before.

- **Intelligence advisory actions and demo notification preferences (#1568).** Give each simulated exposure action a distinct identity, occurrence and package-specific title. Advisory details show only open actions belonging to their affected inventory, including before an occurrence is selected; this filtering also applies outside playground mode. Demo preference saves return the committed state and revision, preventing stale-revision retries in Code Security and Intelligence Operations.

- **Demo persistence and shared controls (#1568).** Retain progress across storage write failures, contain invalid saved data to its chapter, and inherit the selected chapter in new tabs. Keep plain-dev write fallbacks and Agent fixtures intact. Select options mount within the current modal on first open; completed simulated actions expose a Continue button. The file downloader accepts HTTP 204 without creating a file and rejects empty HTTP 200 exports with endpoint-neutral wording. Comparison requests discard stale baseline selections; guided forms and scrolling no longer replay saved actions.

- **Finding audit rows export as OCSF findings, checked against the pinned schemas (#1565).** A finding workflow event reached a SIEM as the generic Synapse audit envelope, where OCSF has a class for it. These rows now map to detection findings (2004), or to vulnerability findings (2002) at Detail when the committed audit metadata carries a CVE. `finding.created` is Create; assignment, writeup and promotion are Update; `finding.status` and `finding.retest` take their recorded status, with remediated and false positive as Close. A comment, an unknown verb, an unknown status or a missing finding identity keeps the envelope and records a fixed `fallback_reason`, so an operator can see which rows did not map and why. The exporter still reads only committed, hash-verified facts and never loads the current finding to fill a missing title, severity or advisory. Every prepared OCSF record is validated against the OCSF 1.5.0 JSON Schema documents vendored under `internal/infrastructure/siem/ocsf/schemas`, with the upstream commit, download URLs, SHA-256 digests and Apache-2.0 licence recorded in a manifest that a test checks; compilation uses a loader that refuses external references. An invalid record is quarantined with the reason `schema_validation`, and no payload or source value appears in the error or on the attempt. Detection console links move to `finding_info.src_url`, where the schema carries them, and every identifier that reaches a link is percent-encoded. The mapping version is `synapse.siem.v2`; batches already sealed keep their prepared bytes across retries.
- **The measures API contract lists the new-code coverage reason older analyses still return.** Snapshots recorded before #1141 store `changed_line_coverage_not_available` as their new-code coverage reason, and snapshots are immutable, so `GET .../measures` still returns it for those analyses. #1141 dropped the value from `MeasureUnavailableReason` when it introduced the three specific reasons, which left the API emitting a value its own schema did not allow. It is back in the enum, documented as legacy, and a contract test pins every new-code coverage reason the API can return.
- **An exhausted scan budget no longer looks like a clean scan (#1548, #1549).** When the shared budget ran out, SAST, secret and IaC findings could come back empty while dependency confidence stayed high and the job finished successfully, so a scan that never completed was indistinguishable from one that found nothing. Each planned engine now records its own execution and coverage as server-owned facts, independently of whether it produced findings, and those facts are sealed into native provenance under manifest schema v2. Results sealed under v1 keep their original hash and are neither resealed nor regraded. The CLI, API, dashboard and reports read overall `engine_coverage` separately from dependency completeness; historical results without engine metadata stay `unknown` rather than being promoted to complete. The existing findings-based CLI gate remains the default, and the new opt-in `--require-complete` exits 1 after the report when a required engine did not complete.
- **A `--json` scan reports incomplete engines on stderr, and its stdout stays one JSON document with a push (#1554).** When a JSON scan finishes, stderr now ends with an engine-coverage summary built from the structured engine outcomes: how many required engines completed, each one that did not with its execution, reason and coverage, and the engines excluded on purpose, followed by every source warning in full. A timed-out or never-run engine is visible without searching the document. With `--server`, the engagement ingest, SBOM import and source publication lines were printed to stdout after the JSON (and after `--sbom` or stdout `--sarif`), so stdout was no longer one document; they now go to stderr while a machine-readable document owns stdout. Exit codes are unchanged.
- **Secrets are scrubbed from notification variables (#1361).** The event builders run the privacy policy's secret scrubber (`privacy.ScrubSecretPatterns`), then strip URL credentials, over every template variable before the snapshot is stored, both before and after invisible characters are removed, so a key split by a zero-width character is still caught. A password assignment, bearer token, AWS access key ID, PEM private key or URL credential in a finding title or any other value no longer reaches a message template. The webhook body, which is the raw event, is unchanged.
- **The SIEM export enumerated the legacy empty tenant.** `SIEMRepository.TenantIDs` listed every `tenants` row, including the empty-id row migration 0002 seeds and every install still carries. Nothing can be exported for it, because `WithTenant` maps an empty id to NULL and RLS denies it, so each tick spent an RLS-denied round trip on it. It is now filtered like the other seven tenant listings in the package.
- Invalid captured notification sources are quarantined so later sources can be delivered; administrators can inspect safe failure reasons in delivery history.

- **A saved tenant language shows in Settings → Language & time zone (#1359).** A tenant that had saved `vi` saw "Select an option" in the language select, because the form started at `en` and copied the stored values in after mount. The form now starts from the stored values. The API and worker still embed the IANA time zone database; it moved out of `internal/domain/tenancy`, so `synapse-cli` and the agents no longer carry it (about 410 KB smaller CLI).
- **Every outbound notification connection goes through one SSRF guard, and a refused destination is no longer retried (#1355).** `safehttp` now has a single `Dialer`, driven by a `Policy`, that every HTTP client it builds uses and that non-HTTP transports can call through `DialContext`. It resolves the host once, checks every candidate address, and dials the address it checked, so a DNS answer that changes between the check and the connection cannot redirect it. The refused set now covers the IANA special-purpose ranges that are never a destination: "this network", documentation, benchmarking and reserved IPv4 blocks, NAT64 local-use, Teredo, discard-only and deprecated site-local IPv6. The AWS IPv6 metadata endpoint `fd00:ec2::/32` is refused even when private networks are allowed; before this change `SYNAPSE_ALERT_WEBHOOK_ALLOW_PRIVATE`, and any integration allowed to reach private networks, admitted it. The notification SMTP relay now dials through the same guard with an operator policy that keeps loopback and private relays working. Webhook and Slack deliveries to a refused destination now fail with `destination_blocked`, and the SMTP relay with `smtp_destination_blocked`, instead of spending the retry budget on an answer that cannot change. `Policy` also carries a host predicate and private-CIDR narrowing for the operator allowlist in #1356.

### Added
- **Microsoft Teams, Telegram, Google Chat and Discord notification channels (#1378, #1379, #1380, #1381).** Four new channel types deliver every notification event. `teams` posts an Adaptive Card to a Teams Workflows webhook (`*.logic.azure.com`, `*.logic.azure.us` or `*.environment.api.powerplatform.com`, with its `sig`; retired Office 365 connector URLs are refused). `telegram` calls the Bot API `sendMessage` on `api.telegram.org` with MarkdownV2 text, a bot token, a chat ID and an optional forum topic; the channel create and `PATCH` take `chat_id` and `thread_id`, with the token in `secret`. `google_chat` posts a `cardsV2` card to an incoming webhook on `chat.googleapis.com` (`key` and `token` required, nothing else accepted). `discord` executes a channel webhook on `discord.com` with one embed and `allowed_mentions.parse` always empty. Each type has a sealed per-type configuration, host and path validation, a driver on the registry and the formatter from #1536, now registered as its `NotificationFormatter`. The credential-bearing URL or token is write-only: the API and audit show only `https://host/…`, a failed request is recorded only as a stable code, and pointing a channel elsewhere needs the full value again and `administer`. Telegram honours `parameters.retry_after` and fails a migrated group with `telegram_chat_migrated`; Telegram, Google Chat and Discord keep the sent message's ID as the delivery's remote reference for threading (#1384). The channel-type column has accepted any well-formed type since #1341; migration `0220` extends the template family guard from `0200` so a chat template can be bound to the new types. The new types appear in `notifications.channel_types`, worker metric labels and `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED`, and the console channel form gains a form per type. When a tenant template applies, they send its rendered payload (#1365); otherwise they send the same built-in title and summary as Slack. Part of EPIC #1327.
- **GitLab push and merge-request webhooks trigger scans of existing Projects (#1452).** The isolated inbound webhook plane now verifies GitLab 19.x Standard Webhooks signing tokens with a ±5 minute timestamp window, falls back to constant-time `X-Gitlab-Token` authentication only when no signature is present, and deduplicates `X-Gitlab-Event-UUID` transactionally across API replicas. GitLab is registered as an inbound-only Integration provider with no credential or polling capabilities, so it can own/bind the hook without entering the CI scheduler. Scan targeting accepts only a bounded ref and lowercase 40–64 hex SHA; the repository URL always comes from the bound Project. Fork merge requests disable SCM connector credentials, build-system/package-manager execution, and PR-decoration context, so a fork scan never receives a potentially write-capable forge token.

- **Notifications render with tenant templates at send time (#1365).** The worker now renders each delivery from its event's context snapshot, filtered to the channel's effective data class, with time variables shown in the tenant's time zone (a custom webhook body keeps RFC 3339 UTC). An attempt starts only while the channel class and engagement setting committed at that moment still allow the class the message was rendered at; if either was lowered after rendering, the attempt is retried and renders again at the lower class. The first attempt resolves the template and pins it on the delivery as `template_ref` (`tenant:<template>@<version>`, `builtin:…`, or `fallback`); retries render with the pinned template, so activating a new version does not change a message mid-retry. Each attempt records the `template_ref` it used, and both are returned by the delivery and attempt APIs. Slack, email, Teams, Telegram, Google Chat and Discord channels send the formatted payload (#1364), and a webhook with `custom_body` sends its rendered JSON body. A template that renders nothing at the effective class, for example because an engagement capped at `signal` leaves out every variable it uses, falls back to the built-in content like a template that fails to render. A template that no longer renders falls back to the channel's built-in content, records `fallback`, and the delivery still succeeds. Channels without an applicable template keep their current content. The event catalog marks `occurred_at`, `deadline` and `last_seen_at` with `format: time`.
- **Data classes per notification destination (#1360).** Each channel now has a `data_class` (`signal`, `summary` or `detail`): the most sensitive content its messages may carry. New chat channels default to `signal` and email and webhooks to `summary`; migration `0222` gives existing channels the same defaults. An engagement can lower the class for messages about it with `PUT /api/v1/notifications/engagements/{id}/settings` (`inherit`, `signal` or `none`), stored in a new `notification_engagement_settings` table with forced row-level security; the lower of the two wins. Setting an engagement to `none` cancels its queued deliveries with `engagement_suppressed`, and the worker checks the committed setting again when it starts each attempt, serialized with setting writes, so a delivery loaded just before the change is not sent. Personal email about the engagement is withheld the same way, at queueing and again before sending; in-app inbox notices are kept. Lowering needs `manage_integrations`; raising a channel class or an engagement override needs `administer`, and both are audited. `TemplateContext.Filter` keeps only the variables at or below a class; the send-time render (#1365) applies it to message content.
- **Manual redrive for dead-lettered notification deliveries (#1353).** Tenant administrators can queue one failed delivery to its still-current channel configuration, with an audited reason and an explicit warning that a previous remote acceptance may cause a duplicate. Audit reasons strip URLs and known channel credentials; a mismatched queue payload is rejected. The existing delivery and attempt history remain intact while the durable queue gets a fresh bounded retry budget; stale confirmations and worker callbacks are fenced out. Redrive clears only the current delivery template pin so the send-time resolution work in #1365 can use it when available.
- **Inbound GitHub push and pull-request webhooks (#1451).** A tenant administrator supplies a write-only HMAC secret to provision an opaque `/api/v1/hooks/{public_id}` path for a GitHub integration bound to one existing Project; Synapse seals the secret and never returns plaintext credential material. Signed `push` and selected `pull_request` deliveries are durably deduplicated by `X-GitHub-Delivery`, use the Project's persisted repository URL, and pin the exact provider commit. Fork pull requests never receive SCM connector credentials and skip build/package-manager dependency execution. Endpoint provision/rotation stays behind tenant-bound PostgreSQL functions, rotates with the WS10 overlap rules, and commits its audit entry atomically.

- **Microsoft Sentinel Logs Ingestion API sink (#1461).** SIEM streams can send redacted audit and incident batches to an Azure public-cloud Logs Ingestion endpoint with sealed Entra client credentials, TLS 1.2+ certificate verification, SSRF-safe dialing, retry handling for transient identity/ingestion failures, and stable source-position/hash evidence. Sentinel targets use a DCR immutable ID plus a `Custom-` stream; only HTTP 204 advances the batch.
- **Notification events carry template variables (#1344).** Every event type now declares its template variables in the event catalog, with a data class and a description, so `GET /api/v1/notifications/event-types` lists them and a template can use them (#1370): five common to every type (`event_type`, `event_label`, `occurred_at`, `title`, `summary`) and the type's own, such as `scan_kind`, `deadline` or `agent_name`. When an event is recorded, a builder per event type in the notification use case names its subject and stores a snapshot of those values with it: only declared variables up to the type's maximum data class, sanitized and capped at 1,000 characters, times in RFC 3339 UTC. The webhook body is unchanged. The same builders now decide whether a queued delivery is still relevant (a scan job that no longer succeeded, a replaced SLA deadline, an agent back online), which the notification repository used to decide in a switch; the repository answers only the source facts.
- **Custom JSON body for generic webhooks (#1376).** The `body` of a webhook-family template is now a custom JSON body: one JSON object of at most 16 KiB, at most 8 levels deep and 256 values, decoded with `UseNumber`, without duplicate keys, and with template expressions only inside string values (an expression in a key or as a bare value is refused with the path, or the line and column, of the offending value). It is checked when the template is saved or activated and when a channel opts in. Rendering decodes the source once, renders each string value on its own and re-encodes the tree with `json.Marshal`, so a variable holding `"}`, `","admin":true`, `123` or `{"a":1}` stays one JSON string. Migration `0201` adds `custom_body` to `notification_channels` (webhook channels with a bound template only); the channel create and `PATCH` take it. The webhook driver sends a rendered custom body byte for byte, signs exactly those bytes and sets `X-Synapse-Body: custom`; the envelope is unchanged. The renderer that fills the body at send time is #1365, so no delivery uses a custom body yet. The console channel form has the opt-in for webhook channels.
- **Template resolution order and channel binding (#1371).** One resolver picks the template for a (channel, event type): the template bound to the channel, the tenant template for the event type, the tenant `*` template, the built-in (#1366; empty until it ships), then the fallback (the current raw rendering). Within each tier the locale is tried exactly, then `*`, then `en`; the locale is the channel's, else the tenant `default_locale`, else `en`. Migration `0200` adds `template_id` and `locale` to `notification_channels`, with a foreign key to the tenant's templates and a trigger that refuses a template of another family. The channel create and `PATCH` take `template_id` and `locale` (binding is not a destination change, so `manage_integrations` suffices; changes are audited). A bound template must be active, of the channel family, locale-compatible, and `*` or for the event type of every rule routing to the channel; a rule that routes another event type to a bound channel is refused with `400`. `GET /api/v1/notifications/channels/{id}/template-resolution?event_type=` previews the result, and the console channel form gains template and locale selects while the rule form shows the template each selected channel will use. `ResolveTemplate` is the entry point for the send-time renderer (#1365); deliveries do not use it yet.
- **Template version history, diff and rollback confirmation (#1375).** The template editor's **Version history** lists every version with who saved it and when, and pages past the newest 200 with `before`. It compares any two versions field by field, side by side, with removed lines on the left and added lines on the right (marked with a sign and screen-reader text, not only color); it opens on the version that renders against the latest, and `Changes in vN` shows what one version changed. Past the first page, the comparison and the rollback summary still measure against the version that renders (the template's own `active` and `latest`), `Changes in vN` reads a predecessor that is not loaded instead of comparing a version with itself, and an older page that answers after the history was reloaded is dropped. `Roll back to vN` now asks for confirmation, naming the version that stops rendering, the fields that differ and, for a draft or archived template, that it becomes active. Uses the #1370 routes; no API change. Part of EPIC #1327.
- **Template preview, without rendering yet (#1372).** `POST /api/v1/notifications/templates/preview` prepares a preview for a channel and a catalog event type without sending or storing anything. The sample is the event type's published fixture (now embedded in the API from `docs/guide/schemas/events`) or, with `event_id`, one of the tenant's stored events, projected through its builder. The template is what resolution would pick, a saved version of `template_id`, or unsaved `fields` (new text, or an unsaved edit of `template_id`) checked exactly like a save, so an engine rejection is the same `400` with field and line. `GET /api/v1/notifications/templates/preview/events?event_type=` lists the tenant's 20 newest events of a type, naming each without its data. Both need `manage_integrations`; a stored event also needs `view`, and another tenant's event is not found. Responses never carry event data, template context or template source and are never logged. Rendering is left to the send-time renderer (#1365) so preview and delivery share one path: until it lands the response has `"rendered": false`. Migration `0205` adds `notification_events_type_recent_idx` (built concurrently) for the recent-event listing. Part of EPIC #1327.
- **Template library and editor in the console (#1373).** **Settings → Templates** (`/settings/templates`, also linked from the Messaging group of the Integrations hub) lists the tenant's custom notification templates grouped by event type, then channel family, with status, language, latest version and the version that renders, filtered by event, family and status. The editor creates a draft for an event (or `*`), family and language, with one text area per field of the family; a variable picker lists the event's variables with description, data class and list cap in tooltips and inserts `{{.name}}` at the cursor (a `*` template offers only variables every event declares; an event without variables says so). It saves new versions, activates the latest, rolls back to an earlier version and archives. An engine rejection (`400`) appears under the field it names with its line and code; a stale revision (`409`) reloads the template, keeps the unsaved text and says so. A read-only built-in section with "clone to customize" pre-fills a new draft and shows an empty state until the default template set (#1366) provides built-ins. Loading, empty, error with retry, notifications-off and permission-denied states; users without `manage_integrations` see no controls. MSW mocks cover the template routes and the event catalog. Part of EPIC #1327.
- **Custom notification template API (#1370).** Tenants manage their own message templates under `/api/v1/notifications/templates`: list, get, create a draft, save a new version (`PATCH`), list versions, activate, roll back to an earlier version and archive. Every route needs `manage_integrations` (admin and integration_admin), takes the tenant from the session and is revision-guarded (`409` on a stale revision). Each non-empty field is compiled with the template engine against the variables the event type declares in the catalog, when it is saved and again when a version is activated; a `*` template is compiled against every catalog event type. A rejected field answers `400` with the field, event type, engine code and line, never the template source. Activating a template archives the key's previous active template in the same transaction and returns its ID. Every mutation is audited with the actor, key, versions, checksum and a diff summary of changed fields as `field:+added/-removed` line counts. The catalog declares no template variables yet, so only literal templates compile until the event builders declare them; class warnings for bound channels wait for channel data classes (#1360) and template binding. OpenAPI and `docs/guide/notifications.md` describe the routes. No console change; the editor follows in #1373. Part of EPIC #1327.
- **`integration_admin` role with the `manage_integrations` permission (#1358).** A tenant can let someone run its integrations without making them an administrator. `manage_integrations`, held by `admin` and the new `integration_admin` role, covers reading, testing, renaming, enabling, disabling, resuming and deleting notification channels, editing routing rules, reading delivery history and quarantined sources, the legacy alert test, enabling, disabling and archiving CI integrations, starting and cancelling their operations and editing bindings, reading, pausing, resuming and testing SIEM sinks, and listing source-control connectors. Creating a channel, integration, sink or connector, changing a destination's URL, host, secret, recipients, data class or private-network setting, replacing credentials and deleting a connector still need `administer`: a `PATCH` of a channel that changes its URL, secret or email recipients answers `403` for an `integration_admin`. `integration_admin` otherwise reads like `readonly`. Machine roles never hold the permission. The role is accepted by the user API, `SYNAPSE_OIDC_GROUP_ROLE_MAPPING` and the **Settings → Team** role picker, and its holders receive personal notifications like other human roles. Every notification channel and CI integration audit entry now records the actor and the destination masked to `scheme://host` (`mailto://` plus recipient domains for email); updates add `destination_changed` and the previous masked destination. The CI integration audit entries no longer record the full endpoint URL. Channels and integrations carry no data class yet (#1360), so none is recorded. Part of EPIC #1327.
- **Tenant-isolated inbound provider webhook plane (#1434).** A separately authenticated 1 MiB HMAC ingress route resolves an opaque endpoint to one enabled integration and tenant via a restricted PostgreSQL lookup; secrets are vault-sealed and allow 24-hour rotation overlap. Shared row-locked admission enforces per-endpoint rate limits and a hostile cross-tenant test protects the routing boundary. No human auth exemption, provider receiver or UI is added.

- **Syslog TLS SIEM sink (#1458).** Tenant administrators can stream existing
  audit and incident records as RFC 5424 messages over RFC 5425 TLS. Syslog
  destinations require `tls://host:port`; connections use the DNS-rebinding
  safe dialer, TLS 1.2 or newer, certificate and hostname verification, and no
  proxy. A completed frame write advances the cursor, but does not claim that
  the collector indexed the event, so replay can duplicate a frame. A sealed
  JSON credential can add a private CA or a matched mTLS certificate/key pair;
  it is never returned by the API.
- **Operator kill switch per notification channel type (#1362).** `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED` takes a comma-separated list of channel and provider types (for example `slack,email`) that no tenant may use. The API and the worker read the same value and check every entry against the notification driver registry at startup, so an unknown name stops the process. A disabled type is left out of the `notifications.channel_types` capability, which is now read from the driver registry instead of a fixed list, so **Settings → Alerting** stops offering it. Creating or testing a channel of that type answers `400` naming the type; an existing channel of that type can be renamed, switched off or deleted but not switched on or re-pointed, and the console marks it **Disabled by operator**. The worker cancels its queued deliveries with `provider_disabled` before connecting; the cancellation is not retried and is not a channel failure. Part of EPIC #1327.
- **PR decoration on GitHub Enterprise Server and self-managed GitLab (#1450).** A source-control connector can carry an optional API base URL (`https://<host>/api/v3` for GHES, `https://<host>[/<root>]/api/v4` for GitLab), set in **Settings → Connectors** or as `api_base` on `POST /api/v1/connectors`. Server-side decoration now resolves the credential for the host of the project's git source instead of a fixed SaaS host, and sends it only to that connector's API base. The base must be https, without credentials, query or fragment, on the connector's own host and port, and on the operator's `SYNAPSE_INTEGRATION_HOST_ALLOWLIST` (an unset allowlist admits no API base); the allowlist and private-network rules are checked on save and before every request. The token is sealed together with the base, so a database change to the base leaves it undecryptable. A connector without a base keeps the public SaaS APIs. Bitbucket Data Center is not supported yet and a Bitbucket API base is refused. Adds the `scm_connectors.api_base` column (migration `0197`). Part of EPIC #1327.
- **Store for tenant notification templates with append-only versions (#1369).** Migration `0195` adds `notification_templates`, the head of a template keyed by event type or `*`, channel family (`chat`, `email`, `pager`, `ticket`, `webhook`) and locale (`en`, `vi` or `*`), and `notification_template_versions`, one row per version holding the source of each content field of the family. Both tables have forced row-level security. A partial unique index allows one `active` template per tenant and key, and a trigger refuses any update or delete of a version, so a rollback activates an earlier version instead of rewriting one. A template's key never changes and a template with versions cannot be deleted; it is archived. `ports.NotificationTemplateStore` has PostgreSQL and in-memory implementations that pass one shared conformance suite: templates start as drafts, a new version does not change what renders until it is activated, and activating a template archives the key's previous active template in the same transaction. A concurrent activation that would leave two active is refused as a conflict. Edits are revision-guarded, fields are capped at the template engine's 16 KiB source limit, and errors never echo template text. The routes are the custom notification template API (#1370) above; the console editor follows in #1373. Part of EPIC #1327.
- **Notification channels pause themselves after repeated permanent failures (#1464).** The worker counts consecutive final failures a channel owns (`destination_blocked`, `smtp_destination_blocked`, `channel_config_invalid`, `smtp_recipient_invalid`, HTTP 4xx other than 408 and 429, SMTP 5xx other than the AUTH replies 530, 534, 535 and 538, which describe the shared relay credential). A delivered message resets the count; retryable failures (network errors, 408, 429, 5xx, SMTP 4xx) and operator-side failures neither add nor reset. At `SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD` (default `5`, `0` never pauses, at most `100`) the channel pauses: its queued deliveries are cancelled with `channel_paused`, new events skip it, a test returns `409`, and enabled tenant administrators get one mandatory in-app `notification.channel_paused` notice per pause that names the channel and failure code but never the destination. Administrators resume from **Settings → Alerting** or `POST /api/v1/notifications/channels/{id}/resume` with the current revision; pauses and resumes are audited and kept in an append-only, tenant-isolated history (`GET /api/v1/notifications/channels/{id}/health-events`, migration `0196`). Channels now return `health` (`state`, `paused_at`, `paused_reason`, `consecutive_failures`, `last_failure_code`, `last_failure_at`), and the Integrations hub shows a paused channel as **Paused**. A pause does not bump the channel revision, so an edit in progress still saves.
- **Durable SIEM streams for audit and incident events (Epic #1327).** Tenant administrators can add a Splunk HEC or Elasticsearch sink from Settings. Export is at least once, with a per-tenant cursor, a fenced worker lease, and a stop on a broken source chain. Splunk success requires a zero HEC code. Indexer acknowledgement is optional and explicit. Elasticsearch advances only a contiguous bulk-item prefix. OCSF 1.5.0 incident, detection, and vulnerability findings are emitted when the source has the required fields; otherwise the record is sent as a versioned Synapse envelope instead of being quarantined. Historical backfill does not recapture identities removed by retention. Secrets stay sealed, and legacy v1 audit rows are not described as covered. Real Splunk, Elasticsearch, and browser screenshots are not part of this change.
- **Notification event catalog API (#1340).** `GET /api/v1/notifications/event-types` serves the `EventSpec` catalog to any member with view access: each event type's label, accepted rule filters, maximum data class, template variables (with a list cap) and its mandatory and operator-only flags. The response carries no tenant data. The routing-rule form in **Settings → Alerting** now reads its event list and filter fields from it instead of a hard-coded list, so it offers only rule-eligible types and hides fields the selected type cannot match, such as an engagement scope on `fleet.agent.offline`. Rule and delivery-history labels come from the same catalog. Part of EPIC #1327.
- **Integrations hub (#1463).** **Settings → Integrations** now opens one hub grouped by capability: CI/CD, Source control, Messaging, Ticketing, Documentation and SIEM. Each card shows health, last success, last error and a test action when its API exposes them: CI/CD from the integration's operation history, Messaging from the channel's recent deliveries. Source-control connectors expose no health or test yet, so those fields read "Not reported by this integration". A capability switched off shows "Off" and names its switch; `ticketing` and `docpublish` (planned) show "Not available yet". SIEM links to its settings page for destination management, stream status and connection tests when the sink API is available. Tests and source-control, messaging and SIEM administration stay administrator-only. The CI/CD management page moved to `/settings/integrations/ci`.
- **Notification, ticketing and documentation publishing capabilities (#1350).** `GET /api/v1/capabilities` now reports `notifications` (`SYNAPSE_NOTIFICATIONS_ENABLED`) and `notifications.channel_types`, whose `values` list the channel types this build can deliver to (`webhook`, `slack`, `email`). It also lists `ticketing` and `docpublish` as `planned`: disabled, with no switch, because they are not in this build yet. **Settings → Alerting** reads the `notifications` capability instead of treating a `404` from the channel list as "not enabled", names the switch that turns notifications on, and offers only the advertised channel types.
- **Tenant language and time zone (#1359).** Administrators set the tenant's default language (`en` or `vi`) and IANA time zone in **Settings → Language & time zone**, or through `GET`/`PUT /api/v1/tenant/settings`. The zone is validated with `time.LoadLocation` and stored by name, so daylight saving is resolved when a message is rendered; `Local` and offsets are refused. Saves are revision-guarded and audited. The settings live in a new `tenant_settings` table (migration `0191`) with forced row-level security, and a tenant that never saves them reads the defaults (`en`, `UTC`). A `TenantLocale` read port gives the send-time render and digests the parsed values, and falls back to the defaults instead of failing. The API and worker binaries now embed the IANA time zone database, so validation does not depend on the image's `/usr/share/zoneinfo`.
- **PR decoration switch on the project page (#1456).** `PUT /api/v1/projects/{key}/decoration` had no console caller, so turning on pull-request decoration meant a hand-written API call. The project header now shows a **PR decoration** switch that reads the stored `decorate_pull_requests` value and saves the change through that route. It stays disabled for roles without the operate permission and while a change is saving; a refused change is shown on the page and the switch keeps the stored state. Decoration is still off for every project until someone turns it on. Part of EPIC #1327.
- **Azure DevOps PR decoration (#1454).** Azure Repos pull requests receive a Synapse quality-gate status and one marker-owned summary thread, updated idempotently on reruns. The Azure DevOps PAT is resolved for `dev.azure.com` through tenant-scoped, sealed SCM connectors; other forges and scan gate verdicts remain unchanged.
- **Versioned notification event schemas and producer-backed drift coverage (#1411).** Nine v1 JSON Schemas and fixtures document every catalog event. Go wire round-trips and producer tests guard the actual tags and payloads; PostgreSQL integration assertions validate all three capture-trigger payloads before polling as well as emitted events. Missing, stale, or invalid contracts fail the drift guards, and MkDocs documents the version policy.
- **Azure Pipelines integration and CLI detection (#1455).** Read-only Azure DevOps Build API 7.1 definition discovery and bounded run polling, stable numeric identities, lifecycle normalization, credential-safe errors and contract tests. `synapse-cli` detects Azure Pipelines environment variables, synthesizes a safe run link and avoids synthetic pull-request merge commits.
- **Operators can limit which hosts self-hosted integrations reach (#1356).** `SYNAPSE_INTEGRATION_HOST_ALLOWLIST` lists the hosts (`host`, `host:port`, `*.domain` or an IP literal) a self-hosted integration such as Jenkins may be saved with and connect to (SaaS providers such as Azure Pipelines keep their pinned vendor host), and `SYNAPSE_INTEGRATION_PRIVATE_CIDRS` limits private-network integrations to given private-use ranges. Both are checked when an integration is saved and again when its adapter is built, before any connection, and the dialer applies them to every connection. Turning `SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK` off now also stops integrations saved while it was on from reaching private addresses; before, the stored per-integration flag alone decided. Invalid values stop startup with an error that names the variable. The response-URL origin check Jenkins already applied is now a shared helper for later self-hosted providers.
- **Transactional notification outbox for producers (#1342).** `ports.NotificationOutbox.Append` writes a `notification.SourceRecord` to `notification_source_records` inside the caller's tenant transaction, so the record commits or rolls back with the business write it describes. It refuses to run outside a tenant transaction or for another tenant, is idempotent on the source key, and keeps the capture triggers' rule of dropping records dated before the tenant activated notifications. Postgres and in-memory adapters share one conformance suite (`internal/testutil/notificationoutboxtest`).
- **In-memory notification repository and source (#1342).** `memory.NotificationRepository` and `memory.NotificationSource` implement the notification ports without PostgreSQL: channel and rule administration with revision checks, the per-tenant caps and reference checks, rule matching, idempotent fan-out with the same stable IDs, delivery listing, the delivery attempt loop with job claim fencing and the delivery rate limits, the three cancellation reasons of a channel change, channel pause and resume with their history, and projection of outbox records after the tenant is activated, with quarantine of a record that cannot be projected and one budget per tick. A 17-case contract in `internal/testutil/notificationconformance` runs against both the memory and PostgreSQL adapters. The scan, SLA and fleet relevance re-checks, the personal inbox projection and delivery audit intents remain PostgreSQL-only and are documented on the type.
- **Private worker delivery health metrics (#1465).** The notification worker exposes bounded Prometheus sent/failed/dead-letter counters, attempt latency, oldest pending age and built-in content fallback counts per fixed channel family and outbound provider. Pending age is recomputed through tenant-scoped PostgreSQL reads; failed scrapes report an error rather than stale ages. No recipient, destination or tenant data is used as a metric label. Helm can explicitly enable a separate worker-only metrics Service with restricted monitoring-namespace ingress; it remains disabled by default.
- **Trusted console deep-link builder (#1348).** `SYNAPSE_PUBLIC_BASE_URL` falls back to the OIDC frontend URL, and the API and worker reject unsafe origins. An immutable typed builder emits HTTPS finding, scan, engagement and incident links without changing messages or UI; it also rejects malformed ports, Unicode format characters and double-encoded path segments.
- **Self-service verified email contacts for personal notifications (Epic #1327).** Human users can add and verify private email destinations from My profile. Challenges are single-use, rate-limited and queued atomically with encrypted codes; the existing SMTP worker delivers them. Signed OIDC `email_verified: true` claims import a provider-managed contact only after issuer/subject account resolution, and later unverified claims revoke it.
- **Canonical finding assignee identity for personal routing (Epic #1327).** Findings retain their legacy assignee label and gain a nullable tenant-scoped user reference. Upgrade resolves exact IDs and unique names, leaves ambiguous labels for **Settings → Assignee review**, and bridges old free-text writes so they cannot leave a stale recipient. Finding and ownership screens now offer searchable user pickers. The review page shows the unresolved label and links to the finding; it does not invent a user for that label.
- **Searchable engagement and team scope on notification rules (Epic #1327).** Routing rules no longer ask an administrator to paste raw engagement or team IDs. The pickers search the existing list APIs, keep the stable ID next to the name, page through results, and preserve a saved ID that is archived or absent from the current directory until it is explicitly removed.
- **Personal inbox, preferences, and mandatory destination notices (Epic #1327).** A signed-in human can read, filter, and mark their own notifications, and can set inherit, enabled, or disabled where structured personal delivery is supported. Other framework events and personal Slack/Teams delivery are shown as unavailable. The bell lives in the application header. Canonical assignees and ownership team members are the only personal recipients; mentions, approvers, and engagement leads stay unsupported. Creating a webhook or Slack destination, or changing its host, writes one in-app notice for enabled tenant admins in the same transaction. The notice is keyed by channel revision, so a later return to a previous host notifies again, while secret-only rotation and path-only edits stay quiet. The notice shows the scheme and host. Personal email uses the verified contact version from projection time and is not retargeted if that address changes. Disabling a user consumes outstanding verification challenges. Replaying a stored event still honors the inbox retention tombstone.

### Deprecated

- **`SYNAPSE_ALERT_WEBHOOK_*` legacy incident webhook, removal planned for 0.4.0 (#1347, EPIC #1327).** Tenant `incident.created` notification rules replace the deployment-wide, best-effort webhook. The API and worker log a startup warning while `SYNAPSE_ALERT_WEBHOOK_URL` is set, without logging the URL, and `POST /api/v1/alerts/test` is marked deprecated in the OpenAPI contract. `GET /api/v1/capabilities` reports a `legacy_alert_webhook` boolean so the console can warn about it; it never returns the URL.

### Changed

- **Template variables carry display names, and workers can compose captured events (#1344).** The pollers now read the source rows and fill the variables that were declared but empty: `engagement_name`, `project_name`, `finding_title`, `failed_conditions`, `asset_name`, the old and new team and assignee names, and `target`, the scan target without credentials, query or fragment. Workers can also compose the data of a captured scan, quality gate or incident record that carries only its identity, key for key the object the capture trigger writes, so the webhook body is unchanged. The trigger itself is unchanged in this release: it keeps writing the data until every running worker can compose it, and moves to identity-only capture in a later, separate migration.
- **New notification event and channel types no longer need a schema change (#1341).** Migration `0190` replaces the enum CHECKs on `notification_channels.channel_type`, `notification_deliveries.channel_type` and `notification_rules.event_type` with shape checks (`^[a-z_]+$` and `^[a-z_]+(\.[a-z_]+)+$`), and `notification_events.schema_version` accepts any version from 1. The domain accepts an event version up to the one its catalog entry declares. The migration also adds the columns later integration work writes: `schema_version`, `subject_kind`, `subject_id` and a `context` snapshot on source records, the same subject and context columns on events, `remote_ref` and `template_ref` on deliveries, and `template_ref` on attempts. All default to empty values, so existing rows and the current code are unaffected. Rolling back fails while rows with a type outside the old lists exist, instead of dropping them.

### Removed

- Removed the unused `notification.Service.Publish` shortcut and its repository port, so notification producers use transaction-scoped fan-out. The API's notification administration service no longer receives a delivery sender; API SMTP remains for verified contacts and personal inbox mail, and worker delivery and targeted channel tests are unchanged.

### Fixed

- **Ownership notification rules can be edited and toggled from the console again.** The rule update request left out `team_ids` and `all_teams`. Because the server replaces the whole rule, every save or enable/disable of a `finding.ownership_changed` rule failed with "choose team IDs or explicitly subscribe to all teams". The console now sends the team scope with every update.
- **`incident.created` rules deliver while the legacy alert webhook is set (#1347, EPIC #1327).** The worker used to mark captured incidents processed without publishing them whenever `SYNAPSE_ALERT_WEBHOOK_URL` was configured, so `incident.created` rules were saved but never fired. The worker now always projects `incident.created`. While the legacy webhook stays configured, each incident is delivered to both the legacy URL and the rule's channels. The two paths are not deduplicated against each other. The rule form shows this warning for `incident.created` and requires an acknowledgement before saving. Incidents captured while the worker suppressed them are not replayed.
- CI imports now transition to succeeded only after their analysis and audit are accepted. Rejected imports cannot enqueue false `scan.completed` notifications, and pending scan notifications recheck the job status before delivery. Overlapping CI imports no longer occupy the single running server-scan slot.
- Scheduled integration polling now selects only registered providers with the `read_runs` capability before applying the per-tick dispatch limit, so write-only providers cannot starve Jenkins polling. Both memory and PostgreSQL stores enforce the provider filter.
- **Notification rules that could never match are rejected, and stored ones are disabled.** Every notification event type is now declared once in an `EventSpec` catalog (`internal/domain/notification/catalog.go`). For each type the catalog states its schema version, its subject, whether it carries an engagement, severity, team or lead time, the rule filters it accepts, its maximum data class and whether it is mandatory. Rule validation and matching now read the catalog instead of branching per event type. As a result, `engagement_ids` is now rejected for `quality_gate.failed` and `fleet.agent.offline`, because their producers never set an engagement; until now such a rule was accepted and then never fired. Migration `0185` disables stored rules of that shape, sets their `disabled_reason` to `engagement_filter_unsupported` (the rules API now returns this field), and keeps their engagement list. To re-enable such a rule, remove the engagement scope and save it. Part of EPIC #1327 (#1339).
- **A queued delivery no longer sends to a channel's old destination or under its retired secret (#1352).** A delivery is bound to the channel's `channel_version` when it is projected, and the worker opens that version's sealed configuration at send time without revisiting it. Updating a channel's destination, or rotating its secret, now cancels that channel's `pending` and `retrying` deliveries with `destination_changed`, the same way disabling or deleting it already does; a delivery whose attempt has started is left for that attempt to finish. Postgres only: no memory `NotificationRepository` exists yet to mirror it in.

## [0.2.4] - 2026-09-28

### Fixed

- **Deleting a project answered 500 when it was linked to a business asset.** `business_asset_projects` holds that link with `ON DELETE RESTRICT`, so `DELETE /api/v1/projects/{key}` raised SQLSTATE 23503, which no branch classified and the handler could only report as `internal error`. The link is the project's own side of the relationship, replaced wholesale on every save and carrying no version, so the delete now takes it and the business asset itself survives. The three relations that merely reference a project (an assessment engagement, an assessment cycle's frozen boundary, a published ownership-policy version) refuse the delete with a 409 that names the record and what to do about it, and an unclassified foreign key now reports the relation that blocks it rather than an internal error.
- **"Not retained" never said how to retain it.** A pipeline scan records results without files, so the Code view of a CI-pushed analysis read `This captured file is unavailable: Not retained.` and stopped there, while the remedy is a flag the message never named. Each reason now says what it means for the reader: the retention case names `--push-source` and the `synapse-cli publish-source --analysis <id>` that completes an analysis already recorded, and a failed capture, an oversized file and a non-UTF-8 file each say so in their own words.
- **The Code view reported captured source as "not retained".** The control-plane image points `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR`, `SYNAPSE_PROJECT_UPLOAD_DIR` and `SYNAPSE_ENGAGEMENT_SOURCE_DIR` at `/var/lib/synapse`, the chart mounted that as a per-pod `emptyDir`, and `values.schema.json` requires at least two API replicas. Source captured by one replica was therefore invisible to the other and lost on restart, and the file list still advertised it because the manifest lives in Postgres. `api.persistence` binds a shared claim, the render refuses several replicas on pod-local storage with the symptom and the ways out (`api.persistence.acknowledgeEphemeral=true` keeps the old behaviour), and the error now says the artifact is missing from this server's storage instead of naming a retention setting that was never the cause. It answers 503 rather than 410, because a retry that reaches the replica holding the capture succeeds.

## [0.2.3] - 2026-09-27

### Added

- **A pipeline scan can record its security findings on an engagement.** `--server --project` recorded a code-quality analysis and the security findings of the same run had no destination, so an engagement stayed empty while CI was green. `--engagement <id>` now posts them through `POST /api/v1/engagements/{id}/sarif`, the server's own ingest path, so they are deduplicated against first-party findings and the refusals and coverage gaps the server decided are reported rather than hidden. `--asset <id>` binds them to a business asset. The two destinations are independent: `--server` asks for `--project`, `--engagement`, or both.
- **A pipeline can record test coverage.** The analysis payload has carried a `line_coverage` field all along and the scan subcommand had no way to fill it, so a pushed analysis showed no coverage and a managed gate could not evaluate a coverage condition. `--coverage <file>` parses lcov, cobertura or jacoco with the same parser `gate --coverage` and the console's upload use.
- **An image scan can reach the console.** `--server` refused `--image` outright, because a project analysis carries measures and ratings that mean nothing for an image, so a pipeline that builds and scans an image had no way to record anything. That reason belongs to the destination: `--project` still refuses `--image` and still needs `--mode full`, while `--engagement` accepts both, since an ingest is findings and an image scan produces those. `--push-sbom` additionally imports the generated CycloneDX document so the image's package inventory shows beside the findings; it is opt-in because the server keeps one active imported SBOM per engagement. Findings land under the engagement's existing Imported tab, which already names the tool and rule behind each one.
- **`--push-source` uploads the scanned tree with the analysis.** A CI-pushed analysis reported source as unavailable with the reason `not_retained`, because the CLI pushes results and not files and only a server-side git or archive acquisition retains source; the `publish-source` subcommand could do it afterwards against an analysis id, which a pipeline had no reason to know. The flag does it in the same run, best-effort: the analysis and its gate are already recorded by then, so a failed upload warns and names the retry instead of failing the build.
- **A code-quality project can be deleted from the console.** `DELETE /api/v1/projects/{key}` has existed since the route table was written, and nothing in the dashboard called it, so a project could be created and never removed. The control is on the project detail page rather than on a card in the grid, because a delete takes the project's analyses and their history with it; it confirms with the project key and is disabled while an analysis is running.

### Fixed

- **Every deep link in the dashboard 404s on reload.** The published `synapse-web` image shipped nginx's own sample `default.conf`, PHP comments and all, because the `production` stage of `deploy/Dockerfile.web` copied the built SPA and never replaced the config; `deploy/nginx/compose-dashboard.conf`, which does carry the `try_files` fallback, only reached the `compose` stage. Reloading `/settings/team`, or pasting the link, therefore returned nginx's 404 for every route except `/`. The stage now ships `deploy/nginx/dashboard.conf`: `try_files $uri $uri/ /index.html` for routes, a separate `/assets/` location that answers a missing hashed asset with a real 404 instead of HTML, immutable caching for those hashed files, and `no-cache` on the shell so a deploy is picked up.
- **The migration Job could not be constrained on a mixed-architecture cluster.** `templates/migration.yaml` copied only `topology.kubernetes.io/region` out of `api.nodeSelector`, so the Job inherited no architecture constraint and the scheduler was free to place it on an arm64 node, where the amd64-only control-plane image cannot be pulled (`no match for platform in manifest`). `migration` in `values.schema.json` accepted nothing but `resources`, so there was no values path to correct it. The Job now inherits `api.nodeSelector` and `api.tolerations` whole, and `migration.nodeSelector` / `migration.tolerations` override them when the Job belongs somewhere else.
- **A non-zero vulnerability-intelligence interval crash-looped the API.** Both `vulnerabilityIntelligence.maintenance.interval` and `syncSchedulerInterval` require `SYNAPSE_LEADER_ENABLED`, refused in two separate places, and the chart modelled neither the flag nor any leader setting, so the only route was `extraEnv`. The API now renders the flag when either interval is non-zero; an install that leaves both at the default `"0"` is unchanged.
- **The migration Job's role grants needed two privileges nothing documented.** After applying the schema the migrator hardens the runtime role with `ALTER ROLE … NOINHERIT` and a revoke, and PostgreSQL 16 permits that only when the migration role holds `CREATEROLE` and `ADMIN OPTION` on the runtime role. Creating both roles as the superuser leaves admin with the superuser, so the Job applied every migration and then exited with `permission denied to alter role (SQLSTATE 42501)`, which reads like a schema failure. `docs/guide/deployment.md` now states the two grants, and the error names them.
- **Three reconcilers logged an error a minute on a healthy install, and four more listings paid for the same row silently.** Migration 0002 seeded a `tenants` row with an empty id for the original single-tenant mode, `ListTenantIDs` returned it, and the response, fleet-audit and detection reconcilers each rejected it on every pass. It cannot be reconciled: `WithTenant` maps an empty id to NULL, which RLS denies, and 0129 already backfilled the rows that used to carry it. Every one of the seven tenant listings in the postgres package now filters it, not just the one the report reached: `JobQueue.Claim` and `AggregateJobQueueStats` were spending an RLS-denied round trip on it per worker poll, and `ListPromotionReconciliationScopes` opened a transaction for it per pass without logging anything. The per-loop guards are now a debug skip, and a test fails when a listing drops the filter.
- **The sticky engagement tab bar was transparent.** `bg-secondary-subtle` names no token: the theme defines `--color-bg-secondary` and friends, so Tailwind emitted no rule and a `position: sticky` element had no background while looking styled in the source. The class was inert in six places, including the main content area and four code-quality panels, and all six now use `bg-secondary`. A test on the tab bar fails if the class stops resolving to a defined token.
- **`go mod graph` ran in every scan where it could only fail.** `SYNAPSE_GOMODGRAPH_ENABLED` defaults to true and neither the published image nor a stock CI runner carries a Go toolchain, so each scan recorded a failed step and silently lost the transitive half of the Go dependency graph. The composition root now checks for the binary once and says so at startup instead. The field comment also claimed "off by default", which it never was.
- **`privileged: false` was unreachable for the in-cluster egress broker.** The broker mounts `/run/netns` with `mountPropagation: Bidirectional`, which the kubelet allows only on a privileged container, so the capability-scoped default rendered a DaemonSet the API server rejects outright. A render guard now refuses that combination with the reason, and the values comment no longer describes `privileged` as a last-resort escape hatch.
- **A libpq keyword/value DSN failed the response role-separation check.** `postgresDSNUser` parsed with `url.Parse` only, so a `host=… user=…` DSN, which `pgxpool.ParseConfig` accepts and which therefore works on every other code path, was rejected with "DSN has no user" as soon as `responseExecution` was enabled. Both forms are accepted now, including libpq's single-quoted values.
- **`POST /api/v1/projects` rejected a missing source with a message naming no field.** "project source value is required" named neither `source_binding` nor the shape it needs; the error now names both.

### Changed

- **The pods' scratch volumes are bounded.** `/tmp`, where a scan stages a clone, an extracted archive or an image layout, and `/var/lib/synapse` were unbounded `emptyDir`s, so one oversized target could fill a node's ephemeral storage and have the kubelet evict the pod. Both now carry a `sizeLimit` (`api.scratch`, `worker.scratch`, `web.scratch`), so the pod is evicted alone and the scan fails instead. `scan.maxWorkspaceBytes` exposes the acquirer's own 2 GiB cap, which the chart never rendered, so the two can be set consistently.

## [0.2.2] - 2026-09-27

### Added

- **The release publishes every image the deploy artefacts reference, not only the CLI.** Two releases shipped with `deploy/helm/synapse/values.yaml` pointing `image.repository` at `ghcr.io/kkloudtarus/synapse` and `web.image.repository` at `ghcr.io/kkloudtarus/synapse-web`, and `deploy/k8s/` naming `ghcr.io/kkloudtarus/synapse-agent` and `ghcr.io/kkloudtarus/synapse-cluster-agent`, while the release workflow built and pushed `synapse-cli` alone. A `helm install` therefore could not pull an image that exists, and the two Kubernetes agent manifests referenced images that had never been built. The release now builds and pushes five images from a matrix, one row per reference, so an image nobody built is a red job rather than a pull that fails in a cluster months later: `synapse` (the control plane: api, worker, migrate, the egress broker and the sandbox helpers at the `/opt/synapse` paths the chart's commands name, linux/amd64 because the seccomp filter and bubblewrap require it), `synapse-web`, `synapse-agent`, `synapse-cluster-agent` and `synapse-cli`. The two agents had no Dockerfile at all; `deploy/Dockerfile.agent` adds one with a target each, distroless and non-root, which is what the DaemonSet already required.
- **The control-plane image reports the release it is running.** `deploy/Dockerfile` embedded no version, so `synapse-api` in a published image reported the build-time default. The fleet agents compare their own version against the server's for skew, which made that comparison meaningless. The release tag is now embedded in all fifteen binaries the image carries.
- **The release archive carries the migrator and the agents.** `synapse-migrate` was in no archive, so an operator running the control plane outside Kubernetes had no way to migrate before deploying, which is the documented order. The agents were absent too, while the archive's own comment claimed the suite contained them. All three now build and ship, the agents linux-only because that is where they deploy, so the Linux archives carry nine binaries and the darwin and windows archives seven; the archive declares that asymmetry deliberately rather than building a Windows agent that has nowhere to run.

- **A source-repository benchmark is published.** `docs/guide/source-repository-benchmark.md` records what Synapse, Trivy, gitleaks and OSV-Scanner each find on seven public repositories across six ecosystems, the normalisations that make the counts comparable, and the one measured gap that is not closed.
- **`--sarif-out <file>` writes the SARIF to a file and leaves stdout for the human report.** `--sarif` owns stdout, so the documented pipeline snippet redirected it into a file and the job log kept nothing but the gate's exit code: a failed build said `12 finding(s) at or above high` and did not say which twelve. The GitHub Action now uses the new flag, probing for it so a pinned older binary still works. `--help` and `-h` print the usage and exit `0` instead of being taken as the path to scan.
- **Every rule in a SARIF report now carries a link, a description and a fix.** `helpUri` was emitted only for `CVE-` ids, so a SAST, secret, IaC or quality alert arrived with an id, a title and a level and nothing a reader could act on, while the published catalog held the description, the rationale and the remediation for all of them. Each rule now exports `fullDescription` (what the rule checks), `help` in text and markdown (why it matters, then the remediation), `helpUri` (the rule's own CWE page, or the coverage matrix for a rule that declares no CWE), and `properties.tags` carrying the language, CWE and OWASP tags a code-scanning UI groups by. An advisory is not in the catalog, so it takes its `fullDescription` from the advisory summary the finding already carries and its `help` from the release that fixes it, and it keeps its own NVD link. A test asserts every catalog rule resolves to a description, a remediation and an `https` link, so a new rule cannot ship without them.
- **Every advisory id family carries a link, and a denied license is no longer a security rule.** Only a CVE id produced a help URI, so a GHSA, Go, PyPI or Rust advisory arrived with nowhere to read about it; those now link to the GitHub advisory, `pkg.go.dev/vuln` and `osv.dev`. An advisory with no fixed release had no remediation at all, which is the case that most needs one, so its help now says no fixed release exists and names the actions that remain. A denied license carried `security-severity` and arrived in the security view beside the advisories; it is a compliance obligation, so it now carries a `license` tag, no `security-severity`, the SPDX reference and its own remediation.
- **The scan report separates security findings from code-quality ones, and so does the SARIF.** The promoted count was one number, which a few hundred maintainability findings dominate: on one real repository 368 of 750 findings were style rules, so a reader had no way to see the 96 advisories behind them. The report now breaks the count into `security [sca, sast, secret, misconfig]` and `code quality [quality, reliability]`. In SARIF, a security rule carries `security-severity` and the `security` tag while a quality or reliability rule carries neither, only `problem.severity` and its own category tag, which is what stops a code-scanning UI from filing a long-function warning as a vulnerability. Both are still reported; only the classification changed.

### Fixed

- **A Terraform egress rule that declares its direction with an attribute is no longer reported as open ingress.** `aws_security_group_rule` says `type = "egress"` rather than nesting an `egress` block, and the resource type names no direction, so an allow-all egress rule was reported as a network rule open to the internet at high severity instead of open egress at medium. On one Terraform module repository all five open-CIDR findings were egress rules written that way, and two of them carried the higher severity. The enclosing block is now read for a `type` or `direction` attribute, and the walk stops at the brace that closes that block so a neighbouring rule's direction cannot be read by mistake.
- **A Terraform condition that REFUSES `0.0.0.0/0` is no longer reported as allowing it.** `terraform-open-cidr` matched the literal anywhere in a line, which made a guard and a hole indistinguishable: `condition = !contains(var.allowed_cidrs, "0.0.0.0/0")` in a variable validation, and the `error_message` naming the range it rejects, were both reported as a security group open to the internet. The literal must now be the value assigned to an attribute a provider actually reads to decide what a rule allows (`cidr_blocks`, `cidr_ipv4`, `source_ranges`, `source_address_prefix`, `remote_ip_prefix` and the rest), tracked across a list that spans several lines. Anchoring on the attribute name also excludes `destination_cidr_block = "0.0.0.0/0"`, which is an ordinary default route on `aws_route`. The attribute is stronger evidence than the resource type, so it replaces the old `security_group`/`firewall`/`ingress` type check, which had been missing `azurerm_network_security_rule` entirely; direction now comes from the attribute too, so GCP's `destination_ranges` reports open egress rather than open ingress.
- **A Blade template's JavaScript is no longer read as PHP.** A Laravel Blade template is named `.blade.php` and carries no `<?php` tag, so the lexer's tagless mode treated the whole file as executable PHP. Every JavaScript template literal in a `<script>` block then matched PHP's backtick shell-execution operator: on one real repository that was **18 CRITICAL findings**, each one an ordinary `` axios.post(`/api/${id}`) `` or `` console.error(`…${id}`) ``. Blade is now lexed as the template it is, with PHP opened by `@php … @endphp`, `{{ … }}`, `{!! … !!}` and `<?php`, and `{{-- --}}` masked as a comment, so the PHP a Blade file really contains stays scanned while the HTML and JavaScript around it does not.
- **A browser request is no longer reported as server-side request forgery.** `ssrf-fetch-user-url` was suppressed only in files that mentioned `window.` or `document.`, which a Vue single-file component usually never does: 20 findings on one real repository sat in `.vue` files where the request is made by the reader's own browser. A single-file component (`.vue`, `.svelte`, `.astro`) is now browser context by construction, and so is the JavaScript inside a `<script>` element of a server-rendered template, which covered a further 16 findings in Blade templates. Server-side PHP with no `<script>` element is unaffected.
- **Style findings no longer crowd a security weakness out of a file.** The per-file finding budget was one counter shared by both classes, so a file whose formatting issues filled its share of 50 stopped being scanned: on one real repository a file reached the cap with 50 maintainability findings, and a `shell_exec` on user input below that point was dropped for want of budget spent on formatting. The budget is now per class, and a full quality bucket drops that finding and keeps scanning instead of ending the file. The tree-wide caps are unchanged, so the report does not grow.
- **A credential keyword no longer binds to the next line's attribute.** The whitespace between a keyword and the separator that assigns it could cross a newline, so `:tokens="tokens"` on one line bound to `:available-permissions="availablePermissions"` on the next and reported `available-permissions=` as a hardcoded secret, in a Vue component containing no credential at all. A keyword and its separator are always on one line, so only horizontal whitespace is admitted between them. The whitespace AFTER the separator still crosses a newline, because that is how a formatter breaks a long line, and the shapes that matter on one line (a quoted YAML key, a bracketed config key, Go's `:=`) are pinned by tests.
- **An empty credential key no longer captures the next line as its value.** The whitespace between a key and its value may cross a newline, which is how a JSON formatter breaks a long line, so a key with an empty value reached past its own line: `CAPTCHA_H_SECRET=` followed by `CAPTCHA_H_TIMEOUT=5` reported the timeout as a hardcoded secret, and a line below the key that set it. Three of those sat in one env template on a real repository. A captured value that is itself an identifier followed by `=` is another assignment, not a value, and a base64 value carries `=` only as trailing padding, so nothing real is refused. A credential a formatter moved onto the following line is still reported.
- **A documented GCP key format is no longer reported as a service-account key.** The rule matched `"type": "service_account"` on its own, which every page explaining how to paste a service-account JSON carries: on one repository that was 10 findings across driver docs, supported-database data and an engine spec, each beside a `"private_key": "..."` ellipsis. A real key file carries PEM material in that field, so the marker and the material are now both required.
- **A documented connection-URI template is no longer reported as a leaked credential.** A database's own documentation gives the URI shape with the parts named, so `postgresql://<UserName>:<DBPassword>@<Database Host>/<Database Name>` matched the connection-string rule: on one repository that was 234 of 267 secret findings, almost all of them in docs pages, and the two largest files contributed 49 each. A password component that is a substitution placeholder (`<NAME>`, `{name}`, `${NAME}`, `%(name)s`, `$NAME`) is a documented shape rather than a credential. The other documented shape names the parts with the words themselves, and `postgres://user:password@host/db` in a driver docstring was a further 65 findings; both components must be one of those self-describing words for the line to be read as grammar, so `admin:password` stays reported. A connection string carrying a real account or a literal password is still reported.
- **A webfont source and a codec alphabet are no longer reported as secrets.** A font is served under a content hash, so `src: url(/fonts/UcC73FwrK3iLTeHuS_fvQtMwCp50KnMa25L7W0Q5n-wU.woff2)` carries a 44-character high-entropy token by design: two stylesheets produced 20 of one repository's 26 secret findings, where gitleaks reported one. CSS names a location with `src:` and `url(` rather than an attribute, so both join the resource-path indicators. Separately, a base64, base32 or base62 alphabet has maximal character variety and clears any entropy floor by construction, and one sits in a vendored polyfill in most JavaScript repositories; a candidate that is a contiguous run of one of those ordered tables is a codec constant. A shuffled alphabet of the same characters is exactly the shape of a generated secret and is still reported.
- **A CDN asset URL is no longer reported as a secret.** A high-entropy path segment is how an avatar or a fingerprinted asset is addressed, so `pbs.twimg.com/profile_images/<18 digits>/<8 mixed-case chars>_400x400.jpeg` cleared the keyword-free entropy floor six times in one repository, where gitleaks reported nothing. A URL is a location, so `://` joins the resource-path indicators and the media and font extensions join the non-credential extension list. Both halves are still required, so a high-entropy value on a URL line that carries no asset extension is still reported.
- **A base64-encoded certificate is no longer reported as a secret.** The decode pass finds a credential carried inside an encoded value, and its contract is that a hit needs a real detector with its distinctive keyword to fire on the decoded bytes. The keyword-free entropy rule ignored that, and decoded bytes are high-entropy by construction: an EKS cluster's base64 CA certificate decodes to a PEM whose DER body is a perfect high-entropy token, so one Terraform module repository reported 19 such findings, one per rendered fixture, for a value that is public by definition, where gitleaks reported none. The pass now skips keyword-free rules, and it masks a decoded PEM block's body the way the file path already did, so one key carried inside an encoded value stays one credential instead of one finding per body line.
- **A translation catalogue's strings are no longer reported as hardcoded credentials.** `"Password": "Password"` in a Laravel `lang/en.json` is a UI label, and the same key exists once per shipped language, so one string became **26 HIGH findings** on one real repository. A file that is both in a localization directory (`lang`, `locale`, `locales`, `i18n`, `intl`, `translations`) and in a catalogue format (`.json`, `.yaml`, `.php`, `.properties`, `.po`, `.arb`, `.resx`, `.xliff`, …) is text for humans, so the credential-shaped rule does not apply to it. The guard names that one rule; every other rule still runs on those files, and a source file merely sitting under such a directory is unaffected.
- **The scan report no longer prints Go's own map syntax or calls itself a dogfood run.** The header read `Synapse SCA dogfood`, internal vocabulary in every consumer's CI log, and the tool line printed `res.ToolVersions` with `%v`, so the report carried `map[...]` in an unspecified order that two runs could not be diffed against. Tool versions and resolved lockfiles are now rendered as sorted, comma-separated lists.

## [0.2.1] - 2026-09-26

### Fixed

- **The reusable GitHub Action failed on its own default.** `version: latest` resolved the release tag by piping the GitHub API response into `grep -m1`, which closes the read end at the first match, so curl could take EPIPE and exit 23 while the response was still being written; with `pipefail` that failed the whole step. Whether it happened depended on the response size and timing, so it passed locally and failed on a GitHub runner: running the Marketplace listing's own snippet in a real workflow was what found it. The response is written to a file before it is parsed, which removes the pipe. Verified by running the published action end to end.
- **The action's documented reference pointed at a tag that never existed.** `README.md` and `docs/guide/cli.md` both told people to write `uses: KKloudTarus/synapse-ce@v1`, and no `v1` tag was ever pushed, so every copied snippet failed with "Unable to resolve action". The release workflow now moves that major tag to each release, so it cannot rot again, and the docs say what it means: `v1` is the action's interface version and is independent of the product version, which is why it stays `v1` while the product is 0.x.
- The README no longer says the container image bundles syft, which it has not since the image stopped shipping it.

## [0.2.0] - 2026-09-26

### Added

- **Hosted Go-binary reachability regression evidence for API and worker.** The benchmark exercises both production configuration gates against version-bound Linux binaries, records each observed outcome and binary digest, and rejects reports with a mismatched source, inventory, fixture, oracle, or Go toolchain identity. The `synapse-reachability-cycle current-go-binary-scorecard` command exits nonzero on a failed ratchet.
- **The generic secret rule now reads an unquoted value, and one leaked credential is one finding.** The gating keyword rule required the value to sit in quotes, so it never fired on the one place credentials actually live in a Spring, Rails or Helm deployment: an unquoted YAML scalar, and the same in `.env` and `.properties`. On one live repository gitleaks found 25 distinct credentials that way that this scanner could not see, under keys as plain as `password:`, `client-secret:` and `secret-key:`; coverage of gitleaks' distinct values on that repository went from 6 of 33 to 26 of 33. The keyword suffix now admits a hyphen (`secret-key:`), and the separator admits a second character, so Go's `password := "…"` matches for the first time. Three guards keep the precision: a value that is a path or a plain identifier is configuration saying where the credential lives; a `REPLACE_ME_…` or `…-change-in-production-…` value is a template; and a value behind a frontend build tool's public prefix (`REACT_APP_`, `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, …) is inlined into the browser bundle and public by construction, which is what a Datadog RUM client token is. Across six repositories secrets went from 91 to 109 with no new false positive surviving, and the two Go repositories were unchanged.
- **A Maven project's full dependency tree is now resolved from the local repository, with no toolchain and no network.** A `pom.xml` on its own names almost nothing: a Spring Boot or JHipster service declares its starters with no `<version>` at all, because the parent BOM manages every one, and the transitive tree where most CVEs live (spring-core, snakeyaml, tomcat-embed-core, jackson-databind) appears in no file in the repository. The owned parser read only direct dependencies with literal versions, so ten live JHipster services reported 174 SCA findings between them, every one from the npm side of the same repositories, while Trivy resolved 1768. The parser now walks the parent chain, imports BOMs, interpolates `${properties}` and resolves the transitive tree by reading `.pom` files out of `~/.m2/repository` (honouring `MAVEN_REPO_LOCAL` and a `settings.xml` `<localRepository>`), which is available for free on any machine that has built the project once. Maven's own rules are followed: nearest-wins version selection, the root project's managed versions overriding transitive declarations, `<exclusions>` cutting a subtree, and `test`, `provided` and `optional` dependencies not propagating. Profiles, version ranges and mirrors are deliberately not modelled, and a dependency whose version never resolves is skipped rather than emitted unversioned. With no local repository the previous direct-literal result stands unchanged, never replaced by a smaller one. Measured on one service: 16 Maven components to 338, and SCA findings 19 to 228, against Trivy's 205 on the same repository and the same cache. Completeness stops telling the operator to run `mvn package` once the tree is resolved.
- **Container-image scanning reaches parity with Trivy on Alpine and Debian, closing four separate defects.** Benchmarked against Trivy 0.74.0 and Grype 0.115.0 on five public images, the package inventory was already exact (15/15, 66/66, 125/125, 143/143 and 605 of 606 on node:20-bookworm) while Alpine vulnerability matching was not: nginx:1.25-alpine matched 26 of the 51 CVEs Trivy reports. Four things were wrong. `sync-advisories --remote-secdb` is new: Alpine's own secdb is the authoritative apk source and was only ingestible from a directory an operator had downloaded by hand, so in practice the thin OSV mirror was all anyone had (128 advisories for `Alpine:v3.19`). `ParseSecdb` folded every CVE in one `secfixes` entry into a single advisory with the others as aliases, which claims one identity for several vulnerabilities that merely share a fix, and the advisory writer rejected 13,597 of 16,707 records as an alias conflict; each CVE is now its own advisory over the same fixed version, and the rejections fell to 24. The apk cataloger did not read the `o:` ORIGIN field, so every binary subpackage whose name differs from its source matched nothing: `libcrypto3` and `libssl3` are built from `openssl`, the most advisory-heavy package in any Alpine image, and the deb path had read `Source:` for exactly this reason all along. And a secdb feed emitted one record per (CVE, branch) while the store keeps one row per advisory, so the last branch ingested replaced the rest and CVE-2024-56171 was recorded only for `Alpine:v3.24`; both secdb feeds now union by id, so one advisory carries every branch's own fixed version. After all four: alpine:3.19 matches 4 of 4 and nginx:1.25-alpine 51 of 51, with nothing Trivy finds that Synapse does not. node:20-bookworm matches 5578 distinct CVEs against Trivy's 5552 and Grype's 796, and python:3.11-slim-bookworm 129 against 131. Ubuntu is the one distro still uncovered and the scan says so by name rather than reporting a clean image, because Ubuntu needs an OVAL source and unsigned local OVAL is deliberately refused. Grype's higher counts on Alpine (138 against 51) come from matching NVD CPE data over packages Alpine has triaged as not affected; Trivy and Synapse both treat the distro feed as authoritative.
- **The retained-source budget is derived from the memory the process may use, instead of a fixed 64 MiB.** The constant was wrong in both directions: it bound hard on a monorepo (the three largest repositories in one estate hold 112, 120 and 164 MiB of source, so most of each was never scanned and every rule reported nothing there) and it left almost all of a 32 GiB runner unused on every other repository. The default is now one eighth of the container memory limit, floored at the historical 64 MiB and capped at 512 MiB, reading the cgroup limit first because that is what binds in CI and the host total only as a fallback; an unreadable environment keeps the old behaviour exactly. `SYNAPSE_SAST_SOURCE_BUDGET_BYTES` still overrides it. Measured on a 26,672-file monorepo: unscanned files fell from 26,672 to 4,942 for 21 extra seconds (296s to 317s) and 0.9 GiB more peak memory. The whole-tree finding cap is deliberately left at 500, and the measurement is recorded in the code so the obvious follow-up is not repeated: the finding count stayed at exactly 500 either way, because that cap is what binds on such a repository, and raising it to 10,000 took the same scan past 1,800 seconds, since the cap is also what stops the rules running once the report is full. Past the default stage budget the stage is cut and reports a lower bound anyway, which is worse than an honest 500 with the truncation stated.
- **The release now publishes the container image, and neither the image nor the GitHub Action installs a scanner Synapse does not use.** `release.yml` ran goreleaser with `--skip=docker`, so no image reached GHCR at all: the `dockers_v2` multi-platform build needed a per-platform artifact fix that was never made. `Dockerfile.cli` now compiles the binary itself, which removes that plumbing entirely, and because every command is pure Go with `CGO_ENABLED=0` one native builder cross-compiles both architectures with nothing emulated. A dedicated `image` job builds and pushes `ghcr.io/kkloudtarus/synapse-cli` for linux/amd64 and linux/arm64 with provenance and an SBOM attached, and it fails visibly rather than being skipped. Both builds were run and the amd64 image was used to complete a real scan before this landed. The image and the Marketplace action both installed syft, which the owned SBOM engine replaced: the image carried a binary nothing on the default path calls, and the action ran a `curl | sh` for it in every consumer's CI. Both are gone, and the stale claim that syft is "required for any scan" with it. Grype stays in both as an opt-in vulnerability source that nothing selects by default, because without a synced advisory store it is the only way a scan matches OS-package CVEs, and a scan with neither says so rather than reporting a clean result.
- **The Helm chart can set scan limits, and anything it does not model.** The chart enumerated every environment variable by hand with no escape hatch, so each new `SYNAPSE_*` setting was unreachable through it until someone added a template line: a structure that guarantees permanent drift behind the code. `scan.sastSourceBudgetBytes`, `scan.mavenPomCache` and `scan.mavenAllowPrivateRepos` are now first-class values, each omitted from the pod when unset so the binary keeps its own default, and `extraEnv` appends anything else to every component. Both are in `values.schema.json`, which `helm lint --strict` enforces, and documented in the chart README. Verified by rendering the production values with and without them.
- **Nginx configuration is now a scanned surface, with eleven rules.** The file decides what reaches the application and what its answers look like on the wire, and this engine read none of it while Semgrep ships five nginx checks. Each rule here is narrower than its counterpart where the counterpart fires on correct configuration. `nginx-proxy-pass-host-header` and `nginx-redirect-host-header` flag the Host header CHOOSING the upstream or the redirect target, which is server-side request forgery and an open redirect; passing the header on to a named upstream (`proxy_set_header Host $host`) is the ordinary reverse-proxy pattern and is not flagged, which is where Semgrep's `request-host-used` produced all 9 of its findings on a live estate, including two on commented-out lines. `nginx-redirect-without-scheme` flags a redirect that names a host with `$scheme`, so a plaintext request is redirected to another plaintext URL; a redirect to a path capture is a canonical-URL rewrite and is not flagged, which is where Semgrep's `insecure-redirect` fired. `nginx-weak-tls-version` and `nginx-weak-cipher-suite` read `ssl_protocols` and `ssl_ciphers` with the token boundaries the shapes need: `TLSv1.2` contains `TLSv1` and `!aNULL` contains `aNULL`, and a cipher list is read to the end because `ALL:!EXPORT:RC4` offers a broken primitive after an exclusion. `nginx-header-redefinition` flags a `location` that calls `add_header` while its `server` does, because the nested call REPLACES the inherited set and silently drops HSTS or CSP on that route. `nginx-h2c-smuggling` flags a forwarded `$http_upgrade` beside a Connection upgrade header, which is the real condition: a literal `Connection "upgrade"` does not help because the caller still chooses the protocol. Four more have no Semgrep counterpart at all: `nginx-alias-path-traversal` (a location prefix without a trailing slash aliased to one with, nginx's own documented trap), `nginx-proxy-ssl-verify-off`, `nginx-autoindex-enabled` and `nginx-unbounded-request-body`. Files are recognised by the conventional locations and confirmed by a content sniff, so a `.conf` that is an ini file contributes nothing. Measured on 40 live repositories: 21 findings across 16 files, with weak TLS version matching Semgrep's count exactly (10), header redefinition and h2c matching at 1 each, and 9 schemeless redirects Semgrep does not report.
- **A credential left in a commented-out configuration line is now reported.** Comments are blanked before the secret rules run, because a generic pattern fires constantly on documentation and example values, and that left one real class unreported: a commented-out setting in a `values.yaml` or a `.env` is the value that was applied until someone commented it out, and it stays in the working tree and in every commit that carried it. gitleaks found seven of these on a live estate where this scanner found none. `commented-credential` reads comments, and the distinction it keeps is structural rather than textual: it matches a credential ASSIGNMENT on a line that BEGINS with a comment marker, and only in configuration files (`.yaml`, `.yml`, `.env`, `.properties`, `.ini`, `.conf`, `.toml`, `.tf`, `.tpl`). A commented-out assignment in source code is dead code or a documented example and stays masked, which is the decision the existing comment-scanning exclusion made and which this does not reverse. The value guards are the ones the live-code rule uses, so a placeholder, a `${VAULT_TOKEN}` reference and a plain path are not credentials in a comment either, and a key whose value NAMES a credential store (`existingSecret`, `secretName`, `secretKeyRef`) is a resource name that belongs in the repository. The masked keyword rule never sees the same text, so one commented credential is one finding. Measured on 40 live repositories: 84 findings, all in the seven configuration-heavy deployment repositories, against gitleaks' 7; the store-name guard removed 23 of an initial 107. The remediation says to rotate, because deleting the line now does not delete it from the history.
- **A finding from a render now carries a line the file it names actually has, and a packaged subchart is named.** Mapping a Helm finding back to its template fixed the path but left the position: every rule computed its line against the rendered stream, so a 718-line template was reported at line 16628. The document's own `kind:` is now located inside the template, used when the template declares that kind exactly once, and line 1 stands when two documents of one kind make the position ambiguous. The kustomize path had the same defect and is fixed the same way, resolving the line from the base manifest it already reads. A subchart vendored as a package renders as `charts/<name>/templates/...`, a directory that is not on disk, so those findings still landed on the umbrella chart's `Chart.yaml`; they now name `charts/<name>-<version>.tgz`, which says which subchart to change, and the position stays unresolved because nothing inside a tarball has one. Two candidate packages for one name resolve to nothing rather than to a guess. Measured on three upstream charts: every reported line now falls inside the file the finding names, where before the file was right and the number was not.
- **GitLab pipelines are now a scanned surface, with seven rules.** A `.gitlab-ci.yml` is the deployment path: it holds the credentials that reach production and it decides what code runs with them, and this engine read none of it. Checkov ships a `gitlab_ci` framework of three checks and reports **0 findings** across 88 pipeline files on a live estate; these seven report **179 across 73 files**. The largest by far is `gitlab-ci-include-project-unpinned` at 129: an `include` naming another project with no `ref` resolves to that project's default branch every time the pipeline runs, so whoever can push to the shared template project runs commands in 57 services' pipelines, with each service's deploy credentials, and no change lands in those repositories to review. `gitlab-ci-include-remote` covers the same exposure over a URL. `gitlab-ci-image-no-digest` (43) covers a job or service image named by tag, including a `services:` entry and an `image: name:` block, and leaves a reference built from a variable unjudged. `gitlab-ci-registry-password-on-command-line` (6) covers a login passing the credential as an argument, where it is readable in the runner's process table, and does not mistake `--password-stdin` for it. `gitlab-ci-debug-trace-enabled` covers `CI_DEBUG_TRACE`, which writes every variable's value into the job log, masked project and group variables included. `gitlab-ci-curl-pipe-shell` covers a downloaded script piped into a shell. `gitlab-ci-script-injection` is deliberately narrow: GitLab passes a commit message or branch name as an environment variable and shell parameter expansion does not re-parse a value as code, so only `eval` and a shell `-c` string make it executable. A command substitution turning a branch name into a tag is data and is not reported, which took the count on that estate from 50 to 0 and is the false positive the rule exists to avoid. Files are recognised by name, so a template repository's `<name>.gitlab-ci.yml` is scanned as the same surface it becomes when included. Verified against an independent YAML parse of every pipeline file: identical counts on every file both can read, plus three files carrying GitLab's `!reference` tag that the line scanner reads and a YAML parser refuses.
- **Four Kubernetes checks close the last of Checkov's Kubernetes ruleset, each narrowed where Checkov's is unconditional.** `kubernetes-rbac-webhook-control` flags a ClusterRole granting `create`, `update` or `patch` on mutating or validating webhook configurations: an admission webhook decides what the API server accepts, so that grant is a sidecar injected into any future pod, or the policy that would have blocked it switched off. Read access is how a controller watches them and is not flagged, and neither is a blanket `apiGroups: ["*"]` role, which `kubernetes-rbac-wildcard-permissions` already reports; restating one of its consequences would put two findings on one line. `kubernetes-rbac-read-all-secrets` flags a binding that grants a ServiceAccount or Node a role reading Secrets with no `resourceNames`, correlated across documents because the role and the binding are separate files and the role alone is not the defect. `kubernetes-ingress-annotation-snippet` flags an NGINX snippet annotation, which is CVE-2021-25742: the controller renders the author's raw config with its own identity, so whoever can create an Ingress in any namespace reads its token and every TLS secret the cluster holds. `kubernetes-added-capability` flags a capability outside the set the container runtime grants every container, which is the part Checkov's `CKV_K8S_25` leaves out: 23 of its findings on a live estate sit on community charts doing `drop: ["ALL"]` then `add: ["NET_BIND_SERVICE"]`, the hardening pattern, where nothing is gained and nothing should be reported. The two capability rules never fire on the same capability, so a SYS_ADMIN container is one finding. Measured head to head on three upstream charts (ingress-nginx 4.15.0, cert-manager v1.21.2, datadog 3.250.1): webhook control 4 distinct ClusterRoles against Checkov's 5 rows, which cover the same 4 templates with an aliased subchart counted twice; unscoped Secret reads 13 against Checkov's 2, because its graph loses the role-to-binding connection across template files while a whole-chart render keeps it; added capability 0 against Checkov's 1, on the hardened ingress controller.
- **A finding from a Helm chart now names the template that produced it.** Every finding a chart contributed carried the chart's `Chart.yaml` and a line number into the rendered stream, so a chart with forty templates reported forty templates' findings at one file: the one path a reader cannot open to fix anything. The kustomize path already mapped a rendered document back to its source, and `helm template` states the answer itself, printing `# Source: <chart>/templates/<file>.yaml` above each document. That mapping is now read back, keyed by kind plus namespaced name exactly as the kustomize index is. A subchart declared with an `alias` renders under the alias, so its Source names a `charts/<alias>` directory that is not on disk; the alias is resolved against the chart's declared dependencies (`Chart.yaml` for apiVersion v2, `requirements.yaml` for v1). A path is used only when it exists, and a Source climbing out of the chart directory is refused, so a line this does not understand leaves the finding on the chart path rather than moving it somewhere that opens nothing. Measured on three upstream charts (ingress-nginx 4.15.0, cert-manager v1.21.2, datadog 3.250.1): all 21 findings moved from three `Chart.yaml` paths to the 16 templates that produced them.
- **OpenAPI and Swagger specifications are now a scanned surface, with five rules.** A specification is the contract a gateway enforces, so what it omits is what the gateway will not check, and this engine read none of it. `openapi-no-global-security` flags a document that states no top-level `security`, which publishes every operation that declares none of its own. `openapi-operation-security-empty` flags an operation declaring `security: []`, an explicit opt-out of the authentication the rest of the API has, and it is kept separate from the first rule so one document is not counted twice for one decision. `openapi-apikey-over-cleartext` flags an `apiKey` scheme beside an `http://` server or a Swagger 2 `http` scheme; a server URL carrying a `{variable}` is not judged, because what it expands to is not in the document. Two size rules split the check other scanners ship as one: `openapi-request-array-unbounded` reports every array in a request schema with no `maxItems`, where the caller chooses the allocation, following local `$ref` pointers into `components.schemas`, `components.parameters` and `components.requestBodies`; `openapi-response-collection-unbounded` reports an operation returning a collection that declares no `maxItems` when no page-size parameter declares a `maximum`, which is the pair that lets one call be answered with every row a table holds. A page NUMBER is not a bound, a capped page size is correct and stays silent, and a nested array on a returned record is a field rather than the collection. Both dialects are read, and the pre-filter requires a version key and `paths`, so a Kubernetes CRD carrying `openAPIV3Schema` and a YAML file that merely mentions the word contribute nothing. Measured on four live organisation trees holding 17 specifications: Checkov reports 30 findings across 13 documents and this engine reports 263 across the same 13, with no document Checkov flags and this engine does not. The difference is granularity and precision: Checkov's array check walks the whole document, counts response schemas and unreferenced component definitions alike, and returns at the first hit, so one document yields one finding; here the 202 request arrays and 47 unbounded response collections are reported where each one is edited. Checkov's `CKV_OPENAPI_5` also fires on four documents whose operations declare nothing, restating what `CKV_OPENAPI_4` already reported on the same document; that decision is reported once here.
- **A Maven project's tree now resolves on a machine that has never run Maven.** A CI runner has neither `~/.m2` nor `mvn`, so reading the local repository left a clean runner resolving only the literal versions a `pom.xml` states outright. POMs are now fetched over https, and three properties make the fetcher better than the scanner it catches up with: the scanned project's own `<repositories>` are tried before Maven Central (Trivy asks Central for everything, so an internal artifact is demanded of a public mirror once per module, which is what earned a 429 with `Retry-After: 1800` and lost ten repositories' Java results); a coordinate answered "not here" is never asked for again; and a 429 stops that host for the rest of the scan without being fatal and without sleeping, with the scan recording which host throttled it and that the tree is a lower bound. Because a `pom.xml` is untrusted input, every fetch is https-only, sends no credentials, and refuses a host resolving to loopback, link-local (cloud instance metadata) or a private range; `SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS` re-admits private addresses for an operator resolving their own project, and loopback and metadata stay refused regardless. Fetching is off under `--offline` and what it retrieves is cached in Maven repository layout, so a re-scan needs no network. Measured on two live services with the local repository pointed at a directory that does not exist: 208 components and 134 SCA findings where Trivy resolves 129, and 412 components and 278 findings where Trivy resolves 205.
- **A Maven project's full dependency tree is now resolved from the local repository, with no toolchain and no network.** A `pom.xml` on its own names almost nothing: a Spring Boot or JHipster service declares its starters with no `<version>` at all, because the parent BOM manages every one, and the transitive tree where most CVEs live (spring-core, snakeyaml, tomcat-embed-core, jackson-databind) appears in no file in the repository. The owned parser read only direct dependencies with literal versions, so ten live JHipster services reported 174 SCA findings between them, every one from the npm side of the same repositories, while Trivy resolved 1768. The parser now walks the parent chain, imports BOMs, interpolates `${properties}` and resolves the transitive tree by reading `.pom` files out of `~/.m2/repository` (honouring `MAVEN_REPO_LOCAL` and a `settings.xml` `<localRepository>`), which is available for free on any machine that has built the project once. Maven's own rules are followed: nearest-wins version selection, the root project's managed versions overriding transitive declarations, `<exclusions>` cutting a subtree, and `test`, `provided` and `optional` dependencies not propagating. Profiles, version ranges and mirrors are deliberately not modelled, and a dependency whose version never resolves is skipped rather than emitted unversioned. With no local repository the previous direct-literal result stands unchanged, never replaced by a smaller one. Measured across ten live JHipster services against Trivy reading the same local repository: SCA findings 174 to 2340 where Trivy resolves 1768, ahead on all ten, with 2544 of 2591 overlapping versions agreeing (98%) and 41 artifacts found only by Trivy. Completeness stops telling the operator to run `mvn package` once the tree is resolved. One residual is known and left open: on a single service, 42 Spring-managed artifacts resolve from a newer Spring Boot BOM here than in Trivy (netty 4.1.89 against 4.1.79, jackson 2.13.5 against 2.13.3), and which BOM a multi-BOM parent chain should select was not adjudicated without running Maven itself.
- **A stage that runs out of the scan's time budget no longer discards the scan.** `SYNAPSE_SCAN_TIMEOUT` wraps the whole scan, so on a large repository a late stage can hit it after every earlier stage has finished. A 1.7 GB repository whose secret scan ran past the ten-minute default returned an error and nothing at all, throwing away the SBOM, the vulnerabilities, the SAST findings and the IaC findings that were already computed. Each of the five stage boundaries (static analysis, secret scan, IaC scan, code-quality analysis) now records the cut-short stage as a source warning naming the absence as a gap in the scan, and returns what completed. A caller cancellation still fails the scan, because nobody is waiting for a partial answer then.
- **The Helm charts a scan could not render are now reported.** A chart that refuses to render contributes no findings, and every failure path returned an empty result silently. On one live repository 81 of 126 charts refused to render, and the report said nothing, so every one of those applications read as a clean chart. The IaC scanner gains a reporting form (`ScanConfigsReport`) that returns the failure count with the distinct reasons reduced to what a reader can act on (a declared dependency that is not vendored, a `Chart.yaml` with no name, values the scan cannot supply), and the scan records them as a source warning. Helm's stderr is read through a bounded buffer and only its `Error:` line is interpreted, so an untrusted chart cannot write arbitrary text into a report.
- **A private key block is reported once instead of once per line.** The `private-key` rule already reports a PEM block at its header, but every base64 body line also satisfied the keyword-free entropy rule. A 49-line SSH key inside an ArgoCD repository manifest therefore produced 49 entropy findings beside the one real finding, and the same block in git history doubled that to 100 rows for a single rotation. The entropy rule now reads the file with PEM block bodies blanked, using the same offset-preserving masking the notebook-output rule uses; the armour lines are kept so `private-key` still matches its header, and a high-entropy value after the END marker is still flagged. On the producing repository, with history scanning on, entropy findings went from 921 to 30 and secret findings from 1030 to 136.
- **The generic secret rule now reads an unquoted value, and one leaked credential is one finding.** The gating keyword rule required the value to sit in quotes, so it never fired on the one place credentials actually live in a Spring, Rails or Helm deployment: an unquoted YAML scalar, and the same in `.env` and `.properties`. On one live repository gitleaks found 25 distinct credentials that way that this scanner could not see, under keys as plain as `password:`, `client-secret:` and `secret-key:`; coverage of gitleaks' distinct values on that repository went from 6 of 33 to 26 of 33. The keyword suffix now admits a hyphen (`secret-key:`), and the separator admits a second character, so Go's `password := "…"` matches for the first time. Three guards keep the precision: a value that is a path or a plain identifier is configuration saying where the credential lives; a `REPLACE_ME_…` or `…-change-in-production-…` value is a template; and a value behind a frontend build tool's public prefix (`REACT_APP_`, `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, …) is inlined into the browser bundle and public by construction, which is what a Datadog RUM client token is. Across six repositories secrets went from 91 to 101, every false positive the change exposed suppressed, and the two Go repositories unchanged.

  Separately, every git-history sighting of the **same** credential now collapses into one finding whose description states the spread (occurrences, files, commits, earliest sighting). A leaked credential is one rotation however many commits hold it; keying each sighting separately reported 50 leaked credentials as 581 rows, the same per-commit inflation gitleaks produces when it reports 33 credentials as 163 rows. The representative is the earliest-dated sighting, so the dedup key is canonical rather than scan-order dependent, and it deliberately carries no digest of the credential, because a dedup key ships in exports and a digest of a weak credential is a crackable hash of it. A working-tree hit still keys per location, where each one is a line to change.

- **Spring Boot application config is now a scanned surface, with five rules.** `application*.yml`, `application*.properties` and their `bootstrap` equivalents decide which Actuator endpoints a service publishes over HTTP, and that decision lives in the file alone. `spring-actuator-sensitive-endpoint-exposed` flags an exposure allow-list naming `env` or `configprops` (the resolved configuration), `threaddump`, `logfile`, `loggers`, `caches` or `shutdown`; `health`, `info`, `metrics` and `prometheus` are the ordinary reason Actuator is enabled and are never flagged. `spring-actuator-exposure-wildcard` covers `include: "*"`, which publishes `heapdump` as well. `spring-actuator-shutdown-enabled`, `spring-h2-console-enabled` and `spring-actuator-health-details-always` complete the set. All three config dialects are read: a nested tree, the flattened `a.b.c:` key Spring also binds, and `.properties`. On 24 live repositories this class was present in 9 and this engine reported none of them; Semgrep reported the same 9 locations as 104 findings, one per endpoint name at a single offset.
- **The retained-source budget is configurable via `SYNAPSE_SAST_SOURCE_BUDGET_BYTES`.** The 64 MiB default bounds memory on an untrusted tree and never binds on an ordinary repository, but it binds hard on a monorepo: the three largest repositories in one estate leave most of themselves unretained, so no rule runs there. Raising it on a 2.1 GB monorepo from 64 MiB to 320 MiB took SAST findings from 50 to 256, against Semgrep's 206 actionable on the same repository, at a peak RSS of 1.05 GiB. 54,283 files were still unscanned at 320 MiB, which is why the reported count matters more than the setting: the retained set spans far more than the handful of source extensions a rough estimate counts. Zero or less keeps the default.
- **The static analyser reports how many files its source budget could not hold.** The walk stops retaining source once the 64 MiB cross-file-context budget is full and dropped every file after that silently, marking only "SAST findings are a lower bound", which cannot be acted on: it does not distinguish a tree that was almost covered from one that was barely touched. On a 2.1 GB monorepo the difference is 67,585 files: its 163 MiB of source is nearly three times the budget, so most of it was never held and every rule reported nothing there, including a weak-hash rule that found none of the 17 files calling `hashlib.sha1(`. The report now carries `UnscannedFiles` with the budget it was measured against, kept separate from `SkippedFiles` (vendored, minified or generated files, which are a deliberate exclusion rather than missing coverage). The budget is unchanged; it bounds the memory held for cross-file analysis, and the fix is to say when it binds.
- **The Python XXE rule covers the whole stdlib XML family, and XML-RPC clients are flagged.** The rule matched `etree.parse` and `etree.fromstring` only, yet every stdlib XML entry point shares the same expat defaults: `minidom`, `sax`, `pulldom` and `expatreader` resolve external entities and expand nested entities exactly as ElementTree does, and none of them was flagged. A new `python-xmlrpc-client` covers `xmlrpc.client` and `xmlrpclib`, because an XML-RPC response is XML from a remote party parsed with those same defaults, so a hostile or compromised server reads files in the client. It is a hotspot, since a line pattern cannot see whether `defusedxml.xmlrpc.monkey_patch()` ran earlier in the process. Semgrep reports 115 of these across 40 live repositories outside vendored paths; measured on 20 of those files, `python-xml-parse-xxe` goes from 78 to 86 and `python-xmlrpc-client` from 0 to 4.
- **A workflow with no top-level `permissions` is flagged.** The engine looked only for the literal `permissions: write-all`, so a workflow declaring no permissions at all came back clean, which is both the more common and the more dangerous case: the GITHUB_TOKEN takes the repository default, which on many repositories is write access to contents, so every job can push commits and a compromised third-party action inherits that. Only a top-level key settles the floor, so the check reads indentation zero and a job-level block does not satisfy it. On a live repository it reports 7 findings, matching Checkov's count for the same workflows exactly.
- **Missing liveness and readiness probes, and a host-colliding container UID, are flagged.** A container with no `livenessProbe` is never restarted when it wedges: the process holds its port, answers nothing, and the platform cannot tell it from a healthy replica. With no `readinessProbe` the Service adds the pod to its endpoints as soon as the container starts, so traffic arrives before the application can serve and every rollout drops requests. Checkov reports 224 of these across 40 live repositories where this engine had no rule. `kubernetes-low-run-as-user` covers a `runAsUser` below 10000, which can coincide with a real account on the node, so a container escape inherits that identity; it is separate from the existing missing-`runAsUser` rule, and explicit root is left to `kubernetes-run-as-root` so the two never double-report. On one repository the three add 75 findings (628 to 749 including the pull-policy rule).
- **A mutable image tag served from cache is flagged.** A tag is mutable and a cached layer is not re-checked, so a node keeps whatever it pulled first even after the tag has moved, and two nodes can run different code behind the same manifest. `kubernetes-image-pull-policy-cached` fires only when the image is NOT digest-pinned, which is the part Checkov's equivalent leaves out: with a digest the content is fixed and `IfNotPresent` is correct, so flagging it would put a finding on every correctly pinned workload. Checkov reports 418 of these unconditionally across 40 live repositories, making it the largest IaC check with no counterpart here. On one repository it adds 46 findings, all on containers carrying a tag and a caching pull policy.
- **A credential in a ConfigMap is now flagged.** `kubernetes-secret-in-manifest` covered `Secret` only, so a credential-named key with a literal value in a `ConfigMap` came back clean. A ConfigMap is stored unencrypted in etcd and is readable by every workload that can read ConfigMaps in its namespace, so the credential is worse off there than in a Secret. A value that is empty, that references something else (`${...}`, `$VAR`), or that is a path is configuration saying where the credential lives and is not flagged. Trivy reports 23 of these across 40 live repositories where this engine reported none.
- **Four Kubernetes misconfiguration rules, and the default-namespace rule now covers every namespaced kind.** Measured against Checkov 3.3.19 on 24 live repositories, four of its Kubernetes checks had no counterpart here. `kubernetes-no-cpu-request` and `kubernetes-no-memory-request` are separate defects from the limit rules, because the scheduler reserves a pod's *requests*: a container with none lands on a node with no room for it and is evicted first under pressure. `kubernetes-image-no-digest` covers the fact that a tag is a mutable pointer, so whoever can push to the registry can repoint a pinned tag at content nobody reviewed; only a digest names exact bytes. `kubernetes-secret-env-var` flags a Secret injected through `env.valueFrom.secretKeyRef` or `envFrom.secretRef`, which puts the credential in `/proc/<pid>/environ`, in every child process, and in crash dumps, where a file mount would not. Separately, `kubernetes-default-namespace` fired on workload kinds only, so a Service, Secret or Ingress left in `default` went unreported: on the same corpus this engine found 10 where Checkov found 23. It now covers an explicit allow-list of namespaced core kinds, and cluster-scoped kinds such as `Namespace` and `ClusterRole` stay exempt.
- **Four governed actions and decision records that the API served but no screen reached.** An audit of every frontend API method against its consumers found 15 of 327 methods with no caller; the ones that left a user-visible capability unreachable are now wired. Code-quality issue review history (`GET /projects/{key}/issues/{id}/history`) appears in the issue inspector above the classification form, so a reviewer sees who moved the status, when, and the rationale they were required to record, instead of a status with no provenance. The remediation-SLA transition panel now shows that finding's transition events and deadline assessments (`/engagements/{id}/slas/{fid}/events` and `/assessments`), so an operator changing a risk acceptance sees the prior reason, compensating control, and expiry before overwriting them. An Assessment Cycle can be archived from its detail page (`POST /assessment-cycles/{cycleId}/archive`), sending the Cycle version as `If-Match` so a concurrent close, reopen, or archive is rejected rather than applied to a Cycle that moved; the dialog states that archiving is terminal, because the domain allows no transition out of `archived`. The assessment comparison tab can finalize a snapshot from selected scan runs (`POST /engagements/{id}/snapshots/finalize`), closing a dead end where the empty state told the operator to "finalize at least one assessment snapshot" and offered no way to do it; lane keys are left to the server, which expands a selected run to all of its provenance lanes. Every one of these surfaces distinguishes an empty history from an unreachable service: a failure is shown, never rendered as "no decisions recorded".

### Changed

- **The engagement screen is split by responsibility.** `pages/EngagementDetail/index.tsx` carried the page shell, the tab vocabulary, the chunk-loading strategy, the navigation bar with its ARIA keyboard handling, and every data fetch in one 662-line file. It is now 232 lines that compose five units, each with one job: `tabs.tsx` (the tab vocabulary and the lazy component behind each tab), `lazyTab.ts` (chunk-load retry and one-shot reload recovery), `useEngagementData.ts` (every read, with each read's failure returned rather than folded into an empty value), `useEngagementTab.ts` (tab state kept in step with the URL), and `EngagementTabNav.tsx` (the two-tier tab bar). Behaviour is unchanged and the bundle is the same size; the 802-test suite passes throughout. Isolating the chunk-load recovery also made it testable, and it now has six tests covering the retry, the single reload, the loop guard, and storage being unavailable.

- **The Asset listing filters and pages in the database instead of loading the whole estate.** `ListBusinessAssets` returned every row for the tenant, and the filter and the page were applied above the repository, so a five-row page cost a full index scan and a full row transfer no matter what `limit` was asked for. A new `ListBusinessAssetsPage` applies the filter, the key ordering and the page in the store and returns the count of rows matching the filter before the page, so the reported total stays exact. Measured against a live PostgreSQL with 20,003 Assets, a `limit=5` page went from 82.3ms to 40.3ms, and paging deep (`offset=10000`) costs the same 42.9ms as the first page. The text and owner filters use `POSITION` rather than `LIKE`, so a `%` or `_` in the search box is a literal character and the match is exactly the `strings.Contains` over `"<key> <name>"` that the in-memory twin performs; a PostgreSQL integration test asserts both stores agree on that, including the substring that spans the join between key and name. A `limit=100` page is still dominated by computing posture once per returned row, which is unchanged here. The dashboard read model still lists every Asset deliberately, because it computes a posture for each one.

- **Estate-wide Asset counts come from one database aggregate instead of a second full listing.** `GET /api/v1/appsec/asset-counts` answers the tenant's criticality histogram with a single `GROUP BY`, and the Asset inventory uses it for its "Critical" card. Reading that number from a filtered list request instead made every filter change cost a second scan of the tenant's Assets, because `ListBusinessAssets` loads every row for the tenant regardless of the `limit` asked for: measured against a live PostgreSQL, a `limit=1&criticality=critical` request cost the same as a full page (101.8ms vs 101.2ms at 100k Assets), so the Assets page view went from 176ms to 368ms of server time. The aggregate answers in 5.2ms against the same database where the filtered list takes 16.8ms with three Assets present. The count is fetched once rather than per filter change, since the histogram does not depend on the filter. The underlying list endpoint still fetches every row and computes posture per returned row; that is a pre-existing defect of the list path and is not addressed here.

- **The engagement screen loads 85% less JavaScript.** Its bundle was 1,484 kB (447 kB gzipped), the largest in the dashboard, because all 27 tabs were imported statically and the Excel export engine was imported at module load. Only one tab renders at a time, so every tab except the two opened first (Overview and Findings) is now its own chunk, and `xlsx-js-style` plus `fflate` load when the user actually exports a workbook rather than on first paint. The engagement chunk is now 353 kB (65 kB gzipped) and the 863 kB spreadsheet engine is fetched only by an export. The export entry points became async, and the loader caches its promise while not caching a failure, so a retry after a failed load can still succeed.

### Fixed

- **A Code Quality project bound to a local path can see its own analysis.** A local source binding carries no ref, so its analyses are recorded under an empty branch and the server's branch list holds one entry whose name is empty. The project screen invented `main` when the binding had no ref and dropped the unnamed branch from its selector as falsy, so every read asked for a branch that had no analysis: a project with a completed analysis and 2,768 issues rendered "No completed analysis yet", offering a button to run the analysis it had already run. An absent ref now means whatever the server considers current, which is what the endpoints answer when the branch parameter is absent, and the unnamed branch appears in the selector as "no branch" instead of vanishing from it.

- **The warning and success colours reach the screen.** Tailwind v4 generates a colour utility only from a matching theme variable, and the theme defined border, ring and outline colours for `error` and `brand` alone. Seventy-two places in the dashboard ask for `text-warning`, `bg-warning/10`, `border-warning/30` or `ring-success/25`, and more than a hundred for the `-primary` spelling of a border or ring. None of those variables existed, so none of those rules were generated: a warning pill rendered in the body text colour, a warning callout drew no border and tinted nothing, and the assessment-cycle migration-pending box came out as plain text in a plain frame. Fixed at the theme layer, so every one of those places is corrected at once. The bare severity names take the foreground hue rather than the pale surface token, because a tenth of a near-white surface is no tint at all and every caller writes them with an opacity; the surface tokens keep their own meaning.

- **Two screens that ran several viewports deep now page.** The ownership inbox asked the API for 100 findings and offered no way to ask for fewer, so a full page ran well past the fold with its pager below all of it. The asset relationship graph rendered every edge it had loaded and had no pager at all. Both open at 25, the size every other findings table opens at, and both offer the same 25/50/100 control; the inbox keeps the choice in the URL alongside its filters, so a shared link reproduces the view.

- **An engagement outside an Assessment Cycle can still run a comparison.** Cycles are opt-in and the lifecycle endpoint answers 404 for an Assessment in none, which is most of them. The comparison tab read the lifecycle and the snapshot list as one pair, so that 404 failed the whole screen with `not found: assessment "..." does not belong to any cycle`, on a comparison that works: an Assessment's own snapshots can still be compared against each other, which is the only pair most engagements need. The empty state now gates on finalized snapshots, which is what a comparison actually requires.

- **Three fields on the relationship form line up.** The form's three boxes were hand-rolled labels rather than the shared field, and the third carried its note as a line under the input. That made it taller than the other two, so a row meant to align on its inputs aligned on the bottom of the tallest box and the third field sat visibly high, with the note reading as fine print beneath it. All three use the shared field now, which puts the note in a tooltip beside the label, where every other form in the dashboard puts one.

- **The chain rehearsal warning is one surface, and its hint icon is no longer a stray tab stop.** The callout tinted the panel and left the body in the secondary text colour, so only the bold lead read as a warning and the rest read as grey fine print. Separately, the hint icon beside a field label is decorative, with its text delivered to assistive technology through the field's `aria-describedby`, and its wrapper is `aria-hidden`; it stayed focusable, which is a WAI-ARIA violation in the direction that hurts, because a keyboard user lands on a control that reports no name and no role. The UI sweep now reports that, and stops reporting its opposite: it had been counting buttons under `aria-hidden` as unnamed, and flagging every wide table inside its own horizontal scroller as clipped, both of which buried the findings that matter.

- **A tool's error is scrubbed of secrets, not only its output.** The sandbox runner removes resolved secrets from a tool's stdout and stderr at one chokepoint, before either reaches the recon log or the evidence seal. The error returned beside them goes to the same places, a run's error field and the operator's screen, and nothing scrubbed it. That gap became a leak the moment the runner started quoting the tool's first stderr line in an initialization failure: a tool is handed its secrets through the child environment, so one that dies during initialization can print a token on that line. An error with nothing to remove is returned unchanged, so error identity is untouched on the path every run takes; a scrubbed one keeps the original in its chain so `errors.Is` and `errors.As` still match.

- **A tool that dies during sandbox initialization says why.** The initialization step runs against a process that has already started, so when that process dies mid-step the step fails describing its own symptom. A live recon run reported `ip netns attach syn0 33852: Bind /proc/33852/ns/net failed: No such file or directory`, which says the sandbox pid had vanished and nothing about the reason; the reason was one line the sandbox had already written to stderr, `bwrap: Can't find source path /home/ubuntu/go/bin/httpx: Permission denied`, sealed into the evidence chain where an operator reading the run's error never looks. The error now carries that first stderr line alongside the failing step, so the cause and the symptom arrive together. The full stderr is still returned and sealed unchanged.

- **Data governance is reachable.** Legal hold, subject-access export and on-demand erasure shipped complete: a domain type, a store with a migration and both persistence twins, a usecase service, three handlers, their routes, and a Data Governance tab in the dashboard. No composition root ever constructed any of them, so the routes were never registered and the tab could only render "this feature is switched off", naming an environment variable that had nothing to do with it. They are built alongside the detection ledger, because its projection is the data they govern: the ledger consults the hold before retention expiry and before an erasure, fail-closed, so a held engagement refuses deletion rather than allowing it. Verified end to end against a live server: placing a hold, listing it, an erasure refused with 403 while held, the release, and the erasure then accepted.

- **A restart no longer locks an engagement out of scanning forever.** A scan the API runs in-process dies with the process, but its `scan_jobs` row stays `running`, and `scan_jobs_one_running_per_engagement` rejects the next scan for that engagement with a conflict. There is no route to cancel a scan, so the engagement was finished: every later attempt returned 409 while the dashboard kept reporting a scan in progress that nothing was executing. The sweeper that reclaims exactly this row existed and did not run. `synapse-worker` starts it unconditionally, but the API started it only when it had wired an in-process SCA worker, which is the deployment that has a durable queue and a second process to recover the work. The deployment with neither, where a crash strands the scan and no worker is running to sweep it, was the one left with no sweeper at all. The API now runs both the scan and the recon sweeper on any PostgreSQL deployment, and the inline execution paths hold the run lease the sweepers read as their liveness signal, so a live inline scan is told apart from a stranded one by the lease rather than only by elapsed time.

- **A fully resolved scan stops calling itself incomplete.** Completeness judges a scan confident when a resolving source pinned the versions, and it counted committed lockfiles, the OS package database, and the Maven and Gradle resolvers, each of which records a synthetic marker for exactly that purpose. The npm resolver and the manifest resolvers never got one, and those are the resolvers that exist to handle a manifest with no committed lockfile: the very case the warning was written for. A scan that resolved all 1,171 components therefore reported "Only 1,171 of 1,171 components have pinned versions; some dependencies are unresolved and may be under-reported", a sentence whose own numbers contradict it. Each resolver now records its marker and clears its ecosystem from the unresolved set. An ecosystem that did not resolve still keeps the scan incomplete, which is the half of this that has to keep working.

- **A resolved npm, Composer, Bundler or Poetry project gets its dependency paths back.** The resolvers run the ecosystem's own lock tool over a throwaway copy of a lockfile-less manifest, and the owned parser they hand the generated lockfile to returns the components and the dependency edges. Every one of them discarded the edges. The SBOM then carried a complete component inventory with an empty graph, and everything downstream that reads the graph degraded silently: `IsDirect` classified every package as transitive, `PathToRoot` produced no path, the introducing direct dependencies came back empty, remediation could not solve an upgrade, and the Dependency Graph tab had nodes and no edges. On a real scan of an application with 1,171 resolved packages, all 86 vulnerabilities were reported with `Direct: false` and no path, so a CVE in a top-level dependency was indistinguishable from one six levels down. The resolvers now expose the graph through an optional interface, the way the Gradle resolver already did, and the pipeline folds the resolved edges over the generator's for the ecosystems the resolver actually covered, leaving any other ecosystem's graph intact.

- **`timeout` bounds a run inside the sandbox again, and egress enforcement refuses rather than blocking everything.** Two faults sat behind two integration tests that appeared to hang for thirty seconds, and neither was visible until a virtual machine let the sandbox actually run. The seccomp allowlist denied `timer_create` and `alarm`, which are the two mechanisms GNU `timeout` has, so `timeout 2 sleep 5` printed one warning and then returned success after the full five seconds: a tool relying on it for a bound silently lost that bound, leaving the sandbox's own deadline as the only limit. Separately, the egress applier builds its namespace, veth, masquerade rule and forward accepts without needing `net.ipv4.ip_forward`, and with forwarding off the kernel drops every packet crossing the veth, so a destination the policy allowed was as unreachable as one it denied. Enforcement looked configured and correct while nothing in scope could be reached, and the scan blamed the target rather than the host. The probe now refuses and names the setting, so the composition root degrades to an isolated sandbox instead. The tool runner also reported the wrong thing throughout: a failure to initialize a started run was hidden behind the timeout it caused, because the deadline was checked first, which is why this read as a hang instead of an error.

- **A tool inside the sandbox can run an external command again.** The seccomp allowlist left out `vfork`, while the clone filter beside it allowed the identical `CLONE_VM|CLONE_VFORK|SIGCHLD`, which carries no namespace flag. glibc issues `vfork` as its own syscall rather than routing it through `clone`, so the omission denied it with EPERM: an inconsistency rather than a boundary, since the equivalent call was already permitted. A shell uses `vfork` to spawn a simple command and `fork` for a pipeline, which is why `/bin/true` failed with "Cannot fork" inside the sandbox while `echo x | cat` succeeded, and why every tool that shells out was broken there. This was invisible in development because bubblewrap cannot create a mount namespace in the workspace container, so the sandbox integration tests skipped; it took a real virtual machine to reach the code at all. Adds a test that runs an external command three ways, which fails on the simple-command case without the fix.

- **A stock deployment no longer reaches for a Syft binary.** The owned parsers have been the default SBOM producer since the producer flip, and Grype left the default detection set after that, but the dual-producer SBOM cross-check still defaulted to on. Its second producer is whichever one is not primary, and with the owned parsers primary that is always Syft, so the one remaining path by which a default scan depended on a third-party binary was a capability most operators never asked for. It is opt-in now. The cross-check keeps its value as an independence check and loses its claim on the default path, which is the same treatment Syft already had as a producer. The assertion that pinned it on was moved to the opt-in set with the reason recorded rather than removed, so a future change that flips it back has to argue with a test. The detection-source cross-check stays on by default: it diffs advisory data and needs no external tool.

- **An engagement that belongs to no Assessment Cycle no longer reports itself as broken.** Cycles are opt-in, so most engagements are in none, and the API says so with a 404. The header drew that as a red `not found: assessment "..." does not belong to any cycle` banner above the tabs, on every tab, for every such engagement: a normal state rendered as an outage, which is the same defect as an outage rendered as a normal state and just as misleading. The panel now distinguishes "there is no Cycle here", which shows nothing, from "the Cycle exists but cannot be read", which still says so, and a failure that is not a missing Cycle still surfaces.

- **The dashboard no longer credits Syft for work the owned parsers did.** Synapse does not use Syft or Grype; the owned parsers are the SBOM producer and the server reports `Source: ownsbom` for every scan. Two screens said otherwise: an empty Supply Chain tab read "Syft found no packages in this target", and the scan timeline described the pipeline as "SBOM (Syft)". The empty state also now names the likely cause, because "no packages" on an application that has dependencies reads as a clean result when it is an unresolved one: a manifest without a lockfile cannot be pinned unless manifest resolution is enabled. Provenance had the same problem one level down, where the scan manifest filed the generator version under a literal `syft` key whatever produced it, so a manifest read `"syft": "ownsbom/0.8.0"` and named a tool that never ran. That key feeds the SBOM cache key, the run-to-run drift report and the pinned-input list, so it is now written under a name that describes the role and read under either name, which keeps a stored manifest hashing and diffing exactly as it did.

- **`synapse-cli publish-source` works. It could not previously succeed against any server.** Three independent faults sat in one flow, each hiding the next. The analysis endpoint never sent the project key, so the CLI's check that the server returned the analysis it asked for compared a name against an empty string and always refused with "server returned an incompatible source analysis"; the key is now carried through from the project the read already resolved. Past that, the CLI picked its upload set from the analysis's measure snapshot, which the endpoint does not serve because it is large and every other consumer reads the aggregates beside it, so the field arrived empty and the run stopped at "analysis has no retainable source files"; the inventory now comes from the code-files endpoint, which is the server's own answer to that question and what the code viewer already reads. Past that, the attachment appended its audit entry with the global-chained writer, which stamps an empty tenant and no hash version, while the audit log admits a row only when the tenant matches the bound one and the hash version is 2, so under row-level security every publication failed its audit append and rolled the attachment back with it. The existing tests missed all three: the CLI fixtures served a snapshot the real server does not, and the store test connects as the database owner, which bypasses the policy. The new test drops to a role that cannot bypass it and reproduces the exact failure.

- **A screen no longer shows one record's data under another record's name.** `useFetch` kept the result in hand when its dependencies changed, so a panel that selected a different finding, occurrence, advisory or branch rendered the previous selection's payload under the new heading until the request landed. One instance of that was fixed in the SLA panel; a sweep of the 114 call sites whose dependencies can change found the same shape in the advisory occurrence history, the project branch comparison and the detection provenance chain. The hook now drops the result when the dependencies change, and takes a `keepPreviousData` flag for the call sites that ask the same question again. A manual refetch still keeps what is on screen, because that is the same question. Three call sites copy the result into their own state and so outlive the hook's: the engagement screen's findings and scan, a finding's retest list, and a finding's comment thread all drop their copy when the record changes, which closes the case where a failed load left the previous engagement's risk analysis on screen under the new engagement's name.

- **The role editor can no longer save a role nobody chose.** Every action on the member roster refetches it, and a row keeps its identity across that refetch, so an editor left open while another administrator moved that member saw its Save button re-enable itself: the button was disabled only while the selection matched the current role, and the role had changed underneath. Pressing it wrote back the role the editor had been seeded with, silently reverting the other administrator's change, and `PATCH /users/{id}` carries no version for the server to catch it. The editor now reseeds to what the server holds and says the member was moved.

- **The asset inventory's count and its page come from one snapshot.** The list read its total with a separate `COUNT(*)`, and Postgres gives each statement in a read-committed transaction its own snapshot, so a row deleted between the two made the screen report one result over an empty table. The count now rides along with the page as a window aggregate, and the separate count is left only for the count-only request and for an empty page, where there is nothing to ride on. Paging also orders by byte value rather than by the database's collation: the in-memory store sorts Go strings, and a Postgres initialised with ICU sorts `_infra` before `Billing` where Go does the reverse, which would have put different rows on the same page depending on which store answered. Adds a test that runs both stores through the same pages and compares them, covering the count-only, negative-offset and past-the-end requests that neither store had a test for, and a handler test for the criticality histogram, which had none: it is the one tenant-scoped read the hostile harness cannot reach, because the harness selects routes by their path parameter and this route has none.

- **Two figures on the asset inventory no longer look like one.** "Total assets" follows the filter and the critical count is the whole estate, so narrowing the list to two rows read as "Total assets 2" beside "Critical 37". Both cards name their scope when a filter is active.

- **A one-time credential no longer outlives the moment it is shown.** A security review of the user-administration work found four issues, none exploitable remotely and all worth closing. A rotated API key was rendered in the member row and left there: the row keeps its React key across the roster refetch, so the plaintext survived every later action and stayed readable in the DOM until the route unmounted, which made the "shown once" line beside it untrue. Both the rotated key and a newly created user's key now use one panel that masks the value until it is revealed, offers a dismiss, clears when any other action on the row starts, and clears when the screen unmounts. The clipboard fallback used on plain-HTTP origins removed its hidden textarea after `execCommand`, so a browser that has dropped that API left the credential in `document.body` for the life of the tab; removal moved into a `finally`. The role change echoed back a name from the roster snapshot, and the server treats a non-empty name as an edit, so changing someone's role could silently revert a rename another admin had made and attribute it to the wrong person; only the role is sent now. Finally the browser-sweep tooling wrote screenshots of a live tenant to a fixed, world-readable `/tmp` path that could be pre-created as a symlink, and injected the API token into every origin the browser context loaded; it now writes to a fresh `0700` directory and sets the token only on the origin under test.

- **Five defects a browser sweep found, four of them visible on screen.** Driving all 75 screens in a real browser against a live backend surfaced problems no unit test had: the Integrations screen rendered `Cannot read properties of null (reading 'map')` because a default parameter only fills in for `undefined` and the server marshals an empty slice as `null`; the connector form put its Provider label hard against the select, because `Field` rendered its label as an inline span that shared a line with any inline-level control while every Input stacked normally; the engagement table's severity breakdown ran past its cell when a finding had no severity, so a row read as `1 unratedNot scanned`; the dependency tree rendered a disabled, nameless toggle button on every leaf, 1,178 of them on one project; and an icon-only tooltip trigger on the scan timeline announced as "button". The Team screen's add-member row also squeezed its name input to a few characters on a phone. All are fixed, and the sweep now also reads the error text a screen displays, which is how the Integrations crash had passed every other check.

- **User administration is reachable: change a role, revoke access, restore it, rotate a key.** A route-by-route audit of the backend against the shipped frontend bundle found that `PATCH /users/{id}`, `POST /users/{id}/disable`, `POST /users/{id}/enable` and `POST /users/{id}/rotate-key` had existed since the user model shipped and had no client method and no control. The dashboard could add a person to the tenant and nothing else: no way to adjust what they can do, no way to take their access away, and no way to rotate an API key that had leaked. The Team settings screen now carries all four on each member row. Changing a role is an explicit edit with a Save rather than a control that writes on selection, because moving someone to admin or down to read-only is a privilege change and a stray click should not be able to make one. The rotated key is shown once with that stated where it is read, matching how a newly created user's key already behaved. `UserRole` also named only `admin` and `member`, so the UI could not express `consultant`, `reviewer` or `readonly`; it now names every role the server accepts.

- **The evidence badge and the AI-triage panel stopped treating "could not check" as "nothing to report".** A screen-by-screen audit of loading, empty and error handling found two surfaces that rendered nothing at all on failure. The evidence badge showed "Evidence verified" or "Evidence tampered" and disappeared when the check failed, and `api.evidence` flattened every failure into null, so an unreachable evidence service looked exactly like an engagement with a clean hash chain: a reader takes the absence of a tamper badge as the absence of tampering. The read now treats 404 as the real "no ledger yet" answer and lets every other failure reach the caller, and the badge carries a third, explicit "Evidence unchecked" state whose tooltip says it is not a statement that the chain is intact. The finding's AI-triage and analysis panel caught its judgment request into an empty array and then rendered nothing, so a failed load looked like a finding nobody had analysed; it now says the record could not be loaded.

- **The engagement screen stopped rendering a findings outage as an engagement with no findings.** `api.findings` and `api.latestScan` were caught into an empty array and a null, so a failing findings service rendered the Findings tab's empty state and a zero on the tab bar, which on a security engagement is the most consequential false all-clear the screen can produce. Findings failures are surfaced. For the latest scan, 404 remains the ordinary "no scan yet" state and stays silent; every other failure is shown rather than presented as an engagement that has never been scanned. The same applies to the imported-SBOM lookup.

- **Review follow-ups: five screens stopped presenting one record as another, or an outage as a count.** An independent QA, security, and Codex review of the changes above found defects of the same family they were meant to remove. The remediation-SLA transition panel kept the previously selected finding's transition history, deadline assessments, typed rationale, and chosen target state on screen under the newly selected finding's title, so a mandatory audit rationale could be written against the wrong finding; the panel is now keyed on the finding and reads `loading` from the fetch rather than inferring it from data that has not been replaced yet. The same unkeyed-component defect in the code-quality issue inspector carried a typed rationale and a seeded target status from one issue to the next. A failed count on the asset inventory rendered as the numeral zero, a false all-clear, and now reads "Unavailable". An initial failure of the SLA list rendered as a spinner that never resolved, because the null check ran before the error check. A failed baseline-snapshot load left the comparison configuration on "Preparing comparison options…" indefinitely. The two SLA history columns arrived from the server in opposite chronological orders and are now sorted into one stated direction. Both new dialogs minted a fresh `Idempotency-Key` per attempt, so an operator retrying after a lost response was told another operator had acted; each dialog now holds one key for its lifetime, and a conflict stops offering a submit that can only fail again. A 409 is no longer reported as a concurrent operator when the server cannot distinguish that from a still-running scan job. The finalize action is hidden from accounts without the operate capability the route requires, and runs excluded for having no sealed provenance lanes are counted rather than silently dropped. A failed lazy chunk, which after the split affects 24 tabs instead of one, now retries once and then reloads the page once, instead of being cached as a permanent rejection that no retry can clear.

- **The dashboard no longer reports an outage, or a later page, as a clean result.** A frontend and backend audit against a live stack (real PostgreSQL, MSW disabled) found four places where the UI answered a question it could not actually answer. The asset detail screen resolved its key-based URL by searching only the first page of the asset list, so any asset past that page rendered "Asset not found" although it existed; it now issues a single request to the detail route, which already resolves an id or a tenant-scoped business key server-side (`businessassetuc.Service.Get` falls back to `GetBusinessAssetByKey`), so a 404 means the asset is absent for this tenant rather than absent from the page that happened to be looked at. The asset inventory read "Total assets" from the backend but computed "Critical" from the visible page, under-reporting critical assets across a multi-page estate; the critical count now comes from a filtered count query, and the lifecycle and posture figures, which have no aggregate endpoint, say "on this page" so they are not read as estate-wide. The fleet coverage screen swallowed every desired-capability failure into an empty section, so an outage looked like "no capability gaps"; feature-off (404) still stays silent, and every other failure is surfaced. After a review decision, a failed evidence-ledger refresh left the previous hash-chained ledger on screen with no indication it was stale, and now says so.

- **Capability-named benchmark workflows for the remaining EPIC dimensions (EPIC #1034, #1043).** The benchmark CI topology now matches the capability inventory, so each dimension has a workflow that owns its orchestration while the domain issues keep owning corpus semantics and thresholds. `owned-default-readiness.yml` is the hard gate for the owned-only default switch (#1037): it runs the comparator-relative accuracy and committed-ratchet evidence, the owned-only path that needs neither Syft nor Grype, the Unknown and unsupported coverage-explicitness suites, and the owned dependency-graph plus advisory-matching suites on every event, then gates the flip itself only on the designated candidate revision (`vars.OWNED_DEFAULT_CANDIDATE_SHA`), which must additionally prove its committed evidence is current rather than outrunning the last accepted trusted capture. Asserting currency on every ordinary push would leave the check permanently red until that capture lands, so the candidate predicate keeps it a real verdict. `security-accuracy.yml` (secrets, IaC/misconfiguration, runtime host-CVE) and `dynamic-security-benchmark.yml` (passive DAST, CSPM) close the #1040 dimensions; both are PR-safe because every corpus is a local labeled fixture, so they carry no credentials, reach no live target, and mutate nothing, and a CSPM resource whose state is unknown stays `NotAssessed`. Their competitor differentials install the versions pinned in `docs/benchmarks/competitor-identity.json` (gitleaks 8.30.1, checkov 3.3.19) and stay comparison-only, never failing the build, skipping cleanly when a competitor is unavailable. `performance-benchmark.yml` runs the six committed perf gates, which ratchet on median bytes allocated and compare wall-clock latency only within the same environment digest, so no cross-hardware comparability is claimed. `owasp-benchmark.yml` is renamed to `sast-benchmark.yml` to match the inventory; its display name and every job name are unchanged, so required checks are unaffected, and it already owned the consolidated OWASP BenchmarkJava, Securibench Micro, and Juliet scorecards. Every new workflow pins its actions by commit SHA, declares least-privilege `contents: read`, sets an explicit timeout and a cancel-in-progress concurrency group, and reports through an always-running aggregator job so a required check can never pass by silently skipping.

- **Inline fully-qualified types make OWASP `ldapi`/`xpathi` detect, and their floors are committed (C1, EPIC #1034, #1039).** The Java `ldapi` (CWE-90) and `xpathi` (CWE-643) sinks are import-gated, but OWASP BenchmarkJava spells its APIs fully qualified inline (`javax.naming.directory.InitialDirContext`, `javax.xml.xpath.XPath`) with no `import` statement, so the gate never fired and both scored 0 recall. The Java facts extractor now lowers each inline fully-qualified type reference to a file-scoped on-demand import carrying the full FQN, so `RequiresImport` matches Java's actual semantics; the method-name floor still has to hold, so the gate never widens a match on its own, and a parent-package type (`javax.xml.XMLConstants`) never satisfies a child anchor (`javax.xml.xpath`). Only the outermost `scoped_type_identifier` is recorded, and the FQN length and per-file count are bounded, so a hostile deep or over-long inline name cannot blow up parsing or discard the document. On the pinned v1.2 corpus (`TestOWASPBenchmarkScorecard`) this takes `ldapi` recall 0.00 to 0.519 and `xpathi` 0.00 to 0.600, and also lifts the import-gated reflected-`xss` recall to 0.390, with `cmdi`/`sqli`/`pathtraver` unchanged. `ldapi` (floor 0.50) and `xpathi` (floor 0.55) join the committed recall ratchet, completing the "committed floors follow separately" step for those two categories.

- **CentOS Linux 7 host advisory coverage as a RHEL-7 approximation (B1, EPIC #1034, #1037).** The owned OS-package matcher now keys CentOS Linux 7 packages to the `Red Hat:7` advisory ecosystem. CentOS Linux 7 is a downstream rebuild of RHEL 7 whose base packages carry RHEL-7 NEVRs, and there was never a "CentOS Stream 7" (Stream began at 8), so `VERSION_ID=7` unambiguously means the RHEL 7 rebuild. The native `rpmvercmp` comparator orders CentOS's `.el7.centos` dist tag against RHEL's `.el7_N` errata, so a below-fix CentOS 7 package is correctly flagged while a CentOS rebuild at or past the fix is not. CentOS Stream and CentOS 8 or later stay `coverage=unsupported` because `VERSION_ID=8` is ambiguous (Stream vs the discontinued CentOS Linux 8) and Stream runs ahead of RHEL, so a RHEL fixed version would be a false match; they are never aliased to RHEL. CentOS 7 findings are surfaced with a structured `coverage=approximate` provenance warning, and EPEL/SIG/third-party RPMs, which are absent from RHEL advisories (EPEL keeps a namespace disjoint from RHEL), produce no finding rather than a false match. The owned-only default switch for #1037 stays hard-blocked on its A1+A2 oracle child; this change is the comparator/feed coverage slice.

- **Machine-readable cross-dimension benchmark aggregation that preserves per-dimension semantics (EPIC #1034, #1040).** A new `benchagg` reducer combines the owned scanner dimensions' accuracy results (secrets, IaC/misconfiguration, DAST, CSPM, runtime host-CVE, SAST per-CWE) into one machine-readable report without erasing each dimension's truth definition, the #1040 aggregation contract. Each dimension is a `DimensionResult` carrying its own `MetricSemantics` (what a positive is, the counted unit) plus its confusion matrix and committed floors; `Aggregate` emits one row per dimension with that dimension's own recall/precision and floors-met verdict, and the overall status is the conjunction of every dimension meeting its floors, never a single cross-dimension confusion matrix (which would conflate, say, a secrets true-positive with a CSPM one). It refuses duplicate or empty dimension ids, sorts rows for a deterministic artifact, serializes to JSON, and reports exactly which dimensions failed via `FailingDimensions`.

- **OS-package cataloging performance gate with a committed baseline (A6, EPIC #1034, #1040).** OS-package cataloging is the dominant per-image detection cost after rootfs assembly, so it now has its own performance regression gate. Over a pinned fixture rootfs (a 1500-package dpkg status DB) it samples per-catalog latency and bytes allocated and ratchets on the median allocated bytes against a committed baseline (`docs/benchmarks/ospkg-catalog-perf.json`) with a 30% tolerance, mirroring the other owned perf gates: deterministic allocation gates in any CI environment, latency is recorded and compared only within the same environment digest, the workload asserts its cataloged component count so fixture drift cannot make the ratchet a no-op, a missing or malformed baseline fails, and the ceiling decision is unit-tested. It measures cataloging in isolation (a fixture rootfs), not OCI layer extraction, which is environment-specific. The gate skips under `-short`.

- **CycloneDX SBOM-ingest performance gate with a committed baseline (A6, EPIC #1034, #1040).** The owned SBOM-ingest path now has a performance regression gate for the "pinned SBOM" target class. Over a pinned CycloneDX 1.5 SBOM (1500 components) it samples per-parse latency and bytes allocated and ratchets on the median allocated bytes against a committed baseline (`docs/benchmarks/cyclonedx-import-perf.json`) with a 30% tolerance, mirroring the source-tree gates: deterministic allocation gates in any CI environment, wall-clock latency is recorded and compared only within the same environment digest, the workload asserts its parsed component count so fixture drift cannot make the ratchet a no-op, a missing or malformed baseline fails, and the ceiling decision is unit-tested. The gate skips under `-short`.

- **Owned SBOM-producer performance gate with a committed baseline (A6, EPIC #1034, #1040).** The owned SBOM producer now has a performance regression gate for the "pinned source" target class, complementing the secret-scan gate. Over a pinned synthetic source tree (a deterministic npm lockfile plus go.mod, 1200 components) it samples per-generation latency and bytes allocated and ratchets on the median allocated bytes against a committed baseline (`docs/benchmarks/ownsbom-perf.json`) with a 30% tolerance. Allocation is deterministic for a given Go toolchain and input, so it gives a stable cross-machine regression signal that gates in any CI environment, while wall-clock latency (p50/p95) is recorded and compared only within the same environment digest. The workload asserts its expected component count so fixture drift cannot silently make the ratchet a no-op, a missing or malformed baseline fails rather than disabling the gate, and the `allocCeiling` decision is unit-tested without a live generation. The gate skips under `-short`.

- **Owned CSPM posture accuracy gate with NotAssessed semantics (A5, EPIC #1034, #1040).** The owned cloud-posture evaluator now has a committed accuracy gate over a fixture inventory. `Evaluate` is a pure function over explicit provider facts, so the corpus is a fixture inventory with a known expected finding per resource: no cloud account is contacted and nothing is mutated (the dimension's "no production cloud mutation"). Ten resources cover the six posture rules (storage-public, compute-public, identity-wildcard, unused-privileged-identity, encryption-disabled, sensitive-public-path), each shaped to trip exactly one rule, plus a compliant resource and an unknown-state resource that is NotAssessed (produces no finding). A dedicated test asserts an unknown-state resource yields no finding while the same resource with an explicit disabled fact is flagged, so inaccessible evidence is distinguished from compliant evidence rather than silently passing. Owned recall/precision are ratcheted at 1.0 for the curated corpus.

- **Owned DAST passive-check accuracy gate (A5, EPIC #1034, #1040).** The owned DAST passive checks now have a committed accuracy gate over a labeled corpus of synthetic observations. The checks are deterministic evaluators over recorded observations (missing security headers, insecure cookie flags, exposed source-map / well-known artifacts, configured auth-weakness markers), so the corpus is a set of observations with a known expected finding, authorization-safe by construction — no target is contacted, satisfying the dimension's "deterministic expected observations, authorization-safe execution". Each vulnerable observation trips exactly one check and clean observations trip none; recall (the expected check fires) and precision (no clean observation is flagged and no vulnerable observation trips a different check) are ratcheted at 1.0 for the curated corpus.

- **Runtime host-CVE correlation accuracy gate (A5, EPIC #1034, #1040).** The owned advisory matcher now has a committed accuracy gate over a labeled corpus of installed OS packages scored against fixture advisories, covering the four dimensions the runtime host-CVE dimension names: package identity, advisory version range under the native distro ordering (dpkg / apk / rpm), alias resolution, and unsupported-distro behavior. Nine cases across Debian, Alpine, and Red Hat check that a version below the fix correlates while the fix and past-fix do not, the wrong package name does not, and an unsupported distro family fails closed (a vulnerable-looking version is not silently reported affected) rather than being ordered lexically; a second test asserts alias closure resolves a CVE to its GHSA id and back. The gate is pure domain (fixture advisories plus labeled cases, no feed ingestion or network) so it does not touch the separately gated SCA oracle, and owned recall/precision are ratcheted at 1.0 for the curated corpus.

- **Owned scan-performance gate with a committed baseline (A6, EPIC #1034, #1040).** The owned secret scan now has a performance regression gate: over a pinned workload it samples per-scan latency and bytes allocated, and ratchets on the median allocated bytes against a committed baseline (`docs/benchmarks/secretscan-perf.json`) with a 30% tolerance. Allocation is deterministic for a given Go toolchain and input (it does not depend on CPU count or clock speed), so it gives a stable cross-machine regression signal that gates in any CI environment, where wall-clock latency would only be noise; latency (p50/p95) is recorded and compared to the baseline only within the same environment. The baseline records the environment digest, Go version, sample count, median allocated bytes, and latency percentiles, per the issue's requirement to commit measured baseline values under `docs/benchmarks/`. The gate skips under `-short`.

- **IaC misconfiguration accuracy gate and Checkov differential (A5, EPIC #1034, #1040).** The owned IaC misconfiguration engine now has a committed accuracy gate over a labeled corpus and, when Checkov is installed, a comparison-only head-to-head. Because both engines carry dozens of policies per resource, the comparison is scoped per misconfiguration category: each category pairs a bad fixture with its fixed good fixture and names the owned rule and the Checkov check that represent it, so an unrelated policy firing on the good fixture is never counted as a false positive for that category. Six categories span Terraform and Kubernetes (RDS encryption, security-group open ingress, S3 public-access-block, and Kubernetes privileged / host-network / allow-privilege-escalation). The owned engine measures 1.000 recall / 1.000 precision, matching Checkov 3.3.19's 1.000 / 1.000 across all six. The owned floors gate in normal CI; Checkov is comparison-only and skips cleanly when absent or erroring.

- **Secrets accuracy gate and gitleaks differential (A5, EPIC #1034, #1040).** The owned secret scanner now has a committed accuracy gate over a provenance-backed labeled corpus: fake, non-live credentials in valid provider format (AWS, GitHub, GitLab, Slack, Stripe, Google, SendGrid) plus false-positive traps (AWS's documented example key, a placeholder, a low-entropy filler), defined in code and materialized to a temp directory at test time. Each planted value matches its provider's exact format so it exercises the dedicated provider rule in both scanners, and the head-to-head compares like with like. Owned recall and precision are ratcheted; a pinned gitleaks 8.30.1 is run as a comparison-only baseline (never a gate; it skips cleanly if absent or erroring). On the corpus the owned engine measures 1.000 recall / 0.875 precision versus gitleaks' 1.000 / 1.000 — the owned engine matches gitleaks on recall and trails by one false positive, its generic-secret rule flagging a `your-api-token-here` placeholder that gitleaks leaves alone.

- **Semgrep CE differential on the SAST benchmark, comparison-only (A3, EPIC #1034, #1039).** A Semgrep SARIF normalizer reduces Semgrep CE output to the same `(file, line, CWE)` findings the owned engine emits (reading each finding's CWE from the matched rule's tags), so the two are scored on the identical Securibench answer key and compared per CWE. Semgrep is comparison data, never a gate: the owned recall ratchet stands on its own, and a missing or regressed Semgrep report never fails the build. The recorded head-to-head (Semgrep CE 1.177.0, ruleset `p/java`, exact-line matching) is honest about where the owned engine stands today: it ties Semgrep on SQL injection (CWE-89, 0.833 recall / 1.000 precision both) and trails it slightly on reflected XSS (CWE-79: owned 0.629 recall / 0.750 precision vs Semgrep 0.645 / 0.870), the precision gap coming from the owned engine flagging Securibench's sanitized `/* OK */` XSS traps that it has no output-encoding sanitizer to clear. The differential is wired through `SYNAPSE_SEMGREP_SARIF` and skips when unset.

- **Juliet Java SAST benchmark harness with a per-CWE ratchet (A3, EPIC #1034, #1039).** The owned Java taint engine is now scored against the Juliet Java test suite (NIST SARD, the find-sec-bugs checkout) through the generalized per-CWE `sastbench` reducer, adding a third pinned SAST corpus beside OWASP BenchmarkJava and Securibench Micro. Juliet's ground truth is method-based (a modeled sink inside a `bad*` method is a real flaw; the same sink inside a `good*` method is safe), so the loader classifies each `/* POTENTIAL FLAW */`- or `/* FIX */`-anchored sink by its enclosing top-level method (tracked by Juliet's rigid four-space method indentation, not brace counting), yielding exactly one case per flaw. Only single-file test cases and the CWE classes the engine models are scored (CWE-89 today); multi-file split-flow cases and unmodeled classes are skipped, never misscored. Facts are extracted in bounded batches to stay under the synapse-ast output cap. On the pinned corpus (1320 single-file CWE-89 cases, 5765 labeled sinks) the owned engine measures 1.000 precision (zero of 4385 safe traps flagged, correctly distinguishing tainted from constant or sanitized sources) and 0.304 recall (420 of 1380 true SQL-injection flaws across Juliet's source/sink/flow variety), scored honestly rather than curated. Committed floors ratchet recall and a precision tripwire. The test is gated on `SYNAPSE_JULIET_DIR` + `SYNAPSE_AST_BIN` and content-pins the answer key by digest, so it skips cleanly in normal CI and its workflow orchestration is left to #1043, like the OWASP and Securibench gates.

- **Securibench Micro SAST benchmark harness with a per-CWE recall ratchet (A3, EPIC #1034, #1039).** The owned Java taint engine is now scored against the Securibench Micro corpus (Apache-2.0, a standard Java taint-propagation benchmark) through the generalized per-CWE `sastbench` reducer. Its inline `/* BAD */` / `/* OK */` markers are parsed into a line-anchored answer key, the CWE inferred per line from the sink call, and a marked line whose sink the engine does not model is reported as unclassified rather than misscored. Detections are matched to markers on the exact sink line (both the engine and the answer key anchor there), so the numbers are per-statement. On the pinned corpus the owned engine measures 0.629 recall / 0.750 precision on reflected XSS (CWE-79) and 0.833 recall / 1.000 precision on SQL injection (CWE-89) — the one SQL miss is `stmt.execute(...)`, which the engine deliberately does not model as a SQL sink, honestly scored as a false negative rather than hidden. Committed floors ratchet those so a regression fails. The test is gated on `SYNAPSE_SECURIBENCH_DIR` + `SYNAPSE_AST_BIN` and content-pins the corpus by an answer-key digest (like the OWASP gate), so it skips cleanly in normal CI and its workflow orchestration is left to #1043.

- **Java taint gains reflected-XSS (CWE-79) response-writer sinks (C2/A3, EPIC #1034, #1039).** The owned Java value-flow engine now flags untrusted input reaching a servlet response writer (`PrintWriter.println`/`print`/`write`, `ServletOutputStream`), the reflected-XSS pattern that dominates standard SAST corpora. The method names are generic (`System.out.println` logs, `StringWriter.write` buffers), so the sink is import-gated through `JavaCallablePattern.RequiresImport` on `javax.servlet` / `jakarta.servlet`: it fires only in a file that imports the servlet API, where a `.println`/`.write` of tainted data is a response write. Findings are propose-only and separately verified; a servlet file that also logs via `System.out` is a propose-only false match. No XSS output-encoding sanitizer is modeled, because a value-based sanitizer wall cannot tell the writer's output context (HTML body vs JavaScript vs attribute) and treating one encoder as clearing the generic writer sink would hide a context-mismatched XSS. XSS is not an OWASP-scored category, so the cmdi/sqli/pathtraver recall ratchet is unaffected.

- **SAST benchmark scorecard generalized to per-CWE corpora (A3 foundation, EPIC #1034, #1039).** The `sastbench` reducer gains a CWE-keyed, location-aware scoring path alongside the OWASP category-keyed one, so corpora whose ground truth is line-anchored (Juliet) or annotation-anchored (Securibench Micro) score on the same deterministic reducer. It mirrors the `cqbench` contract: a versioned corpus and report, a corpus-digest binding so a baseline comparison across different corpora is refused, a comparison-only competitor head-to-head, and a per-CWE recall ratchet with a precision tripwire, adding the real/safe (true-vulnerability vs sanitized-trap) axis a SAST corpus needs. `ImprovedOverBaseline` is the post-triage precision acceptance check (no per-CWE precision regression, at least one improvement). The OWASP BenchmarkJava path is unchanged.

- **Java taint gains LDAP (CWE-90) and XPath (CWE-643) sinks and an LDAP-filter sanitizer (C1, EPIC #1034, #1039).** The owned Java value-flow engine now models LDAP injection at the `DirContext.search` filter argument and XPath injection at the `XPath.compile`/`XPath.evaluate` expression argument. Both were previously declined because their method-name floors (`search`/`evaluate`/`compile`) are too generic to ship alone; they are now IMPORT-GATED through a new `JavaCallablePattern.RequiresImport`, so the floor fires only in a file that imports the anchoring API (`javax.naming`, `javax.xml.xpath`), including a wildcard `import javax.naming.directory.*`. Findings stay propose-only and separately verified. The one modeled Java sanitizer, OWASP Java Encoder `Encode.forLdap`, clears only CWE-90 on the value it returns and is import-anchored on `org.owasp.encoder.Encode`, so a same-named local method never counts as the escaper. Only the search filter is modeled, paired with its exact escaper `forLdap`; the base-DN argument and `forDn` are not modeled because a value-based sanitizer wall cannot tell the DN context from the filter context, and conflating them would hide a real DN injection. No XPath sanitizer is modeled because XPath injection is soundly fixed by parameterization, not encoding. OWASP Benchmark `ldapi`/`xpathi` scorecard categories are not enabled yet (committed floors and the benchmark workflow follow separately), so the cmdi/sqli/pathtraver recall ratchet is unaffected.

- **Python taint refines display-literal fields (D5.9c, EPIC #1034).** The owned Python taint engine now desugars a dictionary, list, or tuple display bound to a fresh local (`d = {'a': input(), 'b': 'safe'}`) into a born-empty container plus one keyed write per entry, so a read of a clean key (`d['b']`) is no longer tainted by a sibling entry while a read of the tainted key (`d['a']`) still is. It reuses the D5.9b born-empty refinement and its refinability proof: the container is refined only when it provably cannot alias, escape, take a caller-controlled key, be mutated from a nested scope, or be read at a dynamic key. Any display construct that defeats exact per-key reasoning widens to whole-container taint and never hides a flow: a `*`/`**` splat, a nested display value, a key whose text does not identify one runtime key (float, bool, bytes, tuple, f-string, escaped or non-decimal), or a rebinding. Duplicate literal keys share one refined slot and stay sound: a same-key read binds to every prior write, so the tainted entry still flows.

- **C# exception-handling detectors (EPIC #1120).** Three new AST rules close much of the C# detector-depth gap toward SonarQube's C# analyzer. `csharp-ast-throw-generic-exception` flags `throw new Exception(...)`, `SystemException`, or `ApplicationException` (including namespace-qualified forms), matching SonarQube S112: a generic exception forces every caller to catch everything. `csharp-ast-rethrow-loses-stacktrace` flags rethrowing a caught exception with `throw ex;`, which resets its stack trace (SonarQube S3445 / CA2200); a bare `throw;`, a specific exception, and a wrapping `throw new ...(ex)` are not flagged. `csharp-ast-unused-catch-variable` flags a catch clause whose bound exception variable is never used in a non-empty block (SonarQube CS0168); a used variable, a binding-less `catch (T)`, and an empty catch (owned by the empty-catch rule) are not flagged.

- **C/C++ enters the code-quality head-to-head, measured against cppcheck (EPIC #1120).** SonarQube Community Edition does not analyze C/C++ (Developer Edition only), so the benchmark now runs cppcheck as the competitor baseline for those languages and folds its findings into the same flat export the scorecard reducer consumes (`scripts/cqbench/cppcheck_to_export.py`). A C dangling-stack-pointer fixture is added; the owned engine and cppcheck both flag it as a bug on the same line. The corpus now spans six languages (C, Go, Java, JavaScript, Python, Ruby).

- **Ruby duplicate case/when detection (EPIC #1120).** A new AST rule `rb:duplicate-when-condition` flags a `when` branch whose condition repeats an earlier `when` in the same `case` expression. Ruby takes the first matching branch, so the duplicate is dead code, usually a copy-paste error. It compares the whitespace-normalized source of each `when` pattern (so a `when 3` after `when 2, 3` is caught) and keeps a per-`case` seen-set (so the same literal reused across independent `case` expressions is not flagged). Reported as a reliability bug, matching SonarQube ruby:S1862.

- **Code-quality benchmark measures the full owned engine, plus two rule fixes (EPIC #1120).** The owned-vs-SonarQube-CE head-to-head ran the engine without its synapse-ast sidecar and over fixtures under a `testdata/` path that the AST source walker treats as vendored, so it recorded the recall of a regex-and-duplication subset instead of the shipped engine. The benchmark now materializes each corpus fixture into a clean working directory before analysis, and the workflow builds the cgo sidecar and points the gate at it, so the AST bug and structural detectors are measured. A stricter ratchet floor set (`floors_ast.json`) gates the full engine when the sidecar is present, while the non-AST floors keep `go test ./...` green without it. Two rules are corrected in the process: `python-bare-except` moves from bug to code smell to match SonarQube's category (python:S5754) and common Python linters, and `js-eqeqeq` no longer reports the `== null` / `!= null` idiom as a coercion bug (the `js-eq-null` smell still covers it), matching eslint's `eqeqeq { "null": "ignore" }`. The corpus now spans five languages: it adds a JavaScript identical-branches case, a Ruby duplicate case/when case, a Go self-assignment case, and a Java identical-branches case. The workflow compiles the corpus Java fixtures and passes `sonar.java.binaries` so SonarQube can analyze them (its Java sensor refuses uncompiled sources).

- **Coverage-aware complexity rollups and pinned analysis deltas (#1133, EPIC #1120).** Project Code Quality
  now aggregates AST cyclomatic and cognitive complexity from functions to files, directories, and the
  project root with per-file parse coverage. Unsupported-language files are explicitly not applicable and
  excluded from aggregate coverage, while supported files that fail parsing remain unavailable instead of
  becoming false zeroes. Compatible consecutive analyses persist signed per-path deltas (including
  reductions), baseline analysis provenance, schema versions, and measured/eligible coverage; unknown
  branches, incompatible sources, legacy evidence, and missing paths fail closed with explicit reasons.
  The Measures API/OpenAPI contract and dashboard expose current totals, `Δ` values, and coverage badges.

- **PR decoration wired end to end (#1125, EPIC #1120).** `synapse-cli gate --decorate` posts the quality-gate result back to the pull/merge request on the CI's forge (commit status, check/report, and a summary comment), choosing the GitHub/GitLab/Bitbucket adapter from the CI provider and authenticating with `SYNAPSE_DECORATION_TOKEN`; `--dry-run` previews the resolved target with no network write and no token. The server decorates automatically for a PR-ref analysis when the project opts in (`PUT /api/v1/projects/{key}/decoration`), through one provider-multiplexing decorator that resolves the write credential from the tenant's SCM connector store per call. Decoration is off for every project by default (a new `decorate_pull_requests` column, defaulting false), fail-soft (a forge error never fails the analysis or the gate), and idempotent. The ALM setup and token scopes are documented per provider in the CLI guide.

- **GitLab merge-request decoration adapter (#1123, EPIC #1120).** An owned `GitLabDecorator` publishes the quality-gate verdict to GitLab through the commit-status and merge-request note APIs, idempotently: a rerun updates the one owned status and the one marker-tagged note in place rather than duplicating them, the connector token is presented as `PRIVATE-TOKEN` and never rendered into payloads or errors, and each surface fails soft and independently so the scan is never failed by a forge write. It also renders the native GitLab Code Quality report (`gl-code-quality-report.json`, CodeClimate schema) deterministically, with a stable content fingerprint per finding, so GitLab shows inline quality diffs once the report is emitted. The adapter is network-free until the CLI/server wiring (#1125) composes it.
- **Bitbucket pull-request decoration adapter (#1124, EPIC #1120).** An owned `BitbucketDecorator` publishes the quality-gate verdict to Bitbucket Cloud through the build-status, Code Insights (report plus annotations), and pull-request comment APIs, idempotently: the build status is keyed and skipped when unchanged, the Code Insights report is upserted under one owned id, annotations upsert by a stable per-finding external id in batches of 100, and the one marker-tagged comment is updated in place. The connector token is presented via HTTP Basic auth and never rendered into payloads or errors, each surface fails soft and independently so the scan is never failed by a forge write, and pagination cursors are pinned to the Bitbucket host. The adapter is network-free until the CLI/server wiring (#1125) composes it.
- **Bitbucket pull-request decoration adapter (#1124, EPIC #1120).** An owned `BitbucketDecorator` publishes the quality-gate verdict to Bitbucket Cloud through the build-status, Code Insights (report plus annotations), and pull-request comment APIs, idempotently: the build status is keyed and skipped when unchanged, the Code Insights report is upserted under one owned id, annotations upsert by a stable per-finding external id in batches of 100, and the one marker-tagged comment is updated in place. The connector token is presented via HTTP Basic auth and never rendered into payloads or errors, each surface fails soft and independently so the scan is never failed by a forge write, and pagination cursors are pinned to the Bitbucket host. The adapter is network-free until the CLI/server wiring (#1125) composes it.
- **GitLab merge-request decoration adapter (#1123, EPIC #1120).** An owned `GitLabDecorator` publishes the quality-gate verdict to GitLab through the commit-status and merge-request note APIs, idempotently: a rerun updates the one owned status and the one marker-tagged note in place rather than duplicating them, the connector token is presented as `PRIVATE-TOKEN` and never rendered into payloads or errors, and each surface fails soft and independently so the scan is never failed by a forge write. It also renders the native GitLab Code Quality report (`gl-code-quality-report.json`, CodeClimate schema) deterministically, with a stable content fingerprint per finding, so GitLab shows inline quality diffs once the report is emitted. The adapter is network-free until the CLI/server wiring (#1125) composes it.
- **Recommended and Strict quality-profile presets per language (#1136, EPIC #1120).** Alongside the existing "Synapse way" built-in, every language now offers two more built-in profiles a project can select per language: **Recommended** activates every rule whose default severity is Low or higher and leaves info-level rules off to cut noise, and **Strict** activates every rule with its severity escalated one level (info→low→medium→high→critical) so the gate treats issues more seriously. The presets are generated deterministically from the rule catalog, immutable like the default, listable and assignable through the existing quality-profile API, and applied through the same overlay bridge, so no new subsystem is introduced.
- **Branch and pull-request comparison in the Code Quality dashboard (#1128, EPIC #1120).** A new Comparison tab on a project lets a user pick a base and a compare target (a branch, labelled long-lived or short-lived, or a pull request derived from its analysis CI context) and see the two side by side: each side's Quality Gate verdict, and an overall-code metric table (security, reliability, maintainability, coverage, duplications, hotspots reviewed) with a per-metric Improved/Regressed/No-change indicator that respects each metric's direction (a lower rating grade, higher coverage, and lower duplication are improvements). The selection is URL-driven (`?base=`/`?head=`) and swappable, and the view handles loading, not-analyzed, and error (with retry) states in both themes. The analysis CI mapping now surfaces the pull-request number and target branch so PRs are selectable.

- **Pull-request analyses are first-class: New Code is measured against the target branch (#1127, EPIC #1120).** When an analysis is for a pull request (its CI context carries a PR number and a target branch), its New-Code baseline is the latest analysis on the target branch, not the PR head's own history, so the PR gates on what it adds relative to where it will merge. This re-bases every `new_*` gate metric and the decoration's new-issue/new-coverage summary automatically. `synapse-cli scan` in a pull-request pipeline now defaults its `--base` to `origin/<target-branch>` (an explicit `--base` still wins), so the CLI's new-code finding scoping is target-relative too. A non-PR analysis is unchanged: it still diffs against its own recording branch.
- **Dart and Terraform SAST language-pack coverage (#1135, EPIC #1120).** The owned SAST language pack now covers **Dart** (greenfield: avoid-print, empty-catch swallowing an exception, cleartext HTTP, and hard-coded credentials) and adds **Terraform/HCL** quality rules that complement, rather than duplicate, the IaC misconfig engine (a deprecated interpolation-only string, and a general cleartext http:// endpoint). Dart files (`.dart`) and Terraform files (`.tf`/`.tfvars`/`.hcl`) are gated by extension like every other language. Dockerfile is intentionally not added to the language pack because the IaC misconfig engine already covers it comprehensively. Each new rule fires on its noncompliant example and stays silent on its compliant one, verified by a per-language corpus test.
- **Pull-request analyses are first-class: New Code is measured against the target branch (#1127, EPIC #1120).** When an analysis is for a pull request (its CI context carries a PR number and a target branch), its New-Code baseline is the latest analysis on the target branch, not the PR head's own history, so the PR gates on what it adds relative to where it will merge. This re-bases every `new_*` gate metric and the decoration's new-issue/new-coverage summary automatically. `synapse-cli scan` in a pull-request pipeline now defaults its `--base` to `origin/<target-branch>` (an explicit `--base` still wins), so the CLI's new-code finding scoping is target-relative too. A non-PR analysis is unchanged: it still diffs against its own recording branch.
- **Suppressing interprocedural JavaScript Tier-2, opt-in and soundness-gated (#1139, EPIC #1120, from #1042/#1114).** The interprocedural JS call-graph recorder (#1058) was raise-only: it proved an affected npm export REACHED through first-party wrappers but never proved one unreached. `SYNAPSE_JSREACH_INTERPROC_TIER2_ENABLED` (off by default) now lets it also mint a not-reachable Tier-2 judgment for an export proven unreached, which the export path turns into an OpenVEX `not_affected`. Suppression fires only under a strict, sound-by-construction invariant: the affected export has NO first-party reference at all. Every reachable use produces a signal that blocks suppression: a call site (even from unreached or exported code, since a library's exported wrapper is a real entry surface the declared entry points under-approximate); a value use of the binding in ANY position (argument, assignment, return, object/array literal, shorthand, default parameter, class field, export or re-export), detected by a position-based AST scan rather than per-construct; a bare decorator or a JSX component element (which invoke the binding but are not modeled as calls, so they emit a coverage gap); or any dynamic construct, escaping first-party callable, or unresolved call that leaves the resolver graph incomplete. The coordinator additionally refuses a Tier-2 not-reachable with no entry points, and the version-ambiguity skip is preserved so a package with findings on two installed versions is never suppressed on the wrong version. With the flag off the tier stays exactly raise-only; a wrong negative would hide a real vulnerability, so suppression is opt-in.
- **Code-quality head-to-head vs SonarQube CE (#1137, EPIC #1120).** A new `cqbench` package scores the owned code-quality engine against a curated, version-controlled multi-language corpus and reduces the result to a per-language, per-issue-type precision/recall scorecard. Issues are labelled on the SonarQube-compatible type axis (bug, vulnerability, code_smell, security_hotspot), so the owned engine and SonarQube CE are compared without relabelling either tool's rule ids; a detection matches a labelled issue by file, type, and a two-line window, one-to-one per group. The owned engine's recall ratchet (monotonic floors plus a precision degeneracy tripwire) runs in the normal backend suite (`TestCodeQualityHeadToHead`), so a code-quality regression is caught on every pull request. A gated `Code Quality Benchmark` workflow runs a pinned SonarQube CE over the same corpus, reduces its issues and hotspots through the same scorer, and records the cell-by-cell comparison as CI artifacts. The corpus is digest-bound to every scorecard, so a head-to-head can only compare reports that measured the identical corpus. Documented in the code-quality benchmark runbook.

- **Branch classification and short-lived-branch retention for Project Code Quality (#1126, EPIC #1120).** Branches are now classified as long-lived (main/master/develop, a release/hotfix/support line, or the project's configured default branch) or short-lived (a feature or pull-request branch). The branches API returns each branch with its `kind`, and the Code Quality branch selector labels short-lived branches. After a new analysis lands on a short-lived branch, older analyses beyond `SYNAPSE_PROJECT_ANALYSIS_SHORTLIVED_KEEP` (default 20; `0` disables) are pruned, tenant-scoped, so transient branch history does not accumulate; long-lived branches are retained in full. An unrecognized or empty branch is treated as long-lived so retention never prunes an analysis it cannot classify. Pruning is fail-soft: it never fails the analysis.
- **Runtime reachability attributes loaded objects on rpm hosts (#1140, EPIC #1120).** The fleet collector resolved dpkg and apk file ownership but declared every rpm host an `unreadable-package-db` gap, so a loaded vulnerable library on RHEL/Fedora/CentOS/Amazon Linux/openSUSE could never raise its finding by runtime reachability. `ospkg.RPMOwnership` now reads the binary rpm header store directly (no shell) across all three container formats (sqlite rpmdb, BerkeleyDB, ndb) and reconstructs each package's owned files from BASENAMES/DIRNAMES/DIRINDEXES, reusing the same bounded, recover-wrapped hardening the SBOM cataloger applies so a hostile or corrupt database degrades to a coverage gap rather than crashing or hanging the sweep. The collector scopes ownership to the loaded set, fills device+inode per owned file, and joins by file identity exactly as the dpkg and apk paths do. A present-but-unreadable rpm database stays an honest `unreadable-package-db` gap, keeping the raise-only join coverage-honest.

- **Go Tier-2 reachability fails open on opaque control-flow constructs (EPIC #1120, #1138).** The owned `ssacallgraph` source pass records reachable `//go:linkname`, `unsafe`, cgo, and assembly-backed functions as blind constructs before SSA can erase those signals. Package initializers are covered, build-excluded files do not poison active symbols, and dead opaque helpers do not disable unrelated suppressions. A Tier-2 `not_reachable` carrying one of these constructs cannot become suppressing evidence.

- **Code Quality rule catalog coverage audit (#1134).** The shipped catalog now has a deterministic rules × language × type coverage matrix and complete OWASP mappings for security-quality rules; collision-safe display names preserve the distinct VB.NET and C++ empty-catch detectors rather than retiring either detection path.

- **Commit-pinned behavioral hotspots for Project Code Quality (#1132, EPIC #1120).** Analyses now persist a bounded, first-parent Git evidence window and per-file AST coverage, then rank maintained source files by `cyclomatic complexity × commits touching the current path`. History collection is read-only, argv-only, NUL-delimited, rename-neutral (`--no-renames`), bounded by commit/touch/output/time budgets, rejects dirty or mismatched worktrees, and never fetches; shallow boundaries, missing Git, unsupported languages, parser gaps, and missing confined runners remain explicit `partial`/`unavailable` states rather than false zeroes. Measures expose behavioral metrics at project/directory/file scope, and a pinned-analysis endpoint plus Behavioral Hotspots tab displays ranked files, provenance, coverage, and inline availability reasons. The feature is metrics-only: it creates no findings and does not change quality gates.

- **Provider-agnostic PR/MR decoration foundation (#1121).** Project analyses now carry pull/merge-request identity (change number, target branch, repository slug and forge head SHA), expose a forge-neutral `PRDecorator` completion seam with gate summary and line annotations, and reuse one deterministic Markdown renderer from both server and CLI completion paths. Decoration is fail-soft and remains network-free until a provider adapter is explicitly wired.

- **Per-module afferent/efferent coupling and instability (#1131, EPIC #1120).** Code-quality analysis now builds a deterministic first-party dependency graph for Go packages and JavaScript/TypeScript modules directly from source imports, without executing project code or package managers. The Measures view exposes Ca, Ce, and `I = Ce / (Ca + Ce)` for module and directory boundaries, while project summaries expose maximum efferent coupling and instability. Managed and CLI quality gates can enforce `max_efferent_coupling` and `max_instability`; incomplete graphs and undefined isolated-module instability remain explicitly unmeasured and fail closed instead of becoming false zeroes. The versioned, bounded graph evidence is persisted with analyses, accepted by the CI import path, and covered by API/OpenAPI contracts.

- **`new_coverage` and `new_duplication` are measured server-side, and an unmeasured gate metric fails closed (#1129, EPIC #1120).** Both new-code metrics were accepted as gate conditions but never computed: each read 0 from the snapshot, so a `new_coverage >= 80` condition failed for the wrong reason and a `new_duplication <= 3` condition passed for no reason at all. The analysis now feeds its changed lines (`FileChanges[].Added`) into the measures: `new_coverage` is line coverage over the added lines the report knows about, `new_duplication` is the share of added lines inside a duplicated block, and the measures snapshot's `new_code_coverage` is a real value or one of three specific reasons (`no_coverage_report`, `no_changed_lines`, `changed_lines_not_in_report`). The gate now distinguishes a counter absent from the snapshot (a genuine 0, as before) from a measurement absent from it: `coverage`, `new_coverage`, and `new_duplication` with no data fail their condition closed and are reported as unmeasured (`unmeasured: true` in the API, `no data` in the CLI), under every operator. `new_duplication` is only written when a duplication walk actually ran; an analysis without one reports no data rather than a 0. Coverage report keys are canonicalised (`./src/a.go`, `src\a.go` → `src/a.go`) before they are matched against the inventory or the changed lines, so a tool's spelling of a path no longer makes valid coverage silently unavailable. The measures API's `new_code_coverage.reason` carries the three specific reasons (`MeasureUnavailableReason` gains them and drops the never-emitted `changed_line_coverage_not_available`). Imported file-change ranges are validated and bounded before expansion. The project overview's `failed_conditions` carry the same `unmeasured` marker, and its metric enum now lists `new_coverage` and `new_duplication`, which it could already emit. **CLI:** `synapse-cli gate --new-code-only` now writes `new_coverage` and `new_duplication` (computed over the diff, each only when measurable), so a Clean-as-You-Code gate that names them is judged on a value; a `new_duplication` condition on a run without `--new-code-only`, or on a diff with no measurable line, fails as `no data` where it previously passed on a 0 the CLI never computed. The stale gate-metric note that described the old behaviour is corrected.

- **Go-native coverage: `go test -coverprofile` output is parsed directly (#1130, EPIC #1120).** `coverage.ParseBytes` detects the `mode: set|count|atomic` header and expands each `file:start,end numStmts count` block to per-line coverage, emitting the same `LineCoverage` every other format does, so nothing downstream changes and no lcov conversion is needed. A line spanned by several blocks is covered if any of them is. A malformed line fails the parse rather than being skipped — a coverprofile is written by one tool in one pass, so a bad line means the file is not what it claims to be — and a coverprofile never falls through to the lcov parser, which would have accepted it as an empty report. A block spanning more than 65,536 lines, or a profile expanding to more than ~4M lines, is refused rather than expanded, since the report is caller-supplied. Go names files by import path; `coverage.Options{GoModulePath}` strips the module prefix so lines key on repo-relative paths, and `synapse-cli gate --coverage` reads the module from `<dir>/go.mod` automatically. The server-side upload path has no module path to strip with, so a Go profile uploaded there keeps import paths and does not match the tree — stated in the CLI guide rather than left to be discovered.

- **Interprocedural JavaScript reachability wired into production, raise-only (EPIC #1042, #1058).** The `jsprogram` interprocedural call-graph resolver (#1058) was benchmark-only: it scored on the accuracy corpus but drove no production verdict, while its Python twin `pythonprogram` already fed `pyreach` Tier-2. A new `jsreach.InterprocRecorder` now runs it in the SCA reachability pass. First, the resolver is made symmetric with `pythonprogram`: a first-party call into a third-party (npm) import now emits a canonical external call-graph node (`jsnpm:<specifier>:<export>`, a leaf that lives only in edges, never in positions), the twin of `pythonprogram`'s `canonicalPythonSymbolID`, so the graph can answer "does first-party code reach a call into this package's affected export". The recorder then proves, from the call graph, that an affected npm export is REACHED from an entrypoint through first-party call chains (a call-path proof), recovering a reachable verdict the lexical Tier-2 leaves opaque (a whole-module binding that escapes into a reached wrapper function) and yielding a call-chain witness. It is POSITIVE-ONLY by construction: it mints only a reachable Tier-2 judgment and never a not-reachable one, so a proven path is sound regardless of the resolver's `Complete` flag and it can never suppress a finding, matching #1058's "JS stays raise-only by default". It composes alongside the existing lexical Tier-1/Tier-2 recorders through the multi-recorder pass (the coordinator's supersession dedupes same-tier reachable claims without churn), reads the same `synapse-ast` facts the JS taint engine uses (sandboxed when configured), and is on by default when JavaScript reachability is enabled. The adding of external nodes is a monotonic edge addition that leaves every first-party reachability label unchanged, so the gated 17-case JS accuracy corpus stays exact with zero false-positive-reachable. The suppressing (not-reachable) interprocedural direction, which would need the enclosing-function id joined from the lexical layer, is left as future work behind an explicit opt-in.

- **Ingested VEX statements persist and re-apply after a rescan (EPIC #1042, #1064 part 2b).** VEX import was apply-and-forget: a vendor/human OpenVEX/CSAF document adjusted finding statuses and was then discarded, so the next scan's `Upsert` reset those findings to open and silently dropped the decision. Imported statements are now persisted per engagement (a new `ports.VEXStatementRepository` with Postgres + in-memory adapters, migration `0173_vex_statements` with tenant RLS, idempotent by a content digest of the assertion), and the SCA pipeline re-applies them after it materializes findings on every scan (a new `ports.VEXReapplier`, wired best-effort so a re-apply failure leaves findings un-suppressed rather than failing the scan). The re-apply runs the same reachability reconciliation as import, so a persisted `not_affected` still never suppresses a finding Synapse now judges reachable. This completes #1064 (the suppression clause landed in part 1 and part 2a).

### Changed

- **Grype leaves the default detection set: the owned advisory store is the owned-only detection default, made safe by an OS-distro coverage guard (B2, EPIC #1034, #1037).** `SYNAPSE_DETECTION_SOURCES` now defaults to live OSV (unless offline) plus the owned `advisory-store`, with Grype dropped to an opt-in cross-check, so a production deployment matches vulnerabilities with no third-party scanner binary (offline, the owned advisory store alone). Dropping Grype no longer silently lowers OS-package recall: a new OS-distro coverage guard (`osDistroCoverageReadiness`) marks a scan not-confident (and, under `SYNAPSE_STRICT_SOURCES`, aborts) when an OS-package component's distro ecosystem is not covered by the owned advisory store and Grype is absent, so an unsynced distro feed surfaces as a gap rather than a false clean OS posture. The guard reads a new optional `AdvisoryEcosystemCoverage` store capability (one `SELECT DISTINCT ecosystem` per scan; implemented by the Postgres and in-memory adapters), fires only in the owned-only posture (a no-op when Grype is present), and names only the uncovered distros. Language-ecosystem coverage is unaffected (OSV plus the owned store). Roll back with `SYNAPSE_DETECTION_SOURCES=osv,grype,advisory-store` (exercised by `TestResolveDetectionSourceNames`). Sync the owned distro feeds (`synapse-cli sync-advisories --remote-distros` / `--oval` / `--csaf`) before relying on the owned-only posture for OS packages.

- **The owned SBOM producer is the shipped default (B2, EPIC #1034, #1037).** `SYNAPSE_SBOM_PRODUCER` now defaults to `ownsbom` (was `syft`), so a production deployment generates the SBOM with Synapse's own per-ecosystem parsers (23 ecosystems, dependency-graph edges) and needs no third-party SBOM scanner binary. The flip was gated on the owned engine meeting the independent oracle and pinned-competitor floors (`internal/usecase/scabench`, #1035) and Syft dependency-graph parity (`internal/infrastructure/tools/ownsbom`, #1036), both green on the branch, and OS-package cataloging (dpkg/apk/rpm) is producer-independent, so package discovery is unchanged. Syft remains available as an opt-in cross-check; roll back with `SYNAPSE_SBOM_PRODUCER=syft` (exercised by `TestLoadSBOMProducer`). The producer-kind decision is single-sourced in `scacompose.ResolveSBOMProducerKind`, so the server primary, the CLI primary, and the SBOM cross-check secondary agree that an empty value means the owned default (the cross-check no longer risks pairing ownsbom against itself). The owned advisory store remains the default primary detection source; Grype stays in the default detection set as a distro safety net (dropping it to opt-in is deferred until the oracle corpus is extended to the Red Hat / Ubuntu / Alpine distro families it specializes in), so OS-package CVE recall is not lowered.

### Fixed

- **C `dangling-stack-pointer-return` and `signed-unsigned-comparison` are now type-aware (EPIC #1120).** Both C detectors relied on operand text and missed common cases. They now resolve names against the function's own declarations via a lightweight per-function variable-type map: a returned address of an initialized local (`int x = 42; return &x;`) and a returned local array are caught, while a global, a static, and a scalar returned by value are not; and `if (a < b)` with `a` unsigned and `b` signed is caught from the declared types rather than the operand text. The signed/unsigned `>= 0` range-check guard is scoped to the comparison's enclosing control-flow construct instead of the whole file. The variable-type walk reads each declaration's type once and is bounded and context-cancellable, so a large declarator list or a multi-megabyte function in untrusted source cannot stall a scan.

- **`php:unreachable-after-return` no longer fires on reachable returns (EPIC #1120).** The rule runs over a joined PHP statement, and its `return ...;\s*\S+` pattern reached past the statement into the block-closing `}`, so it flagged nearly every PHP function with an `if (...) { return X; }` (a return before a `}`, a `case`, or an `else`) as having unreachable code. The pattern now requires an identifier-like token after the return, and a filter (evaluated with string literals, comments, and heredoc/nowdoc bodies masked) drops control-flow continuation keywords (`case`, `default`, `else`, `elseif`, the alternative-syntax `end*` terminators, `catch`, `finally`), block closers, and the brace-less guard `if ($x) return 1;`, so the rule fires only when a real statement genuinely follows the return in the same block. It also no longer false-positives on a returned string or heredoc that contains a semicolon. This matches SonarQube's php:S1763.

- **An AI investigation hypothesis is recorded with the signals behind it (#594 E follow-up).** `propose_investigation` accepted a tactic and a confidence with no supporting drivers, so a maximum-confidence hypothesis could reach an analyst with nothing to weigh, and the advertised tool schema left `drivers` optional — inviting exactly that. The two ungated claims `InvestigationClaim` is modelled on already require their evidence (`RiskNarrativeClaim` requires a driver; `CorrelationClaim` requires a non-empty disagreement). The domain now requires at least one driver and the schema asks for one, so the tool contract and the domain agree. A new read-only `get_incident_detail` tool supplies those signals: it returns one incident of the caller's own engagement (title, severity, state, disposition, attached detections, timeline) and reports an incident outside that engagement exactly as it reports one that does not exist, so it cannot be used to probe another engagement. `propose_investigation` now applies the same check before binding: the incident must exist inside the session's engagement, absent and out-of-scope are refused identically, and the tool requires the incident reader as well as the judgment proposer, so a catalog that cannot read incidents never offers to bind hypotheses to them. Analyst comments and the risk assessment are withheld so the agent cannot restate a conclusion somebody else already reached. Wired through `EnableAgentToolset`, so the inline API and durable worker catalogs advertise it identically (the #161 parity contract).

- **VEX reachability reconciliation completed on the two remaining surfaces (EPIC #1042, #1-bar, #1064).** Two follow-ons from the reachability review are closed. (1) The in-repo `.synapse.vex.json` gate path (`usecase/sca` `applyVEX`) exempted a matched finding from the CI `--fail-on` gate on a `not_affected` with no reachability check; it now refuses to exempt a finding Synapse independently proved reachable (a finding-level reachable verdict) and surfaces the conflict as a source warning, mirroring the control-plane guard. A `fixed` statement (remediation, orthogonal to reachability) still exempts. This path never removed the finding (it stayed reported and sealed), so it was a gate-parity gap rather than a suppression, but it is now consistent with the control-plane path. (2) A `conditionally_reachable` finding (reachable under a precondition, a potentially-real vulnerability) is now treated as suppression-resistant on BOTH the VEX apply/reapply and export surfaces: a vendor `not_affected` can no longer suppress it (apply) and it is upgraded to the more-exploitable `affected` on export, the same as a proven-reachable finding. The two surfaces share one domain helper (`judgment.SuppressionResistantFindingIDs` = reachable ∪ conditionally_reachable), so they protect exactly the same findings. `conditionally_reachable` is a reserved state no reachability tier emits yet, so this is a no-op today that fixes the semantics ahead of the first tier that emits it, in the #1-bar-safe over-report direction.

- **VEX apply/reapply no longer suppresses an SCA finding Synapse proved reachable (EPIC #1042, #1-bar, #1064).** The import reconciliation guarded the vendor `not_affected` suppression on the finding's own `Reachability` FIELD (`f.Reachability == "reachable"`), but for an SCA finding that field is a scope heuristic (`high`/`medium`/`low`/`unknown`) set once at finding creation and never synced from the reachability judgment; only a DAST finding is ever literally `"reachable"`. So a call-graph (Tier-2) or runtime (TierRuntime) reachable JUDGMENT never satisfied the guard, and an imported/persisted `not_affected` flipped the reachable-proven SCA finding to false-positive on import and again on every rescan reapply, hiding a real, reachable vulnerability. The export path had already been hardened (#1064 part 2a) to reconcile against the judgment-derived winner set; the apply/reapply path was not, and its CHANGELOG claim ("re-apply runs the same reachability reconciliation") was therefore drift. The winner logic is now a shared domain helper (`judgment.WinningReachabilityClaims` + `ReachableFindingIDs`) that BOTH the export and the apply/reapply paths read, so a vendor assertion is reconciled identically on both surfaces and can never disagree; the VEX service takes the reachability-judgment reader and gates the `not_affected` suppression on `reachable[findingID] || f.Reachability == "reachable"`, mirroring the export guard. A vendor `not_affected` still suppresses a finding Synapse did not prove reachable (no over-blocking). Regression fixtures cover a judgment-reachable SCA finding (field `high`, reachable Tier-2 judgment) not suppressed on both Apply and Reapply, and the shared winner helper's publishable/supersession semantics.

- **Python Tier-2 reachability no longer suppresses a subclass-override method (EPIC #1042, #1-bar).** The owned Python call-graph resolver resolved a base-typed `self.method()` / `receiver.method()` to the base class's implementation only, walking bases upward but never subclass overrides. A private overriding method reached only through such a call (e.g. `Base.run` calls `self._step()`, and the vulnerable code lives in `Derived._step`, a private method that is not an entry point) was therefore reported `not_reachable` with a COMPLETE proof. Because Python Tier-2 is a suppressing tier (a complete `not_reachable` becomes an OpenVEX `not_affected`), that was a live false-suppression: a real vulnerability could be hidden. The resolver now resolves virtual dispatch by downward closure (the class's own/inherited method PLUS a directly-declared override on any transitive subclass), so the override is reached; where overrides make the target set ambiguous the call is recorded as a coverage gap, leaving the finding raise-only rather than suppressed. A gated corpus fixture (`py_method_override`) locks it on the accuracy benchmark. The same class of bug was fixed in the JS resolver in #1058; this closes it in the Python resolver, which unlike the JS one is wired into production suppression.

- **Export never emits OpenVEX/CSAF `not_affected` for a Synapse-reachable finding (EPIC #1042, #1064 part 2a).** The VEX export derived its status purely from finding status, so a vendor/human `not_affected` (`finding.StatusFalsePos`) was exported as `not_affected` even when Synapse had independently proved the vulnerable code reachable, a suppression surface that mirrored (and could bypass) the apply-path guard already in `usecase/vex/service.go`. Export now reconciles: when a finding's winning reachability judgment is `reachable`, or the finding carries a finding-level reachable verdict (a runtime hit sets `finding.Reachability`), a would-be `not_affected` record is upgraded to the more-exploitable `affected` in both the OpenVEX and CSAF emitters (they share `collectVEXRecords`). A vendor assertion can no longer suppress Synapse's own reachable verdict on export. A not-contradicted `not_affected` still stands. Persisting ingested VEX statements for re-evaluation on rescan (#1064 part 2b) is the remaining follow-on.

- **Python sanitizer-wall skip extended to function-local assignments (EPIC #1042, #1089).** The parameter-shadow skip (below) now also covers a FUNCTION-LOCAL assignment of the sanitizer's name (`def f(user_fn): escape = user_fn; render(escape(x))`): inside the function `escape` is the local, so walling it as the imported escaper would hide a real XSS. Because the skip only suppresses a sanitizer wall (never touches sink/source resolution), it needs no `global`/`nonlocal` tracking, the concern that scoped the earlier fix to parameters: at worst it over-reports, it can never hide a flow. A MODULE-level rebind (a same-scope `escape = ...` after the import) is left alone, since keeping the wall there avoids a false positive on the position-dependent case. This closes #1089.

- **Python taint engine skips a sanitizer wall shadowed by a parameter (EPIC #1042, #1089).** When a parameter shadows an imported sanitizer name, the resolver still matched the bare call to the imported escaper, so `def f(escape): render(escape(x))` (with `from html import escape` at module scope) walled the flow as if the parameter were the real HTML escaper, hiding a real XSS. The taint engine now suppresses the sanitizer wall when the call's callee is a bare name shadowed by a parameter of an enclosing scope (a parameter is unambiguously local and bound at function entry, so at the call site the name is the parameter, not the import). The suppression is scoped to sanitizers, the only role where an uncertain match hides a vulnerability: sinks and sources keep firing on a shadowed name, because over-reporting there is the safe (raise-only) direction, so a default-bound or higher-order callable parameter that does reach an import sink is still caught. A non-parameter rebind (a module-level reassignment) does not trigger the skip. Local-assignment shadowing of a sanitizer is a separate follow-on that needs `global`/`nonlocal` tracking to stay sound. The legitimate unshadowed sanitizer wall is unchanged (regression-tested).

### Added

- **Runtime library-load eBPF capture (EPIC #1042, #1060).** A new observe-only eBPF program (`library.bpf.c`) hooks the `openat` syscall and captures each shared object a running process loads, emitting `(pid, uid, comm, path, time)` as runtime-reachability EVIDENCE. A cheap in-kernel prefix gate keeps only opens under a standard OS shared-library directory (`/lib*`, `/usr/lib*`, `/usr/local/*`); userspace confirms the `.so` (or versioned `.so.N`) suffix, so the stream is actual shared-object loads. It ships as a standalone `LibraryLoadSensor` (mirroring the connlog monitor, independent of the detection sensor because a library load is reachability evidence, not a detection-class event), loaded from the committed amd64/arm64 objects via cilium/ebpf with no runtime toolchain. It is raise-only by construction and never blocks or mutates a syscall: a full ring buffer drops the record, and an unavailable sensor (no privilege / kernel support) degrades to no evidence, because runtime reachability only ever raises urgency and its absence changes no verdict. Verified end to end on a real kernel: the object passes the verifier, loads and attaches, and the sensor captures the exact `.so` path a test process opens. The package-ownership join that escalates a finding when its library is observed loaded (#1061) consumes this evidence.

- **Runtime library-load to finding join by package ownership, raise-only (EPIC #1042, #1060).** When a monitored host is observed loading a shared library (the #1060 sensor), the finding whose OS package owns that library is now escalated. The join is by PACKAGE OWNERSHIP, never a bare path: a new `internal/domain/runtimereach` resolver attributes a loaded object to the owning package through the host's dpkg/rpm/apk file database, preferring filesystem identity (device+inode) so a symlink, a deleted-then-replaced file, or two installed versions of the same library resolve to the exact package that was loaded, and falling back to a canonical path only when exactly one package claims it. An ambiguous attribution (a path several packages claim with no identity to separate them, or a cross-package inode) fails closed and raises nothing, so a bare-path collision never misattributes a load to the wrong finding. A new coordinator beside `reachproof` mints the observation as a CONFIRMED reachability judgment at a new `TierRuntime` (the strongest tier, since observed execution outranks any static proof) under reserved runtime-libloaded identities, and a new `promotion.escalate.runtime_library_loaded` rule raises the finding's priority at most once. The signal is raise-only end to end: `TierRuntime` falls through `SuppressesFinding` to false, its actors are absent from `IsDeterministicReachabilityProof`, the coordinator never mints a `not_reachable`, and the promotion rule never de-escalates, so an observed load can only ever raise urgency and its absence changes no verdict. The agent-side transport that reports the file-ownership database and drains the sensor is the remaining follow-on (D-OS).

- **Runtime-reachability agent transport, end to end (EPIC #1042, #1060/#1061, D-OS).** The runtime library-load join (#1061) had no producer: the sensor (#1060) and the ownership resolver existed, but nothing on the host drained the sensor, resolved the loads against the package database, or shipped the result, so the join never fired in production. The agent now runs a runtime-reachability sweep: it drains the eBPF library-load sensor into a bounded observed-path set (`maxObservedLoads` 8192) and, on a cadence (`SYNAPSE_RUNTIME_REACHABILITY_INTERVAL`, default 5m, floored at 1m), resolves each observed object to its owning OS package by reading the host dpkg/apk database directly (no shell) and POSTs a scoped `runtimereach.Report` to a new authenticated agent route `POST /api/v1/fleet/inventory/runtime`. The collector resolves through the usrmerge symlink farm by adding each load's `EvalSymlinks` realpath to the ownership-match set, so `/lib/x86_64-linux-gnu/libc.so.6` (a symlink into `/usr/lib`) still joins to `libc6`; a binary rpmdb host declares a `CoverageUnreadablePackageDB` gap rather than emit a silent partial, and a non-Linux or sensor-unavailable host ships a single coverage-gap report and stops. Server-side, a new `usecase/fleet/runtimeevidence` service resolves the enrolled agent to its host asset and hidden engagement (`ResolveTelemetryAsset` then `GetByHostAssetID`; an unbound host parks the report as pending, never errors) and hands the report to the #1061 coordinator, which mints the raise-only `TierRuntime` judgment. The whole path preserves the raise-only invariant: a missed load only forgoes an urgency raise, and every failure mode degrades to a declared coverage gap. This closes the D-OS follow-on and makes runtime reachability reachable by a real host, not scaffolding. On by default (`SYNAPSE_RUNTIME_REACHABILITY_ENABLED`), Linux with the eBPF sensor only.

- **Go reachability upgraded from CHA to CHA→VTA→VTA, with init entry points (EPIC #1042, #1055).** The owned Go call-graph builder (`ssacallgraph`, shared by taint and reachability) previously used class-hierarchy analysis (CHA) only, which resolves every interface/dynamic call to all type-compatible methods. It now seeds CHA and refines it with two rounds of variable-type analysis (VTA, `golang.org/x/tools/go/callgraph/vta`), the govulncheck algorithm: VTA propagates the concrete types that actually flow to each call site and removes the CHA edges it can PROVE impossible. VTA only removes edges it proves impossible, so it never drops a call that can occur: it tightens precision relative to the prior CHA-only graph without reducing soundness (a change that improves both taint precision and reachability accuracy). Overall graph soundness stays bounded by the CHA seed and the blind-construct guard, as before, not raised to an absolute guarantee. VTA is blind to the same dynamic constructs as CHA (reflection, plugins, `//go:linkname`, `unsafe`), so the analysis-wide blind-construct guard, which the reachproof coordinator honors by refusing a `not_reachable` while any is present, is extended: a reachable `plugin.Open`/`Plugin.Lookup` (arbitrary loaded code, invisible to any static graph) now records a `plugin` blind construct alongside the existing `reflection` and `framework_route` signals. Further guards for `//go:linkname`/`unsafe`/cgo/assembly are a documented follow-on. The entry policy is also corrected: a first-party `func init()` (and the synthesized package `init`) is now a reachability root, so a symbol reached only from init is no longer under-approximated as unreachable (adding roots is sound in the raise direction). Node identity (`importPath.Symbol`) is unchanged, so taint and reachability still share ids.

- **Interprocedural JavaScript/TypeScript reachability call graph, raise-only, measured on the corpus (EPIC #1042, #1058).** JS reachability was a shallow module-graph binding/property-read model: any local that escaped into a function became opaque, so an export reached only through a first-party wrapper could not be proven. A new `jsprogram.Resolve` builds a real interprocedural call graph over the same tree-sitter AST facts the JS taint engine uses (the twin of `pythonprogram.Resolve`): it resolves lexical function calls, class methods via `this`/`super` and receiver typing (`const r = new Runner(); r.run()`), and first-party relative cross-module imports (named and namespace), producing a `callgraph.Graph` scored by the shared `reachability.Service`. It is sound-by-construction on the negative direction: a `Resolution` is `Complete` only when every call resolved over a fully-parsed tree with no coverage gap, and the extractor's dynamic-dispatch gaps (a computed member `obj[name]()`, `eval`/`Function`, dynamic `import`/`require`, `with`) plus a callback-escape gap (a first-party function OR method handed to a higher-order call, the `call`/`apply` incompleteness) all force incomplete, so a dynamic construct yields `no_analysis`, never a false `not_reachable`. Virtual dispatch is resolved by downward closure: a base-typed `this.step()` reaches a subclass override, `super.step()` resolves up to the base implementation, and a `get`/`set` accessor (invoked by a plain property read the call graph cannot see) is treated as an entrypoint, so none of these common shapes is ever wrongly reported unreached. Further negative-soundness holes are closed too: invoking a returned function (`factory()()`) and storing a first-party callable onto an external/imported holder (`bus.handler = fn`) both force incomplete, and a first-party relative import resolves through the Node directory/`index` form (falling back to a coverage gap, never a silent external leaf, when the module is not in the analyzed set). Ten JS fixtures join the gated reachability corpus (direct, transitive, receiver-typed method, and cross-module reachable cases; genuinely-unreached cases; and computed-member and `eval` cases that must resolve to `no_analysis`), scored exactly (recall 1.0, precision 1.0, zero false-positive-reachable) against the real extractor with a monotonic recall floor. The production JS Tier-2 analyzer stays raise-only (it already never suppresses); this adds the interprocedural call graph as a benchmarked capability. On the Python side, a parameterized adversarial test pins that every dynamic-dispatch coverage gap the extractor emits (getattr/setattr, dynamic import, `eval`/`exec`, an unsupported decorator, `import *`, a parse recovery) independently forces the Tier-2 negative to raise-only.

- **Reproducible reachability head-to-head vs OSV-Scanner and Semgrep CE, gated per language (EPIC #1042, #1049).** The gated corpus now records the owned engine against the reproducible OSS baselines and fails a PR that falls below either on positive-reachability recall or precision, per language. The Go job runs OSV-Scanner call analysis (govulncheck) and a Semgrep CE direct-call rule; a new Python job runs Semgrep CE (OSV-Scanner has no Python call analysis, so there is no OSV Python baseline). The Python Semgrep rule matches the `os.system` sink, which proves a call site exists but not its entrypoint reachability, so it labels every fixture with that sink reachable, including the four whose sink lives in a function no entrypoint reaches; the owned engine is exact on the corpus, so the recorded scorecard is parity on recall and a strict win on precision (Semgrep precision 0.556 vs the owned engine's 1.0). This also fixes the parity gate itself: the owned corpus report is scored on one language's cases while `synapse-bench` scored a baseline over the whole corpus, so their corpus digests never matched and `CheckBaselineParity` rejected every comparison as "different corpora"; a new `-language` filter (and a shared `reachbench.FilterByLanguage`) scopes a baseline report to the same language subset, so the digests match and the comparison actually gates. A language with no corpus cases fails closed rather than emitting an empty, vacuously-passing baseline.

- **Python reachability accuracy corpus + recall ratchet (EPIC #1042, #1049).** The gated reachability benchmark (owned engine scored on the four-state label vocabulary, with a monotonic recall floor) previously covered only Go. It now covers Python: a `pythonReachBuilder` adapts the owned Python facts + resolver to the generic `reachability.Service`, so the corpus measures the SAME call-graph reachability a scan does. Nine labeled fixtures pin the discriminations that matter: a private function reached directly through a public entry point, one reached through a transitive private chain, a private instance method reached through a public method via receiver typing, a private function reached across a MODULE boundary through an import, and one reached across a module boundary AND transitively (all `reachable`), versus a private function no entry point reaches, a decorator-registered private handler with no static call edge, a private instance method no entry point reaches, and a cross-module symbol that is IMPORTED but never called (all `present_unreached`, correctly conservative on dynamic dispatch). The imported-but-uncalled case pins a #1-bar precision property: the engine must require a real call edge, never conflate mere import/presence with reachability. The Go corpus is likewise deepened to validate the #1055 engine upgrade in the gated benchmark: a VTA-pruned uninstantiated interface implementation is `present_unreached` while the instantiated one is `reachable`, and a symbol reached only from `func init()` is `reachable`. The Python recall floor is set to 1.0 so it can only rise. Because the Python source walker skips `testdata/` as vendored, the corpus test scans a temp copy of each committed fixture, keeping the module name (and thus the canonical symbol id) stable; it also asserts each queried symbol actually exists in the resolved graph, so a symbol-id typo cannot let a negative case pass vacuously. The reproducible OSV-Scanner / Semgrep CE head-to-head lands separately (below).

- **Cross-file interprocedural taint for Java via static imports (EPIC #1042, #1054).** The Java value-flow engine now carries taint across a file boundary through a first-party STATIC import: a request value passed into a helper imported by `import static com.example.Helper.run` reaches a sink inside that helper's own file, completing the cross-file taint work for Java (JS and Python already resolve their cross-file forms). Java facts now capture each file's `package` declaration (a new `Module.Package`), so the engine can map a static import's fully-qualified type to the in-document class by FQN (package + qualified name), then to the imported method, and bind the argument-to-parameter and return edges. It is sound in the raise direction and mirrors the JS design: the binding is ADDITIVE (it keeps the widening fallback), and it resolves only a static import of the called name to exactly one in-document method of a first-party class; a non-static import, a third-party type absent from the scan, a locally-shadowed name, or an ambiguous overload binds nothing, so a missed edge is a false negative in the witness path, never a wrong edge that could fabricate or suppress a finding.

- **Cross-file interprocedural taint for JavaScript/TypeScript (EPIC #1042, #1054).** The JS/TS value-flow engine now carries taint across a FILE boundary: a request value passed into a helper imported by a first-party relative specifier (`const { forward } = require('./helper')`, `import { forward } from '../lib/helper'`) reaches a sink inside that helper's own file, matching the two-hop resolution the Python engine already performs. Previously a call to an imported name was left unbound and only widened (the call result was tainted, but the argument never reached the callee's parameter), so a source in `routes.js` flowing through `helper.js`'s `forward(cmd)` into `cp.exec(cmd)` was missed. A bare call to a named relative import now resolves to a same-named module-level function/arrow in the imported file (the specifier is resolved against the importer's directory the same way `jsModuleName` derives module paths), after which the existing parameter/return edges connect the flow. Only a first-party relative specifier resolving to exactly one module-level function is considered; a bare-package import, a default/namespace import, a locally-shadowed name, or an absent/ambiguous target is not. Because JS facts do not carry the export table, the name match is a heuristic, not a proof (an aliased re-export can point elsewhere), so the binding is ADDITIVE: it adds the parameter/return edges but keeps the widening fallback, and therefore can only ADD reachability, never suppress a flow (the #1 raise-only invariant). Java static-import cross-file resolution (which needs the file's `package` FQN captured as a fact) is a separate follow-on.

- **Decision: defer interpretive compliance framework mappings, enforced (EPIC #1034, #1041).** An explicit product-policy decision (ADR `docs/adr/0009-interpretive-compliance-mappings.md`) records that Synapse DEFERS interpretive frameworks (NIST 800-53, HIPAA, full PCI DSS, SOC 2): it maps only the five curated frameworks that publish a direct, human-matchable per-CWE or per-control condition (OWASP 2021, PCI DSS 4.0 §6.2.4, ISO 27001:2022 A.8.28, CIS AWS 3.0, CIS Kubernetes 1.10). A transitive crosswalk (`rule → CIS control → NIST/HIPAA/PCI`) is rejected outright, and the reopening bar (direct per-entry human review, verbatim authoritative versioned catalog IDs, per-entry provenance, a named approver) is documented. The compliance domain now exposes the closed supported-framework set (`compliance.SupportedFrameworks` / `FrameworkSupported`), and a test (`TestInterpretiveFrameworksExcluded`) enforces that the curated mapping tables never carry an interpretive framework, so one cannot be added silently without meeting the bar. This preserves the existing honesty model: the per-framework rollup reports `failed`/`not_assessed`, never `pass`/certified.

- **Raise-only Go-binary affected-symbol reachability from `.gopclntab` (EPIC #1034, #1038).** A compiled Go binary in the workspace whose function table (`.gopclntab`) contains a matched vulnerable function now raises that finding's urgency. A new `gobinreach` scanner reads the pclntab function names (`importPath.Func`, `importPath.(*Recv).Method`) from ELF and Mach-O Go binaries via `debug/gosym` (PE is best-effort: only the named `.gopclntab`-section layout, otherwise no coverage), feeds them through the existing `symreach` raise-only analyzer (over the shared `symbolcanon.Go` canonicalizer, which already handles the pclntab receiver/generic forms) and a new `reachproof.LanguageGoBinary` coordinator with `ProofActorGoBinarySymbol*` identities, gated by `SYNAPSE_REACH_GOBIN`. It runs after the Go source call-graph pass so a stronger source proof is preserved. It is raise-only by construction and its proof actors are excluded from the deterministic-reachability set: absence is NO COVERAGE, never `not_reachable` (a binary lacking a pclntab, an inlined or dead-code-eliminated function, or a symbol reached through a function pointer is invisible), so a Go-binary verdict can only raise urgency and never becomes an OpenVEX `not_affected`. Every read is panic-contained (a corrupt pclntab yields no coverage, never a crash) and every failure mode (stripped-of-pclntab, malformed, non-Go, unreadable) contributes nothing. The binary-artifact target model and precision/recall corpus ratchets are separate, follow-on work.

- **OS/distro package findings carry an explicit reachability no_analysis label (EPIC #1042, #1062).** deb/rpm/apk (and Arch alpm) findings are reachability-blind (no source is scanned for an OS package), so they must never read as reachability-clean. The engine-less no_analysis coverage mechanism now handles OS packages EXPLICITLY, independent of the reachability-engine set, and reports each under its distro ecosystem key (`Debian:12`, `Alpine:v3.18`, `Rocky Linux:9`) rather than the uninformative bare PURL type, matching how the finding and its advisory are keyed; an unmapped distro (CentOS) falls back to the bare type, still emitted, never dropped. Previously an OS-package no_analysis entry was only incidental (emergent from the engine-set negative check) and unpinned, so a future engine-set change could silently drop OS packages into implied-clean. It is now explicit and regression-locked by test. The runtime lib-load/exec raise (needing the eBPF evidence stream) is a separate, D-capture-gated change.

- **Reviewed conservative taint XSS escaper models for Python (EPIC #1034, #1039).** The per-language value-flow taint engines already enforce class-specific sanitizer walls (a sanitizer neutralizes only the taint class it is scoped to, so an HTML escaper never hides a SQL or command flow) but did not recognize the framework escapers real Python code uses, causing avoidable XSS false positives. Added the pure HTML escapers `django.utils.html.escape` and `flask.escape`, scoped to the XSS class only. Deliberately NOT modeled, because they do not always neutralize XSS and walling them would risk a false negative that hides a real vulnerability: Django `escapejs` (safe only inside a quoted JavaScript string literal, not a general HTML context), and the configurable JavaScript HTML sanitizer libraries DOMPurify/`sanitize-html`/js-xss (their safety depends on version and config: bypass history, permissive allow-lists, non-HTML output contexts). Java continues to ship zero sanitizers for the same soundness reason: none of its modeled classes has a sound single-call sanitizer, and it has no XSS sink yet. Verified end to end with the real extractor: `django.utils.html.escape`/`flask.escape` drop the XSS flow, a cross-class case proves the same escaper leaves a command-injection flow standing, and the configurable sanitizers are asserted to stay un-walled.

- **Owned advisory version comparators for Hex, Packagist, and Pub (EPIC #1034, #1037).** OSV `ECOSYSTEM` version ranges for Hex (Elixir), Packagist (Composer/PHP), and Pub (Dart) were skipped by the owned matcher because no comparator could order those versions, so a `composer`/`hex`/`pub` component was only matched by an advisory's explicit-versions list, silently missing range-only advisories. Hex and Pub now order through the shared SemVer engine; Packagist gets a dedicated comparator that honors Composer stability ordering (`dev < alpha < beta < RC < stable < patch`, which SemVer §11 would sort differently) and its keyword aliases (`a`/`alpha`, `b`/`beta`, `rc`/`RC`, `p`/`pl`/`patch`). It stays fail-closed: a version that is not a numeric core plus a recognized stability suffix (a Composer branch alias like `dev-master`, a git ref) is rejected and its range is skipped, never lexically guessed. Feed wiring maps `composer` to the OSV `Packagist` bucket and `pub` to `Pub` (Hex was already mapped), and all three are added to the bulk-feed ecosystem set. The owned-only default flip remains gated on the accuracy oracle and dependency-graph parity, unchanged by this comparator work.

- **Raise-only C/C++ source reachability for Conan components (EPIC #1042, #1059).** C/C++ (`pkg:conan`) findings were reachability-blind. A new source-only, raise-only Tier-2 affected-symbol analyzer now raises a finding's urgency when first-party C/C++ source references a curated vulnerable function by its scope-qualified name. A new `srcimports.CppSymbolScanner` observes qualified call and instantiation references (`ns::Class::method(`, `new ns::Class(`, tolerating a template argument list) across C/C++ sources, strips `//` and `/* */` comments, and skips build/dependency directories; `symbolcanon` gains a `Cpp` language (`::` separator, template-argument stripping, no Rust hyphen rule). It plugs into the existing `symreach` raise-only analyzer and the reachproof coordinator via new `LanguageCPP` and `ProofActorCppSymbol*` identities, and it is enabled by the `SYNAPSE_REACH_CPP` gate. It is raise-only by construction: it never concludes `not_reachable` (macros, function pointers, `dlopen`/`dlsym`, textual `#include`, LTO/inlining, and mangling all hide calls), its proof actors are deliberately excluded from the deterministic-reachability set, so a C/C++ verdict can only raise urgency and never becomes an OpenVEX `not_affected`. The optional DWARF-binary track is out of scope for this source-only slice. `pkg:conan` is added to the reachability-engine coverage set so C/C++ findings surface an engine instead of `no_analysis`.

- **Owned SBOM dependency-graph edges for Composer, Mix, Julia, renv, and Dart (EPIC #1034, #1036).** These five owned parsers returned components only, so remediation and graph consumers (`PathToRoot`, `IsDirect`, `IntroducedBy`) received no dependency edges for them. Each now emits the edges its source data encodes: Composer from `require` (with declared ranges, dev scope from `packages-dev`), Elixir/Mix from each entry's `[{:dep, "req", ...}]` deps tuple (with ranges), Julia from each block's `deps = [...]` list, and renv from each package's `Requirements` (name-only, no ranges). Dart's `pubspec.lock` records no inter-package edges, so root→direct edges are read from the companion `pubspec.yaml` (the project root is a synthetic non-component graph node so `IsDirect` stays correct) and transitive edges are deliberately not synthesized. Every edge resolves its target to a component actually present in the SBOM: a platform requirement (`php`, `ext-*`), a bundled standard library (a Julia stdlib, a base R package), or a dependency absent from the lock contributes no edge, never a fabricated one, and self-edges and duplicate targets are dropped. A transitive vulnerability now reports every direct dependency that introduces it. The owned-SBOM producer version is bumped to `ownsbom/0.8.0`; component identities and deterministic ordering are otherwise unchanged.

- **Reachability hardening: blind-construct suppression discipline, an adversarial false-negative suite, and framework-route entry points (EPIC #1042, #1065).** Closes the live false-negative risk that the `ReachabilityClaim.BlindConstructs` field was plumbed but never populated: a reachability engine blind to a reachable-surface construct (reflection, DI, dynamic dispatch, cgo, generated code) could mint a `not_reachable` that becomes an OpenVEX `not_affected` and hides a reachable vulnerability. `reachability.Result` and `reachability.Analysis` now carry `BlindConstructs` (per-symbol and analysis-wide); the reachproof coordinator folds them into the minted claim, so a `not_reachable` on a blind surface fails `ProvedNotReachable`/`SuppressesFinding` and can never suppress. The Go call-graph builder (the primary suppression-capable Tier-2 engine) is wired end to end to report `reflection` when first-party code performs a `reflect.Value.Call`/`Method` the CHA graph cannot target (through the synapse-callgraph wire protocol, additive and back/forward compatible). A new adversarial false-negative suite (`internal/usecase/reachproof/adversarial_fn_test.go`) is the cross-engine guard: it fails if any engine configuration (Tier-1 import, Tier-2 call-graph, raise-only, Tier-1.5) mints a suppressing verdict on any blind-construct surface, with a discrimination control proving a clean proof still suppresses. Framework-route entry points: an unexported HTTP handler registered on a router (net/http `Handle`/`HandleFunc`, gin/chi/gorilla/echo) is now a reachability root in the Go SSA builder, so a vulnerability reached only through it is not misreported unreachable (sound in the raise direction: extra entry points only ever increase reachability); Python framework routes already flow to entry points through the semantic resolver. Unified N-engine monorepo/multi-module orchestration remains the follow-on cross-cutting item.

- **Read-through whole-graph reachability cache with a verdict-complete key (EPIC #1042, #1048).** A re-scan of an unchanged source tree now reuses the reachability call graph instead of rebuilding it. The reachproof coordinator gains a read-through cache (`reachproof.ReachabilityCache`, a bounded in-memory adapter `InMemoryCache` by default) keyed by a content-addressed `CacheKey` that binds every verdict-affecting input: the source-tree Merkle hash, the affected-symbol set, the tier, the analyzer version, the coverage-model version, and a build-environment fingerprint (GOOS, GOARCH, toolchain). The per-target source hash + environment come from a new `ports.ReachabilitySourceFingerprinter` (implemented by `reachcache.TreeFingerprinter`, which hashes every file's path, mode, and content into a Merkle root and excludes only VCS metadata), so one long-lived coordinator never collides two different repos with the same symbol set. Soundness (the #1 bar): a stale-key negative can never be served. The cache is consulted only when the fingerprint succeeds AND the key is `Complete()`; a fingerprint error or any unbound field disables the cache for that run (recompute), and any changed input yields a different fingerprint and misses. It is verdict-preserving: the coordinator always re-derives per-subject verdicts from the cached graph, so caching only skips a redundant analyzer run and never changes a verdict. Wired for the Go call-graph coordinator; the builder identity is folded into the analyzer-version key component so switching builders misses. Cross-process persistence (postgres/file) is the follow-on.

- **Raise-only symbol-level reachability for PHP, Ruby, and .NET (EPIC #1042, #1057).** A new parameterized `symreach` analyzer asks whether first-party source REFERENCES the specific curated vulnerable function an advisory names, not merely whether the package is imported (srcreach's Tier-1 job). New source-only symbol scanners in `srcimports` observe fully-qualified references (a PHP `Namespace\Class::method`/`new`, a Ruby `Module::Class.method`/`.new`, a .NET dotted `Namespace.Type.Member`/`new`), and `symreach` tail-matches them against the affected symbols using the shared `symbolcanon` canonicalizer (owner + member, so a same-named local never matches). It is raise-only by construction: it mints only a reachable verdict for a proven qualified reference and is incapable of a not-reachable one, so a missed reference merely forgoes an urgency raise and never hides a finding. Dedicated Tier-2 proof actors (php/ruby/dotnet symbol) are excluded from the deterministic-reachability set, so a verdict here can never become a VEX not_affected. It runs alongside each language's Tier-1 prover under the existing per-language gate (`SYNAPSE_REACH_PHP` / `_RUBY` / `_DOTNET`), opt-in.

- **Raise-only promotion escalation from a taint exploit-path (EPIC #1042, #1051).** A finding whose vulnerable API is reached by a proven taint exploit-path is now escalated one priority level. `promotion.Snapshot` gains a `TaintExploitPath` signal (fed by a publishable, finding-correlated `CapSAST` taint-flow judgment, #1050) and a new `promotion.escalate.taint_exploit_path` rule. It is strictly additive and raise-only: it only ever escalates, fires at most once (`TaintExploitApplied` guards re-escalation), is kept out of the signal-loss reversal stack so the ABSENCE of a taint path never reverses or de-escalates it, and it never enters `IsDeterministicReachabilityProof` or drives an OpenVEX `not_affected`. Taint reachability is sufficient evidence to raise urgency, never necessary, so "no taint path found" changes nothing.

- **Curated per-advisory vulnerable-API taint sinks (EPIC #1042, #1052).** The taint engine can now model a curated CVE's vulnerable API as a taint sink, so the dataflow engine proves attacker input reaches that exact function, not merely that the package is present. `taint.Sink` gains provenance (`SinkProvenance`: advisory id, source, reference, curator) and a `CuratedSink` constructor, and `curatedsinks.FromAdvisories` bridges the curated vulnerable-methods DB (#1047 `advisory.CuratedSymbols`) into sinks: one per CONFIRMED curated symbol (and its overloads/aliases, gated by `SeedSymbols` so a candidate or malformed entry never becomes a sink), tagged with the advisory's weakness, a stable `reach-<advisoryID>` rule, and provenance. A curated sink fires through the existing `Assemble`/`Vulnerabilities` path and carries its provenance into the sink-class index. Populating the live catalog from the curated corpus per scan is the ongoing-curation adoption these primitives enable.

- **Conditional reachability via taint labels + preconditions, fail-open (EPIC #1042, #1053).** A new domain reachability state `conditionally_reachable` sits between `reachable` and `not_reachable`: the vulnerable code is reached under a precondition that is not proven. It is never a suppressing verdict (`SuppressesFinding` is false for it, so it can never mint an OpenVEX `not_affected`), and it surfaces as the `conditionally_reachable` evidence label. The taint domain gains Semgrep-style taint labels: a source carries a label (`FlowGraph.SourceLabels`) and a sink can require a set of labels (`Sink.Requires`, AND semantics). `LabelsReaching` propagates each labeled source's label along unsanitized flows, and `EvaluatePrecondition` classifies a sink's requirement as satisfied (every required label reaches it), unknown (not all reach: conditionally reachable, never suppressed), or none. It is fail-open: because the coarse model cannot prove a label's absence, an unsatisfied precondition lowers confidence to conditional, never hides the finding.

- **VEX reconciliation: a vendor not_affected never suppresses a Synapse-reachable finding (EPIC #1042, #1064 part 1).** VEX ingest mapped a vendor `not_affected` straight to `finding.StatusFalsePos`, which could hide a real, reachable vulnerability behind a vendor assertion. The apply path now reconciles: a vendor `not_affected` is treated as an assertion and is NOT applied to a finding Synapse independently judged `reachable` (the more-exploitable verdict wins); the finding keeps its status and the conflict is recorded on the append-only audit log (`finding.vex_not_applied`, reason `synapse_reachable`). Persisted VEX-statement storage with re-evaluation on rescan (#1064 part 2) is a separate change: it needs a Postgres migration that must pass the DB-gated integration tests.

- **Explicit no_analysis for ecosystems with no reachability engine (EPIC #1042, #1063).** A finding in an ecosystem Synapse has no reachability engine for (swift, pub/dart, hex/elixir, conda, cran/R, julia) now surfaces an explicit `no_reachability_engine` analysis-coverage entry, so it reads as no_analysis rather than an implied reachability-clean. `reachabilityEngineExists` is the single source of truth for which PURL types have an engine (golang, pypi, npm, cargo, composer, gem, nuget, maven); after the reachability pass the scan emits a `not_applicable` / `no_reachability_engine` coverage item for each finding-bearing ecosystem outside that set (deterministic, sorted, additive). It never marks an engine-backed ecosystem un-analyzable.

- **Reachability rendered as tagged evidence with a derived label + call path (EPIC #1042, #1045).** A finding now carries a `reachability_evidence` item (Snyk `evidence[]` contract, `source:"reachability"`) with a DERIVED four-state label: `reachable` (with the call/exploit path), `conditionally_reachable` (reserved), `present_unreached` (a sound proof the vulnerable code is present but not reached), or `no_analysis` (no conclusive reachability ran). The label is derived at the surface (`export.DeriveReachabilityEvidence`) from a finding's publishable reachability judgments using the shared state-aware ordering, so an unproven negative never shadows a reachable and an unproven/unknown verdict reports `no_analysis` rather than overstating `present_unreached`. Every finding carries one item so absence of analysis is explicit, and `present_unreached` and `no_analysis` are distinct. The shape is published in `api/openapi.yaml` as a reusable `ReachabilityEvidence` schema; it does not change the domain reachability-state enum.

- **Reachability soundness core: state-aware supersession, a coverage-gated suppression model, and a Tier-2 entry-point guard (EPIC #1042, #1044).** `ReachabilityClaim.Supersedes` orders verdicts by a single shared ranking (`ReachabilitySignalRank`): a reachable or a proven `not_reachable` ranks by proof tier then state, while an UNPROVEN `not_reachable` is demoted below every valid-tier signal. So a proven `reachable` is never shadowed by a same-tier `not_reachable`, and a higher-tier unproven negative can neither suppress a finding nor blunt a lower-tier reachable's urgency. The claim carries a coverage model (`EntrypointsPresent`, `UnknownSymbols`, `BlindConstructs`); `ProvedNotReachable` requires complete coverage, and `SuppressesFinding` (the gate every suppressing reader now shares) additionally requires a tier whose negative is a sound proof of absence: Tier-1 (import) or Tier-2 with recorded entry points. Tier-0 (presence) and Tier-1.5 (bounded source call-path, e.g. the reflection-blind JVM class-closure) can only ever raise, never hide a finding. Every reader that could hide or downgrade a finding on a `not_reachable` (OpenVEX `not_affected`, attack-path exclusion, promotion de-escalation, and the SLA urgency reader, which now selects with the same state-aware ordering instead of neutralizing equal-tier contradictions) gates on `SuppressesFinding`, closing the holes where a partial, blind, zero-entry-point, or Tier-1.5 negative could mint a false `not_affected` or deprioritize a reachable finding. The coordinator fails open on a Tier-2 `not_reachable` with no entry points.
- **Curated SME-confirmed vulnerable-methods corpus with provenance (EPIC #1042, #1047).** The owned advisory model gains a curated vulnerable-method record on `advisory.AffectedPackage.CuratedSymbols`: a canonical symbol plus its overload/alias set, an SME confidence, and provenance (source, reference, curator, confirmation time). Because it lives in the affected block, `advisory.MatchDetails` seeds a curated symbol only when the component's version matches that block, so a curated symbol never seeds on a non-matching version (the version-blind `SymbolOverlay` could). Only a `confirmed` entry seeds; a `candidate` (e.g. a GHSA fix-commit function name, which also touches wrappers, tests, and renames) is retained for review but never seeds. A new curated ingest source (`ownadvisory.CuratedCorpus`, loaded from a directory of JSON entries) attaches entries to the matching block (optionally pinned to a version), validates provenance and confidence, rejects a mangled symbol via `symbolcanon.LooksMangled` (demangle before curation), and provides the candidate→confirmed workflow (`CuratedEntry.Confirm`, which records the curator and requires one). A wrong-language or wrong-package entry is inert: it never attaches, and its canonical form never matches another language's call graph.

- **Shared symbol canonicalizer for reachability matching (EPIC #1042, #1046).** A new stdlib-only domain package `internal/domain/symbolcanon` canonicalizes vulnerable-symbol names identically on the advisory side and the observed/reachability side, so a canonicalization mismatch can no longer silently drop a symbol-level reachability match (a false negative). It normalizes the Go `importPath.Recv.Method`, Rust `crate::path::func`, PHP `Namespace\\Class::method`, Ruby `Module::Class#method`, and .NET `Namespace.Type.Member` forms, stripping generic arguments, pointer-receiver decoration, the CLR arity marker, and the Rust crate hyphen-to-underscore convention, and offers a two-segment `TailMatch` that ties a function to its owner. Compiled-binary demangling (C++ Itanium/MSVC, Rust v0) stays at the extraction site by design; `LooksMangled` flags a name that must be demangled before canonicalization. The Rust Tier-2 analyzer (`rustsymreach`) now uses it on both sides, replacing its local ad-hoc splitter.

- **Field-sensitive Python taint for non-escaping local containers (EPIC #860 D5.9b).** The Python taint engine tracked dictionaries and lists at whole-container granularity: a tainted value stored under one key made a read of any OTHER literal key of the same container look tainted, a false positive on the common pattern of a request-populated dict whose unrelated constant keys are later used. Reads and writes of `container[literal]` now carry the literal key, and the engine refines taint per key for a container it can PROVE cannot alias or escape: a fresh empty local (`{}` or `[]`) that is never bound to another name, passed to a call, returned, iterated, or subscripted with a non-literal key, whose scope defines no nested callable and has no coverage gap. Every container failing any condition falls back to the prior whole-container over-approximation, so the refinement can drop a false positive but never hide a real flow (the no-false-suppression bar): a dynamic key, a non-empty initializer, a nested closure, an alias binding, a caller-passed parameter, any subscript inside a loop (where execution order breaks the position-gated def-use), and an escaped or oversized key literal each widen back to whole-container taint. Verified end to end (source through the owned extractor, resolver, and value-flow) with a precision case and six soundness cases; it needs no configuration and no external data.

- **Owned-only scan gate: the engine runs with no Syft or Grype, proven end to end (EPIC #860).** A regression test wires the owned SBOM producer (`ownsbom` parsers) and the owned detection source (`ownadvisory` over a populated store) as the ONLY sources, with no Syft generator and no Grype scanner anywhere, and asserts a full scan of an npm lockfile still catalogs the component and flags its advisory (lodash CVE-2019-10744). This is the self-sufficiency proof for the goal of running without either third-party binary (`SYNAPSE_SBOM_PRODUCER=ownsbom`, `SYNAPSE_DETECTION_SOURCES=advisory-store`). It also fixes a detection-readiness-guard false positive in the in-memory deployment: the in-memory advisory store now reports corpus freshness (`AdvisoryFreshness`), so a POPULATED in-memory store is no longer misread as an empty database (previously only the Postgres store reported freshness, so an in-memory owned-only scan was wrongly marked incomplete).

- **Tier-2 Rust affected-symbol reachability, raise-only (EPIC #860 D4.6).** Rust findings already had Tier-1 import reachability (does first-party code use the crate) and the RustSec affected functions now flow through the advisory pipeline. A new Tier-2 pass asks the sharper question: does first-party Rust source actually reference the specific vulnerable function a RustSec advisory names (`crate::path::func`), not merely import the crate? It is RAISE-ONLY by construction: it mints a reachable judgment (raising a finding's urgency) only for a PROVEN reference — a fully-qualified path call (`crate::…::func(`) or a `use` of the function followed by a call — and NEVER a not-reachable one, because a source scan cannot prove absence without type resolution (a method call or macro cannot be tied to a crate). So its worst case is over-prioritizing a finding, never hiding one, and its proof actors are deliberately excluded from the deterministic-reachability set so a Rust symbol verdict can never become an OpenVEX not_affected. A same-named local function is not matched (a reachable verdict always ties the function to its qualifier). Enabled with the existing Rust reachability flag (`SYNAPSE_REACH_RUST`).

- **OWASP BenchmarkJava SAST scorecard now runs as a real CI gate with a content-pinned corpus (EPIC #860 D5.8).** A dedicated workflow (`.github/workflows/owasp-benchmark.yml`) checks out OWASP-Benchmark/BenchmarkJava at a fixed commit, verifies the answer key's sha256, builds a java-facts-capable `synapse-ast`, runs the gated per-category recall ratchet (`TestOWASPBenchmarkScorecard`), and uploads the scorecard as an artifact, so the CHANGELOG's earlier "CI provisions both" claim is now true rather than aspirational. The corpus pin is by CONTENT, not just filename: the test verifies the answer key's sha256 against a pinned value (overridable via `SYNAPSE_OWASP_BENCHMARK_SHA256`), so a silently-modified or wrong-version corpus can no longer pass the ratchet falsely. The scorecard now also explicitly reports the categories the engine does NOT model (crypto, hash, ldapi, securecookie, trustbound, weakrand, xpathi, xss) as not-covered, so a reader never mistakes the three scored classes (command injection, SQL injection, path traversal) for full OWASP coverage. Measured on the pinned v1.2 corpus: recall 0.437 (cmdi), 0.301 (sqli), 0.436 (pathtraver), above the committed floors. Broader corpora (Juliet, securibench-micro) and cross-category false-positive accounting remain future work.
- **CentOS now reports a structured `coverage=unsupported` status instead of a generic "release could not be resolved" (EPIC #860).** CentOS is deliberately unsupported (CentOS Stream runs ahead of RHEL, so applying a RHEL fixed version would be a false match). Its packages were already cataloged for inventory, flagged unresolved, and never aliased to RHEL, but the warning conflated a by-design coverage gap with a parse failure. The owned OS-package cataloger now recognizes CentOS as a known-unsupported distro (`OSPackageResult.UnsupportedDistro`), and the scan surfaces a distinct warning naming it as deliberately unmatched, so a CentOS image reads as an explicit unsupported-coverage gap, never a clean posture and never a RHEL alias.

- **Per-framework compliance rollup with an honest FAILED / NOT_ASSESSED status model (EPIC #860 D6.6).** The scan result's compliance report now carries a per-framework coverage rollup (`compliance.frameworks`) over the same curated CWE + misconfiguration-rule control mappings the findings already use. For each framework a finding maps to (CIS AWS 3.0, CIS Kubernetes 1.10, OWASP 2021, PCI DSS 4.0, ISO 27001), it reports every control Synapse can assess with a status: `failed` (a finding mapped to it, a deterministic lookup never an inference) or `not_assessed` (mapped but no finding). It deliberately never asserts `pass`: a clean finding set is not proof a control's requirement is met, only that Synapse's checks for it did not fire, so a NOT_ASSESSED control is never misread as a clean pass. Each framework carries an `assessable_controls` denominator (the controls Synapse maps, not the framework's full catalogue) so `failed of assessable` is never mistaken for full-framework compliance. Previously this rollup existed only in unit tests and merely counted touched controls; it is now a real status model wired into the scan result (HTTP API and CLI `--json`). A UI panel is the remaining surface.

- **Detection-readiness guard: an empty vulnerability database no longer reads as a clean scan (owned-only safety).** When every configured detection source reports an empty database after a scan (an unsynced owned advisory corpus, or a missing Grype binary/DB) while the SBOM has components, no detection actually ran, so a zero-vulnerability result is a false clean rather than a clean bill. The scan now marks its completeness not-confident and surfaces a `SourceWarning` explaining that advisories must be synced (`synapse-cli sync-advisories`) or the DB provisioned; under `SYNAPSE_STRICT_SOURCES=true` it fails closed instead. A source that does not report provenance is assumed to carry its own coverage, so a mixed deployment is never falsely flagged. This is the safety prerequisite for running Synapse with no Syft/Grype installed (`SYNAPSE_SBOM_PRODUCER=ownsbom`, `SYNAPSE_DETECTION_SOURCES=advisory-store`), so an unpopulated store fails or warns rather than shipping an empty, misleadingly-clean result.

- **SAST precision/recall scorecard against OWASP BenchmarkJava, with a recall ratchet (EPIC #860 D5.8).** The owned Java taint engine is now scored against a standard external suite. The scorecard is scoped to the CWE classes the engine models (command injection CWE-78, SQL injection CWE-89, path traversal CWE-22); the other OWASP categories are reported as not-covered rather than folded into a blended number, so the result never misrepresents the engine on a class it does not claim. Precision is labeled propose-stage: the taint engine deliberately models no sanitizers, so it flags the benchmark's sanitized-safe variants (which the downstream verify/triage stage filters), and the ratchet therefore gates on recall (a per-category floor that only rises). Because the corpus is GPL v2 it is not vendored; the gated test runs when `SYNAPSE_OWASP_BENCHMARK_DIR` and a java-facts-capable `SYNAPSE_AST_BIN` are provided (mirroring the Postgres/Grype gated tests), and CI provisions both. On OWASP BenchmarkJava v1.2 the engine measures recall 0.44 (cmdi), 0.30 (sqli), 0.44 (pathtraver) at propose-stage precision ~0.56-0.62 — the first honest measurement of the owned SAST against a standard suite, and a regression floor to improve from.

- **CIS Benchmark controls on misconfiguration findings (EPIC #860 D6.6).** Infrastructure-as-code misconfiguration findings now carry the CIS Benchmark control they bear on (CIS AWS Foundations Benchmark v3.0.0 and CIS Kubernetes Benchmark v1.10.0), alongside the CWE-mapped OWASP/PCI/ISO controls they already had. The mapping is a curated rule-key table (a CIS control is per-resource, too specific to key by CWE), and it holds the same auditability bar as the existing CWE table: every entry is a verbatim lookup of a published CIS control id and title, never inferred, and ONLY rules whose detection matches exactly what the control requires are mapped (an approximate match, for example a broad "any 0.0.0.0/0 ingress" rule against the admin-ports-only CIS 5.2, is deliberately left unmapped rather than claimed, because a wrong control id is false compliance assurance). The interpretive frameworks (NIST-800-53, SOC2, HIPAA) are intentionally excluded. Controls appear on the finding API view and the report, and `compliance.Rollup` aggregates a finding set into a per-framework coverage summary. A guard test asserts every mapped rule key is a real, current rule, so a rule rename cannot silently drop its mapping.

- **RustSec affected functions carried onto crates.io findings (EPIC #860 D4.6, data).** OSV records publish affected symbols under `ecosystem_specific.imports[].symbols` for Go, but RustSec (crates.io) publishes them under `ecosystem_specific.affects.functions` as fully-qualified `crate::Type::method` paths. The owned advisory parser read only the Go form and dropped the Rust functions, so a crates.io finding never carried its affected symbols. Both forms are now read into a finding's affected-symbols (de-duplicated), so a Rust finding surfaces the exact vulnerable function the advisory names. This is delivered offline from the already-ingested crates.io OSV feed and is authoritative upstream data (no inference). A symbol-level reachability decision for Rust remains a separate step; PHP and Ruby advisories publish no function-level data, so they stay package-level.

- **Fedora advisory coverage via the owned updateinfo feed (EPIC #860 D2.4).** Fedora publishes its security errata as yum/dnf `updateinfo`, but unlike Amazon Linux it carries no structured `type="cve"` reference: the CVEs are a leading run of CVE tokens in the bugzilla reference title (`CVE-… CVE-… pkg: desc`), and the release comes from the `F43` collection. The owned parser now extracts that leading CVE run (only the leading run, so a CVE mentioned later in free text is never harvested, and a non-CVE rebuild bug yields nothing), keys packages `Fedora:<major>` from the collection (matching the `fedora-<major>` inventory key), and decompresses the zstd (`.xml.zst`) that Fedora ships. Validated against the real Fedora 43 updateinfo feed (607 advisories parsed and keyed `Fedora:43`) and a real Fedora 43 image (no false positives on an up-to-date image). CentOS remains deliberately unmapped: CentOS Stream runs ahead of RHEL, so applying a RHEL fixed version to a Stream package would be a false match.

- **Owned-vs-competitor detection comparison (`synapse-bench -mode compare`) (EPIC #860 D8.3).** A new benchmark mode reduces two engines' finding sets over the same target into an honest differential: the `(component, CVE)` pairs the owned Synapse engine found that a competitor baseline (e.g. Grype) missed, the pairs the baseline found that the owned engine missed (a recall gap), and whether the owned engine matched the baseline's recall for that run. It computes no verdict and invents no ground truth, so a "we match or beat Grype" claim is always backed by a real comparison rather than asserted. Both engines run through the shared detection-source port, so any competitor adapter can be compared. Measured on a real SUSE Linux Enterprise Server 15 SP6 image against Grype's pinned DB, the owned engine reported every vulnerability Grype did (no recall gap) plus twelve additional real SUSE CVEs Grype missed.

- **JavaScript/TypeScript affected-export reachability now prioritizes reached findings by default (EPIC #860 D4.7).** Tier-2 JS reachability (does first-party code actually bind or read the vulnerable export, not just import the package) previously shipped entirely off by default because its not-reachable (suppressing) direction is only conservatively sound over a lexical scan. It now runs by default in a raise-only mode: it mints only reachable judgments, which raise a finding's urgency and never lower a score, so a confirmed-reached vulnerable export is prioritized with zero false-suppression risk. The suppressing direction (minting not-reachable → OpenVEX `not_affected`) stays behind the existing `SYNAPSE_JSREACH_TIER2_ENABLED` opt-in. Implemented as a `WithRaiseOnly()` mode on the reachability coordinator, so any analyzer whose positive direction is sound but whose negative is not can prioritize without suppressing.

- **SUSE Linux Enterprise (SLE) advisory coverage via the owned OVAL feed (EPIC #860 D1.4).** SLE OVAL shares openSUSE's definition-id prefix but uses "SUSE Linux Enterprise ... 15 SP6" platform strings, so the owned parser now disambiguates the shared prefix by which feed actually recognizes a document's platforms and keys SLE packages `SUSE:<major>.<sp>` per service pack (matching the `sles-<major.minor>` inventory key), so a fix from one service pack is never applied across service packs. The offline advisory sync (`sync-advisories --oval`) now also accepts gzip (`.xml.gz`/`.oval.gz`), which is the only format SUSE publishes and whose decompressed document exceeds the per-file read cap; the runtime OVAL source already handled it. Validated end to end against the real SUSE SLE 15 SP6 OVAL feed (17,005 advisories) and a real SLES 15.6 image (30 installed packages correctly flagged below their fixed version). openSUSE Leap coverage is unchanged.

- **JVM class-reachability now runs on container-image and shipped-jar targets, not just source trees (EPIC #860 D4.8).** The coarse JVM reachability tagger previously scanned only the build workspace (`ws.Dir`), which for an image target is the packed OCI layout with no walkable classes, so a scanned Java image produced no reachability. It now also scans the extracted image root filesystem (`ws.RootFS`), where a containerized app's shipped fat jars live (a Spring Boot fat jar's `BOOT-INF/classes` become the closure roots and its `BOOT-INF/lib` jars the dependencies), so a finding on a dependency the app never wires in is deprioritized on image scans too. The analysis builds one shared class-reference graph across all scanned roots, so app classes and a dependency jar in separate roots still resolve. It stays conservative and Tier-1.5: with no application root classes it tags nothing (never a false "unreferenced"), and the verdict only deprioritizes, never suppresses. Verified end to end against a real container image (the reachable dependency is tagged from its rootfs jar).

- **Declared version ranges captured on dependency-graph edges (`Dependency.RequestedRanges`).** Each dependency edge now records the version constraint the parent DECLARED for a target (e.g. `^1.2.0`, `>=1.4,<2`) alongside the resolved version the target already carries, completing the capture half of EPIC #860 D3.8 (the minimal-upgrade remediation solver shipped earlier). This contextualizes remediation: a direct-bump suggestion can show the range that currently allows the vulnerable resolution. It is populated by the owned parsers for the ecosystems whose lockfile exposes the declared range per edge (npm `package-lock` v2/v3 and Yarn to start; the field is domain-complete and other owned parsers populate it through the same shared helper as their formats are covered). A format that records only resolved versions (a CycloneDX SBOM, a lockfile with no declared range) leaves it absent rather than inventing one, and the field is omitempty so existing stored graphs are unaffected.

- **EPSS percentile carried onto dependency findings (`EPSSPercentile`).** The EPSS score's rank among all scored CVEs (0..1) now rides beside the existing EPSS/KEV/public-exploit signals from the synced advisory corpus onto each finding (completing EPIC #860 D1.3). It is delivered offline from the corpus (an air-gapped scan carries it), merged across sources raise-only (the highest rank wins, mirroring EPSS), persisted with the finding, and surfaced in the CLI/API JSON, as a SARIF `epssPercentile` property, and as an "EPSS percentile: N%" line in the report. It is a triage-ordering aid only and does not change the KEV→EPSS×CVSS priority algorithm.

- **Nightly detection-accuracy regression job, persisted and served to the console.** The owned scanner's precision, recall, and false-discovery/false-negative rates over the fixed golden corpus are now measured on a schedule and kept as a trend (EPIC #860 D8.6). A leader-gated worker job (`SYNAPSE_ACCURACY_EVAL_INTERVAL`, off by default) runs the engine over the embedded corpus entirely offline and persists one `accuracy_runs` row per run (deployment-global engine data, no tenant), and `GET /api/v1/engine/accuracy` returns the recent runs (newest first). The dashboard surfaces them as an "Engine accuracy" tab on the Vulnerability Intelligence page: precision/recall/F1/false-discovery tiles with a per-metric trend sparkline and a run-over-run delta, plus a per-ecosystem breakdown for the latest run. The corpus and the produced-vs-expected reduction moved into `internal/usecase/accuracyeval`, which the existing SCA golden gate now also consumes, so the measured trend and the gated ratchet can never drift apart. The engine is injected as a `CaseScanner` (the `ownadvisory` adapter lives in infrastructure) so the accuracy usecase holds no infrastructure import.

- **AST-precise SAST rules for C# and PHP.** The owned tree-sitter analyzer (`internal/infrastructure/tools/astwalk`) now covers C# and PHP, which previously had no AST-based analysis (only the pattern language pack). Two structural rules per language, the kind a line regex cannot judge soundly: an empty catch block that silently swallows a failure (CWE-390; a body holding only comments or a bare `;` still counts as empty), and a `switch` with no default that ignores unhandled values (CWE-478; a C# pattern switch with an unguarded `case var x:`/`case _:` catch-all is treated as exhaustive and not flagged). Complexity is deliberately left to the existing metrics path (cyclomatic for C#, cognitive for PHP as `php:cognitive-complexity`), so these rules do not double-report it. The rules are additive and propose-only: they emit findings, never suppress, and clean code produces none (verified by compliant-source tests). They are registered in the rule catalog under the `csharp-ast-` and `php-ast-` key prefixes (`php-ast-` stays distinct from the generated `php:` pattern pack). Implements EPIC #860 D5.7 for C#/PHP.

- **Public-exploit signal on dependency findings (`PublicExploit`).** The "a public exploit exists" exploitation-risk signal, merged from the owned advisory corpus, is now projected through the scan pipeline onto each finding alongside KEV and EPSS (EPIC #860 D1.3, completing the exploit third of the offline KEV/EPSS/exploit delivery). It is delivered offline from the synced corpus (an air-gapped scan sees it), surfaced in the HTTP API and CLI JSON, as a SARIF `publicExploit` property, and as a "Public exploit: known" line in the report. It is a triage signal only and does not change the KEV/EPSS priority algorithm (KEV, actual in-the-wild exploitation, stays the top signal). It is persisted with the finding and, like the corpus KEV/EPSS merge, is OR-merged (monotonic any-true), so a producer that does not compute it never clears a stored value.

- **Keyword-free high-entropy secret detector (`generic-high-entropy`).** The secret scanner now flags a standalone high-entropy base64-alphabet token (32-64 chars, Shannon entropy at least 4.5 bits/char) even with no adjacent keyword, catching bare credential blobs the keyword-anchored `generic-secret` rule misses (EPIC #860 D6.7). Because the 4.5 entropy floor sits above the 4.0 maximum of any hex string, git SHAs, md5/sha hashes, and hex UUIDs are excluded by construction; only base64-shaped high-entropy values match. These hits are inherently lower-confidence, so they are quarantined into the needs-verify queue (reported and evidence-sealed, but exempt from the `--fail-on` gate) rather than promoted, and never suppress or gate a build on their own.

- **Minimal-upgrade remediation path on dependency findings (`DirectBumps`).** Each SCA finding now carries the smallest set of DIRECT (top-level) dependencies to upgrade to remove the vulnerability from the resolved graph, computed by the remediation solver (EPIC #860 D3.8) over the dependency graph. It rides on the finding, so it appears in the HTTP API and CLI JSON output automatically, as an `upgradePath` property in SARIF, and as a "Remediation: upgrade …" line in the human report; it is persisted with the finding. A directly-declared vulnerable dependency lists itself; the set is empty for a first-party finding or when no dependency graph was resolved. The remaining half of D3.8 (recording each edge's requested version range alongside the resolved version) is a separate follow-up.

- **Opt-in active secret verification (`SYNAPSE_SECRET_VERIFY_ENABLED` / `--verify-secrets`, off by default).** GitHub, GitLab, OpenAI, Vault, and unambiguously paired AWS credentials are checked with one minimal read-only provider request and stamped verified/unverified/unknown. AWS uses SigV4 `GetCallerIdentity` only after the scanner correlates a unique nearby access-key/secret-key pair (plus a session token for `ASIA` credentials); ambiguous or incomplete material remains `unknown` without network egress. Vault uses the operator-supplied HTTPS `SYNAPSE_SECRET_VERIFY_VAULT_ADDR`; its client permits RFC1918 installations while rejecting loopback, link-local, multicast, redirects, and ambient proxies. A verified live credential is raised to `very_high` confidence; unverified or unknown never suppresses the presence finding. Raw values remain confined to the scanner and provider call, are never logged/sealed/reported, and share the existing request-rate and 100-distinct-check scan bounds. `--offline` disables the feature. Implements EPIC #860 D6.3.

- **Java value-flow taint engine (`SYNAPSE_JAVATAINT_ENABLED`, off by default).** Joining the Python and JS/TS interprocedural taint engines, a source-only Java analyzer: the `synapse-ast` sidecar extracts bounded semantic facts from `.java` source (a new `java-facts` verb over the linked tree-sitter Java grammar; it parses text and never compiles or runs the target), a `javaprogram` fact model validated at the trust boundary feeds a value-slot BFS with class-specific sanitizer walls, and a reviewable catalog matches sinks/sources. It proposes gated CapSAST judgments (propose-only, a distinct verifier gates them) and never turns partial coverage into a clean verdict. It models command injection (CWE-78), path traversal (CWE-22), SQL injection (CWE-89), SSRF (CWE-918), unsafe deserialization (CWE-502), and code/script execution (CWE-94), with Spring `@RequestParam`/`@RequestBody`/`@PathVariable` parameters and servlet request accessors as untrusted sources. Because `java.lang` types are auto-imported and instance methods have runtime-typed receivers, those sinks use a method/type-name floor while typed constructors (`new java.io.File`, `new java.net.URL`, `new java.io.ObjectInputStream`) are import-anchored; over-broad floors (bare `.execute`) and unsound single-call "sanitizers" (path canonicalizers that do not confine to a base directory) are deliberately excluded to avoid false suppressions. Operator custom Java sources/sinks extend the catalog additively via `SYNAPSE_TAINT_RULES_FILE`. Implements EPIC #860 D5.3.

- **Build-aware .NET (C#/VB) dead-dependency reachability (Tier-1, `SYNAPSE_REACH_DOTNET`, default on).** Joining the Rust/PHP/Ruby source-import reachability with a stronger, build-aware proof: it observes the namespaces first-party C#/VB source references (per-file and global `using`/`Imports`, inline fully-qualified names, `global::`/VB `Global.`/extern-alias qualifiers, Razor `@using`, project `<Using>`/`<Import>` items, the generated `obj/GlobalUsings.g.cs`, generated source under `obj/`, and declared `namespace`/`<RootNamespace>`), then reads each direct NuGet package's REAL exported namespaces from its restored assemblies via `project.assets.json` and a pure-Go PE/ECMA-335 metadata reader over the on-disk package cache. It concludes a direct dependency not referenced (minting an OpenVEX `not_affected`) only when its full namespace set is known and none of it is observed. This fixes the core unsoundness of an id-to-namespace guess: `AWSSDK.S3` ships the `Amazon.S3` namespace, `Selenium.WebDriver` ships `OpenQA.Selenium`, so a source-only guess would falsely suppress a used package. It reads bytes only and runs nothing over the network, and fails closed to unknown (mints nothing, the prior tier stands) on every gap: a reflection/`dynamic` construct in source, no restore graph, an unreadable, edit-format, or type-forwarder-bearing assembly, a degraded restore-graph walk, or a transitive subject. Implements EPIC #860 D4.9.
- **Python taint analysis now covers aiofiles, pexpect, and pty.** `aiofiles.open` (the async file opener common in FastAPI/asyncio code) is a path-traversal sink (CWE-22, the path at argument zero, with no path-vs-fileobject ambiguity since it opens files). `pexpect.spawn`/`run` and the stdlib `pty.spawn` spawn a program or shell-parsed command at argument zero, so they are command-injection sinks (CWE-78). Each is import-anchored. This closes real false-negative gaps and advances EPIC #860 D5.6.
- **JavaScript taint analysis now covers three ubiquitous Node libraries: undici, execa, and fs-extra.** `undici` (Node's built-in HTTP client) `request`/`fetch`/`stream`/`pipeline`/`connect` are SSRF sinks (CWE-918, the URL at argument zero); `execa` and `execa.command`/`execaCommand` are command-injection sinks (CWE-78, the command at argument zero, including the default `execa(file, args)` call); and `fs-extra` is a path-traversal sink (CWE-22) across both its fs-compatible surface and its own helpers (`ensureDir`, `outputFile`, `copy`, `move`, `readJson`, ...), the path at argument zero. Each is import-anchored, so an unrelated method of the same name is not matched. This closes real false-negative gaps and advances EPIC #860 D5.6.
- **JavaScript/TypeScript taint analysis now flags XPath injection (CWE-643) and log injection (CWE-117).** An untrusted value reaching the `xpath` package's expression compiler (`select`/`select1`/`parse`/`evaluate`, argument zero) can alter the selection to read nodes outside the intended scope. An untrusted value reaching a `console` logging method (`log`/`info`/`warn`/`error`/`debug`/`trace`, any argument) can inject a newline to forge or split log lines; only the stdlib `console` logger is modeled (a global receiver, the JS analog of the Python logging module), never a bare `logger.info` on an arbitrary object. Findings are propose-only and separately verified. This advances EPIC #860 D5.6, bringing the JS catalog closer to parity with the Python one.
- **Custom taint rules now extend the JavaScript/TypeScript engine, not only Python.** The operator-provided taint-rule file (`SYNAPSE_TAINT_RULES_FILE`) gains a `js` section (`js.sources` / `js.sinks`) alongside the existing `python` one, so a deployment can teach the JS value-flow engine about its own framework sources and dangerous sinks without a rebuild. Like the Python rules, JS custom rules are import-anchored (`modules` + `names`), strictly additive (they only ADD a source or sink, never a sanitizer, so they cannot suppress a built-in flow), bounded, and fail startup on a malformed file. A request source now taints for a custom sink's class even when the built-in JS catalog does not carry that class, so a custom rule for, say, an ORM raw-query sink actually fires. This completes EPIC #860 D5.5.
- **Python taint analysis now flags code injection (CWE-94).** An untrusted request value reaching the `eval`, `exec`, or `compile` builtin, which evaluate their first argument as Python source, is a finding: this is Python's classic remote code execution, and it was previously unmodeled. Only argument zero (the source) is a sink, and `eval` is matched as the builtin (a shadowing local is not); there is no sanitizer, because the safe path is `ast.literal_eval` or `json.loads`, distinct functions. Findings are propose-only and separately verified. This advances EPIC #860 D5.6, closing the code-injection gap between the Python and JavaScript catalogs.
- **JavaScript/TypeScript taint analysis now flags server-side template injection (CWE-1336).** An untrusted request value reaching the template SOURCE of `handlebars.compile`, `pug`/`jade` `compile`/`render`, `ejs` `compile`/`render`, or `lodash`/`underscore` `template` is a finding, because a tainted template lets the engine evaluate attacker expressions on the server. Only the source-string APIs are modeled (argument zero); Express `res.render` is excluded because its argument zero is a view NAME, not a template source, so the safe `res.render('view', userData)` form never fires. Findings are propose-only and separately verified. This advances EPIC #860 D5.6, bringing the JS catalog to parity with the Python SSTI class.
- **JavaScript/TypeScript taint analysis now flags unsafe deserialization (CWE-502).** An untrusted request value reaching `node-serialize`'s `unserialize` or `funcster`'s `deepDeserialize` is a finding: these deserializers reconstruct functions from the payload and invoke them, so deserializing attacker-controlled data is remote code execution (the CVE-2017-5941 pattern). Both are anchored to their import; the payload is argument zero. There is no sanitizer, because the safe alternative is `JSON.parse`, a distinct function. Findings are propose-only and separately verified. This advances EPIC #860 D5.6, bringing the JS catalog to parity with the Python deserialization class.
- **Python taint analysis now flags an untrusted regular expression (CWE-1333).** Mirroring the JavaScript ReDoS class, an untrusted request value reaching the `re` module as a pattern (`re.compile(request.args['q'])`, or `re.match`/`re.search`/`re.sub`/`re.split`/`re.findall`/... with a tainted first argument) is a finding, since an attacker-controlled pattern can stall the worker with catastrophic backtracking or alter matching to bypass a check. Only the PATTERN position (argument zero) is modeled, so `re.match(CONSTANT, tainted_subject)` does not fire; `re.escape` is the sanitizer. Findings are propose-only and separately verified. This advances EPIC #860 D5.6.
- **JavaScript/TypeScript taint analysis now flags an untrusted regular expression (CWE-1333).** The value-flow catalog gained a ReDoS class: an untrusted request value reaching the `RegExp` constructor (`new RegExp(req.query.q)` or `RegExp(...)`) is a finding, because an attacker-controlled pattern can trigger catastrophic backtracking that stalls the event loop, or alter matching to bypass a check. It fires only when the pattern is TAINTED (a literal or constant regex never is), so it flags an attacker-controlled regex rather than every dynamic `RegExp`; `RegExp` is matched only as the unshadowed global; and `escape-string-regexp` is modeled as the sanitizer, since it escapes the value to a literal. Findings are propose-only and separately verified. This advances EPIC #860 D5.6.
- **Owned advisory ingestion now covers the apk families (Alpine, Wolfi, Chainguard) via their secdb feeds.** Alpine, Wolfi, and Chainguard publish security advisories as an apk "secdb" JSON (a per-package `secfixes` map from a fixed apk version to the CVE/GHSA ids it fixes). A new `ParseSecdb` reads it and emits one advisory per CVE (or GHSA when no CVE is listed), keyed to the ecosystem the scan side derives for an apk component: `Alpine:v<release>` for Alpine, and the rolling `Wolfi` / `Chainguard` keys, matched through the owned apk comparator. The image cataloger now resolves a Wolfi or Chainguard rootfs (previously only Alpine), and `sbom.DistroEcosystem` keys those rolling distros by family name, in lockstep with the scan-side matcher (a drift-guard test pins them). The no-false-match bar holds: a `secfixes` version of `0` is the apk convention for "triaged NOT affected", so it is skipped rather than turned into a `[0, 0)` range that would flag every installed version; only a CVE or GHSA id is kept (a language-ecosystem `GO-`/`RUSTSEC-` id would mis-key an OS package and is left to the language SCA); and a package with two distinct fixed versions for one id in a single file is skipped rather than emitted with a guessed range. Offline ingestion is wired as `synapse-cli sync-advisories --secdb <dir>` (a new `SecdbDirFeed`). Validated against real trimmed Alpine and Wolfi secdb fixtures. This advances EPIC #860 D7.6.
- **Amazon Linux and openSUSE Leap OS packages now match advisories in the inventory and correlation path, not only the scan path.** Two functions derive the advisory ecosystem for an OS-package PURL: the scan-side matcher (`osDistroEcosystem`) already keyed Amazon Linux (`Amazon Linux:<release>`) and openSUSE Leap (`openSUSE:<major.minor>`) once their feeds landed, but the domain inventory identity (`sbom.IdentityFromComponent` via `distroEcosystem`) still returned no ecosystem for them, so a component reconciled through the continuous vulnerability-correlation path (`advisories.ByPackage(ecosystem, ...)`) missed its Amazon or openSUSE advisories, a silent false negative. The two derivations are now in lockstep, and a cross-layer drift-guard test pins them to the same key for every distro (including agreeing on no key for the unmapped Fedora, CentOS, and SUSE Linux Enterprise). The image cataloger likewise marks Amazon Linux `DistroResolved` (like the earlier RHEL fix), so an Amazon image no longer emits a false "release could not be keyed" warning. Fedora, CentOS (Stream drifts ahead of RHEL), openSUSE Tumbleweed, and SLE stay cataloged-but-unresolved until their feeds land. This advances EPIC #860 D7.5.
- **Container image scans now catalog the ndb rpm database, so openSUSE and SLE images are covered, completing the rpm backend set.** openSUSE Leap and SUSE Linux Enterprise (rpm 4.15+) store the installed-package database in the "ndb" format at `/var/lib/rpm/Packages.db` (openSUSE Leap relocates it to `/usr/lib/sysimage/rpm/Packages.db`, with `/var/lib/rpm` a symlink to that dir), which neither the sqlite nor the BerkeleyDB backend reads, so those images cataloged zero OS packages and their installed rpms went unscanned. An owned, pure-Go ndb parser (no cgo librpm, no third-party rpmdb dependency, so `CGO_ENABLED=0` still builds) reads the slot directory and hands each slot's RPM header blob to the same decoder the sqlite and BerkeleyDB paths use. The cataloger now tries sqlite, then BerkeleyDB, then ndb (both the `/var/lib/rpm` and the `/usr/lib/sysimage/rpm` location, first-hit wins so a symlinked layout is never double-counted). The database is untrusted (a pulled image), so it is hardened exactly like the other backends: a regular-file guard (no symlink follow of the final DB out of the rootfs), per-blob, total-byte, and package-count budgets, honored context cancellation, and a recover-wrapped parse, so a malformed database contributes nothing rather than crashing the scan or fabricating a package (a misparse would be a wrong CVE match); a malformed header, slot, or blob is skipped, never guessed, and a blob whose package index disagrees with its slot is rejected. openSUSE Leap also now resolves its distro: `opensuse-leap` keys `openSUSE:<major.minor>`, the exact key the owned openSUSE Leap OVAL feed writes and the scan side already derives, so an openSUSE Leap image matches end to end offline; SLE stays cataloged-but-unresolved until its feed lands. Validated byte-for-byte against a real, trimmed openSUSE Leap 15.6 `Packages.db` (six real package headers, cross-checked by an independent decode) and against the full image (141 packages) via syft. This completes EPIC #860 D7.3 (the BerkeleyDB half shipped earlier).
- **Owned advisory ingestion now covers Rocky Linux via its RESF/Apollo OSV feed.** Rocky publishes RLSA security advisories through Apollo as OSV, but wrapped in an `{"advisories":[...]}` envelope keyed by the RLSA with the CVEs in the OSV `upstream` field (not `aliases`), so the plain OSV ingester would store RLSA-keyed rows the CVE-keyed matcher and corpus never join. A new `ParseRockyOSV` reads the Apollo list and emits one advisory PER upstream CVE, carrying the RLSA's affected packages; the `Rocky Linux:<major>` ecosystem and `[0, fixed)` ranges come straight from the OSV data (which the scan side derives identically for a `rocky` rpm component, the key was already wired), so no re-derivation is needed. When the same CVE fixes one package in several RLSAs, the fixed boundary is resolved like the Amazon feed (max within a release lineage; a package fixed across lineages is skipped rather than emitted with a lineage-blind range that would false-match). Offline ingestion is wired as `synapse-cli sync-advisories --rocky <dir>` (a new `RockyOSVDirFeed`). Validated against a real Apollo OSV fixture and a live page (156 advisories across Rocky Linux 8/9/10, no duplicate ids, all keyed by CVE). This advances EPIC #860 D1.4 (Rocky Linux; SLE remains).
- **Owned advisory ingestion now covers Amazon Linux via its updateinfo errata feed.** Amazon Linux publishes its ALAS security advisories only as yum/dnf `updateinfo` (there is no OVAL), so a new `ParseUpdateInfo` reads the repodata `updateinfo.xml[.gz]`: each `<update type="security">` names its CVEs in `<references type="cve">` and its fixed packages (name + epoch:version-release) in `<pkglist><collection>`, and the collection short id (`amazon-linux-2` / `amazon-linux-2023`) gives the release. Each fixed package becomes a `[0, evr)` ECOSYSTEM range keyed `Amazon Linux:<release>`, the key the scan side now derives for an `amzn` rpm component (a new `osDistroEcosystem` branch and an `Amazon Linux` entry in the rpm comparator family), and the affected packages are unioned per CVE across updates so the store's upsert-by-id keeps every advisory's packages. When the same CVE fixes one package in several updates, the fixed boundary is the MAX within a release lineage (a superseding fix), and a package fixed across multiple lineages (a CVE patched in both the 4.9 and 4.14 kernels) is skipped rather than emitted with a lineage-blind range that would false-match a package already fixed in the other lineage. Only a security update with a real CVE and a fixed package contributes (a bugfix or enhancement errata is skipped), and the reader is bounded and fails closed on an over-cap decompressed stream (gzip or bzip2). Offline ingestion is wired as `synapse-cli sync-advisories --updateinfo <dir>` (a new `UpdateInfoDirFeed`). Validated against a real trimmed ALAS fixture and, out of band, against the full Amazon Linux 2 feed (6527 advisories, all `Amazon Linux:2`, no duplicate ids). This advances EPIC #860 D1.4 (Amazon Linux 2; SLE and Rocky remain).
- **Owned OVAL advisory ingestion now covers openSUSE Leap, adding the SUSE rpm-family and the gzip feed format.** The distro-parametric rpm-OVAL path now also ingests openSUSE OVAL (`org.opensuse.security`), keyed `openSUSE:<release>` (e.g. `openSUSE:15.6`), the family the owned rpm comparator orders and the key the scan side derives for an `opensuse-leap` rpm component. SUSE has three shape differences the parser handles: the feed ships gzip (the OVAL reader now sniffs gzip in addition to bzip2), the CVE is named only in the definition `<title>` (not a CVE `<reference>`), and SUSE rpm versions carry no distro dist tag, so the release comes from the affected `openSUSE Leap 15.6` platform and every package in the per-release file keys to it. SUSE's `greater than or equal` and `equals` states (used independently, never paired with `less than` for one package in the current feed) are correctly skipped, so only an actionable `less than` fixed boundary is emitted; as a fail-closed guard against a future feed that pairs them, a package carrying an upper-exclusion state is skipped rather than emitted as an overshooting `[0, Y)` range, and the feed carries no negated criteria. Validated against a real trimmed openSUSE fixture and, out of band, against the full Leap 15.6 feed (7474 advisories, all `openSUSE:15.6`, no duplicate ids). This advances EPIC #860 D1.4 (openSUSE Leap; SLE, Amazon, and Rocky remain).
- **Owned OVAL advisory ingestion now covers AlmaLinux, generalizing the rpm-family OVAL path.** The Oracle Linux rpm-OVAL support is refactored into a distro-parametric path (`rpmOvalDistros`) that now also ingests AlmaLinux ALSA OVAL (`org.almalinux.al*`), keyed `AlmaLinux:<major>`, the exact key the scan side already derives for an `almalinux` rpm component. AlmaLinux leaves the affected `<platform>` empty and names the release only in the advisory's `affected_cpe_list` (`cpe:/a:almalinux:almalinux:9`), so the release majors a definition covers are read from the CPE; everything else is shared with Oracle: each package is keyed by its own version's `.elN` dist tag (so a package is never emitted under a release its version does not belong to), affected packages are unioned per CVE so the store's upsert-by-id cannot drop a release, only a `less than` state is an actionable boundary, and modular definitions are skipped by the module criterion and the `.module` build tag. Validated against a real trimmed ALSA fixture and, out of band, against the full AlmaLinux 9 feed (4108 advisories, all `AlmaLinux:9`, no duplicate ids, no modular leaks, every package keyed to its own dist tag). This advances EPIC #860 D1.4 (AlmaLinux; SUSE, Amazon, and Rocky remain).
- **Owned OVAL advisory ingestion now covers Oracle Linux, adding the first rpm-family OVAL feed.** The OVAL parser, previously deb-family only, now also ingests Oracle Linux ELSA OVAL (`com.oracle.elsa`). Because an Oracle OVAL file mixes releases (OL7/8/9), can list several platforms on one definition, and one patch definition fixes several CVEs, each fixed package is keyed to the `Oracle Linux:<major>` its OWN rpm dist tag names (`.elN` / `.olN`), constrained to the definition's platforms, so a package can never be emitted under a release its version does not belong to (a false match); and the affected packages are unioned per CVE across definitions into ONE advisory, so the advisory store's upsert-by-id cannot drop a release. The `[0, fixed)` range is keyed the exact way the scan side keys an `ol` rpm component, so an Oracle Linux package matches offline against the vendor's own `.elN` fixed version through the owned rpm comparator. The no-false-match bar holds: modular definitions are skipped by two independent signals (a `Module <name>:<stream> is enabled` criterion, and a `.module` build tag on the fixed version), because a modular package cannot be matched soundly without the enabled module stream the scan side does not carry, so a cross-stream comparison could false-match; only a `less than` state is an actionable boundary; and an unrecognized release is a per-definition skip. Both the offline directory feed and the online OVAL provider flow through the same `ParseOVAL`, so an operator-added Oracle source needs no code. Validated against a real trimmed ELSA fixture and, out of band, against the full 2024 feed (3586 advisories across OL6/7/8/9, no modular leaks). This advances EPIC #860 D1.4 (Oracle Linux; SUSE and Amazon remain).
- **Owned OVAL advisory ingestion now covers Debian, not only Ubuntu.** The Ubuntu-only OVAL parser is generalized into a deb-family parser: one `ParseOVAL` entry point detects the distro from the document (Ubuntu tags each definition id with the release codename; Debian tags it `org.debian` and states the release in the affected `<platform>`) and reads the fixed version from whichever element the state carries (Ubuntu `<version>`, Debian `<evr>`). A Debian OVAL definition normalizes to a `Debian:<major>` `[0, fixed)` ECOSYSTEM range, the exact key the scan side already derives for a `pkg:deb/debian/...` component, so a Debian OS package matches end to end offline against the vendor's own backport-accurate fixed version rather than only the generic OSV bulk feed. The no-false-match bar holds: only a `less than` state is an actionable fixed boundary (any other operation is skipped), a file that mixes releases, mixes the Ubuntu and Debian families, or names an unrecognized distro/release is a per-file skip rather than a mis-keyed advisory, a state that ambiguously carries both a `<version>` and a divergent `<evr>` is skipped rather than guessed, the `less than 0:0` missing-data sentinel is dropped (a `[0, 0)` range would otherwise false-match a pre-release `0~1`), and the epoch-aware dpkg comparator orders `0:2.2-1` against an epoch-less installed version correctly. Both the offline directory feed and the online OVAL provider flow through the shared parser, so an operator-added Debian OVAL source needs no code. Validated against a real (trimmed) Debian bookworm OVAL fixture. This advances EPIC #860 D1.4 (Debian; the RPM/SUSE families remain).
- **JavaScript/TypeScript interprocedural semantic taint analysis (`SYNAPSE_JSTAINT_ENABLED`, off by default).** Building on the source-only synapse-ast facts extractor, an owned value-flow engine tracks untrusted request, `process.argv`/`process.env`, and Node http values from Express/Koa/Fastify sources through parameter binding and return flow into dangerous sinks, proposing gated CapSAST judgments (propose-only; a distinct verifier confirms). It reuses the Python engine's value-slot, container-granular (no field-sensitivity) model and its class-aware sanitizer walls. The six classes are command injection (`child_process`, CWE-78), code injection (`eval`/`Function`/`vm`, CWE-94), path traversal (`fs`/`fs.promises`, CWE-22), SSRF (`axios`/`http`/`https`/`got`/`fetch`, CWE-918), reflected XSS (`res.send`/`document.write`, CWE-79), and open redirect (`res.redirect`, CWE-601). Every sink is anchored to a resolved import, an unshadowed language global, or the response-object receiver-name convention the Python catalog already uses for `cursor.execute`, tightened for JS to the exact dotted path and a receiver that is a parameter or global (never a locally constructed `const res = {...}` object); a name shadowed by a local function, class, binding, or import (including the TS `import x = require('m')` form) drops the match. The engine emits only positive proposals and never a suppression, and the no-false-positive bar is met by DECLINING every shape that would need value-type or object-field resolution the facts do not carry: SQL `.query`/`.raw` on a runtime connection instance, the `axios({url})`/`fetch(req, opts)` object-config forms, `el.innerHTML =` assignment sinks, `setTimeout` string evaluation, and `res.render` template locals. A missed flow is a coverage gap, the safe direction. This implements EPIC #860 D5.2.
- **Container image scans now catalog the BerkeleyDB rpm database, so RHEL 8 / UBI8 / CentOS / Amazon Linux 2 images are covered, not only the RHEL 9+ sqlite backend.** The owned rpm cataloger read only the sqlite backend (`/var/lib/rpm/rpmdb.sqlite`), so an image whose package database is the older BerkeleyDB backend (`/var/lib/rpm/Packages`) yielded zero OS packages and its installed rpms went unscanned for vulnerabilities. An owned, pure-Go BerkeleyDB HASH parser (no cgo librpm, no third-party rpmdb dependency, so `CGO_ENABLED=0` still builds) now walks the hash pages, reassembles each package header from its overflow-page chain, and hands the blob to the same header decoder the sqlite path uses, in both little- and big-endian on-disk byte orders. The cataloger tries the sqlite backend first, then BerkeleyDB, so a single-backend rootfs is cataloged from whichever database it carries. The database is untrusted (a pulled image), so it is hardened exactly like the sqlite path: a regular-file guard (no symlink follow out of the rootfs), per-blob, total-byte, and package-count budgets, honored context cancellation, and a recover-wrapped parse, so a malformed database contributes nothing rather than crashing the scan or fabricating a package (a misparse would be a wrong CVE match). A malformed page, entry, or overflow chain is skipped, never guessed. Validated against a real UBI8-micro fixture (21 header blobs: 19 packages plus 2 gpg-pubkey pseudo-packages, matching the sqlite backend's output). The openSUSE/SLE ndb backend (`/var/lib/rpm/Packages.db`) is covered by a sibling owned parser (see the ndb entry below). This implements the BerkeleyDB half of EPIC #860 D7.3.
- **Misconfiguration scanning now renders and scans Kustomize overlays, catching a misconfiguration a patch introduces.** A Kustomize overlay patches base manifests, so an insecure setting can be introduced (or removed) by a patch that neither the base nor the patch file shows as a complete resource. Like Helm, a kustomization is now rendered (`kustomize build`) and its output scanned with the Kubernetes rules. Rendering runs only when opted in, sandboxed through the SCA runner on the API path (egress denied, since an overlay can pull remote bases, an SSRF vector) or a direct exec for the trusted-local CLI; with neither, the manifests are scanned raw as before. Double counting is avoided without ever suppressing a finding: only ROOT kustomizations (an overlay no other kustomization references) are rendered, and a manifest is skipped from the raw scan only when it is an explicit resource in the transitive closure of a root whose render succeeded and is not also in a failed or unattempted root's closure. So a render failure, a truncated render, a reference cycle, or a non-referenced file all fall back to the raw scan, and a base shared with a failed overlay is scanned raw (a harmless double) rather than hidden. This completes EPIC #860 D6.5 (the Bicep half shipped earlier).
- **Finding ownership adds CODEOWNERS-based routing and team triage.** Optional `SYNAPSE_OWNERSHIP_MODE=observe|enforce` enables tenant-scoped teams, memberships and exact owner/asset mappings; immutable trusted CODEOWNERS snapshots and policy versions; source-ready SAST/SCA provenance capture; durable preview, historical reroute, retry/dead-letter recovery and automatic assignment; and a team inbox with SLA filters, claim/transfer/clear/release, partial bulk results and decision evidence. Legacy assignee writes share the assignment/audit transaction and remain manually protected. Ownership changes fan out through the notification framework atomically. The feature defaults off and requires PostgreSQL plus `synapse-worker`; observe mode evaluates without applying automatic assignments. See [the ownership API guide](docs/ownership-api.md) and [operator guide](docs/guide/finding-ownership.md).



- **Owned-cataloger container image scans now attribute a vulnerability to the layer that introduced it.** Per-layer attribution (the layer diff_id, base-vs-application classification, and the layer's build command on each finding) worked only for the syft producer; an owned-producer image scan left every finding unattributed. The rootfs extractor now records which layer last wrote each materialized file (a path to layer-diff_id map, the squashed view, index-aligned to the image config's diff_ids), and the owned OS-package (dpkg/apk/rpm) and installed-language (`bincat`) catalogers record each component's on-disk evidence path, so the SCA pipeline stamps each owned component with its introducing layer before the existing layer-join runs. It reuses the same `attributeImageLayers` machinery and never overrides a component syft already attributed. Attribution is disabled cleanly (no change to extraction) when the image config's diff_ids are unavailable or their count disagrees with the layer count. OS-package attribution is at the package-DB granularity (all packages from one DB share that DB file's layer), an estimate that is honest metadata and never a suppression; per-package precision is a follow-up. This implements EPIC #860 D7.8.
- **Misconfiguration scanning now covers raw Azure Bicep source, not only compiled ARM JSON.** Competitors scan `.bicep` directly; Synapse previously covered only the transpiled ARM template. A bounded, text-only Bicep parser now reads each `resource` declaration into the same shape the ARM scanner consumes and runs the identical Azure rule set, so a Bicep storage account, network security group, Key Vault, or AKS cluster produces the same rule ids (`arm-storage-*`, `arm-nsg-*`, `arm-keyvault-*`, `arm-aks-*`, `arm-hardcoded-secret`, ...) as its compiled twin. It keeps the fail-closed discipline of the ARM scanner: a value that is not a plain literal (a parameter or variable reference, a function call, a ternary, an interpolated string) is treated as unknown and never yields an insecure-literal finding, and an unmodeled construct (a resource loop, a child resource, a module) is skipped rather than guessed, so coverage is additive and cannot introduce a false positive. The parser is bounded against malformed input (size, depth, and iteration caps) and never executes or resolves anything. Kustomize overlays are not yet covered. This implements the Bicep half of EPIC #860 D6.5.
- **`synapse-bench` now reduces detection accuracy, not only throughput.** The detection-accuracy reducer (`benchmark.EvaluateAccuracy`: precision, recall, F1, false-discovery and false-negative rates, overall and per group, schema `synapse-accuracy-input-v1`) was reachable only from the in-process golden-corpus gate. `synapse-bench -mode accuracy` now decodes an accuracy input document and emits the precision/recall report deterministically, so the owned engine's own detection rates can be measured from the command line, distinct from the AI-triage metrics. `-mode throughput` (the default) is unchanged. This completes EPIC #860 D8.2.

- **Container image scans now flag image-config and build-history hardening issues.** An owned check over the recovered image config and history reports a container that runs as root (no `USER`, or an explicit root/uid-0), a credential baked into an environment variable, and a sensitive build command (a remote script piped to a shell, or an `ADD` of a remote URL). It reads only `sbom.ImageInfo` (no filesystem walk), and a recognized credential in an env value (and in a build command) is redacted at read time so a baked-in secret never reaches persisted scan data. Findings are ungated presence facts on the same surface as the misconfig scanner. This implements EPIC #860 D7.10.
- **A minimal-upgrade remediation solver names which direct dependencies to bump to remove a transitive vulnerability.** Given a vulnerable transitive component and its fix version, `remediation.Solve` returns the smallest set of DIRECT dependencies whose upgrade removes every path from a root to the vulnerable node. Every root-to-vulnerable path passes through exactly one direct dependency, so the set of direct introducers is provably minimal: dropping any one leaves the paths through it, and upgrading all of them removes the vulnerability. It is pure and offline (it names the direct deps to upgrade, not the exact target versions, which needs registry metadata the graph does not carry). This implements the solver of EPIC #860 D3.8.
- **Python taint analysis now flags log injection.** The value-flow catalog gained a log-injection class (CWE-117): untrusted data reaching a standard-library `logging` module call (`logging.info(msg)`, `logging.log(level, msg)`) is a finding, since a newline in the message can forge or split log lines. Only the resolvable module-level calls are modeled (a bare `logger.info()` receiver is not), and it ships a positive and a sanitized-twin test. NoSQL injection and archive-extraction path traversal are deliberately NOT modeled, because a sound match needs receiver type/kind resolution the value-flow engine does not have: a bare `.find()` model would flag `str.find`/`list.find`, and a `tarfile.open`/`zipfile.ZipFile` path sink would flag `ZipFile(request.files.get('f'))` (a tainted file OBJECT, not a path) as a false CWE-22, which is the one forbidden outcome. This advances EPIC #860 D5.6.
- **Secret scanning now looks inside archives (`.jar`/`.war`/`.zip`/`.tar`/`.tar.gz`/`.gz`).** A credential shipped inside a release tarball or a jar was invisible: those extensions were skipped. The scanner now extracts archive members and runs the same detectors, allowlist, and redaction over each text member, attributing a hit to `<archive>!<member>`. Extraction is fully bounded against a decompression bomb: a per-member byte cap, a per-archive total-decompressed-bytes budget, a per-archive entry-count cap, and a nesting-depth cap (a jar inside a war), with the report marked truncated when a cap is hit. A corrupt archive or member is skipped, never a scan failure. This is the archive coverage trufflehog provides, and completes EPIC #860 D6.9 (the base64/hex decode half shipped earlier).
- **NuGet dependency edges are now recovered from `project.assets.json`, not only the opt-in lockfile.** The owned .NET parser read only `packages.lock.json`, which exists only when a project opts into `RestorePackagesWithLockFile`, so most .NET projects had a flat NuGet component list with no transitivity. `project.assets.json` (the restore graph `dotnet restore` always writes to `obj/`) is now parsed too: each target framework's resolved `<Name>/<Version>` packages become components and their `dependencies` are resolved to concrete versions in the same framework (resolution-as-filter, so an edge is emitted only when its target actually resolved there, never synthesized). Project references are skipped. A transitive NuGet CVE now reports its dependency path even without the lockfile. This completes EPIC #860 D3.7.
- **RHEL rpm packages in a scanned image are no longer flagged as an unkeyable release.** The image OS-package cataloger marked a release `DistroResolved` (keyed to an advisory ecosystem) only for the Rocky/AlmaLinux/Oracle rebuilds, so a Red Hat Enterprise Linux image (`ID=rhel`/`redhat`) emitted a false "OS packages cataloged but the release could not be keyed" warning even though the owned Red Hat CSAF feed matches it. `rhel`/`redhat` now resolve, in lockstep with the `osDistroEcosystem` bridge that maps them to `Red Hat:<major>`. CentOS, Fedora, Amazon Linux, and SUSE stay unresolved (cataloged for inventory, honestly flagged) until their feeds land, so the flag never claims a keying the matcher cannot make. This implements EPIC #860 D7.5.
- **Container image scans now catalog language manifests baked into the image filesystem.** The owned SBOM producer ran only over the OCI layout directory (packed blobs), so an application `package-lock.json`, `requirements.txt`, `go.mod`, or `pom.xml` shipped inside an image was invisible and only its installed packages (node_modules, dist-info, jars, gems, dpkg/apk) were cataloged. An owned-producer image scan now also runs the producer over the materialized rootfs and merges the components and dependency edges it finds (deduped by component identity), so the declared dependency graph in the image is scanned for vulnerabilities and licenses. This runs only under the owned producer (syft already catalogs the squashed image filesystem from the layout) and is best-effort. This implements EPIC #860 D7.1.
- **CSAF advisory documents can now be verified against the provider's OpenPGP signature, so a tampered document is rejected instead of ingested.** No advisory feed was cryptographically checked before. A CSAF (or OVAL) source configured with the provider's armored `public_openpgp_key` now fetches each document's adjacent `.asc` detached signature and verifies it before parsing; a missing, malformed, or mismatched signature fails the sync closed (a tampered or unsigned document is never trusted). Verification uses the maintained `github.com/ProtonMail/go-crypto` OpenPGP implementation. A CSAF source can also set `provider_metadata_url` to the provider's `provider-metadata.json`: Synapse then auto-discovers the ROLIE-listed advisory documents and every published signing key (CSAF trusted-provider discovery), verifying each document against the discovered keys so a document signed by any published key passes and key rotation works; a pinned `public_openpgp_key` always wins over a discovered key. Discovery is fail-closed and end-to-end https: each discovered key is bound to the fingerprint the (TLS-fetched) metadata publishes so a substituted key is rejected, the provider credential is sent only to the provider's own host, discovered key/feed/document URLs must be https, and signatures are restricted to the SHA-2 family. This implements the CSAF-authenticity verification and trusted-provider discovery of EPIC #860 D1.8 (the OSV checksum half shipped earlier).
- **A direct GitLab (gemnasium-db) advisory provider adds coverage the OSV mirror does not carry.** A new `gitlab` vulnerability source downloads the GitLab Advisory Database repository archive (one tar.gz of per-package YAML advisories) and ingests every advisory. GitLab advisories are not mirrored by OSV, so this is genuinely additional coverage. The gemnasium `affected_range` parser is fail-closed on the no-false-positive bar: it splits the `||` OR-groups and `,` AND-clauses, and if any group cannot be expressed soundly (an exclusive lower bound, an open-ended group, an unknown operator, a contradictory group) it drops the whole package rather than emitting a range that could match the wrong versions; an unmapped `package_slug` ecosystem is skipped. Download and per-entry caps and the SSRF-guarded transport match the OSV feed. This implements the GitLab half of EPIC #860 D1.10.
- **A direct GitHub Advisory Database (GHSA) provider ingests GHSA advisories with their GitHub metadata, no longer only through the lagging OSV mirror.** A new `ghsa` vulnerability source syncs the GitHub Advisory Database REST API directly, incrementally by advisory modification time, with an optional GitHub token for a higher rate limit. Each advisory keeps its GHSA id and CVE alias, severity, CVSS vector, GitHub-mapped ecosystem, and now the GitHub CWE weakness ids and reference URLs the OSV mirror drops (carried on new `advisory.Advisory.CWEs`/`References` fields, unioned across feeds by the materializer, so the stored advisory cites the weakness class and upstream links). The version-range parser is fail-closed: a range it cannot express soundly (an exclusive lower bound, an open-ended range, an unknown operator) drops that package rather than emitting a range that could match the wrong versions, and an unmapped ecosystem is skipped, so the provider never introduces a false match. This implements the GHSA half of EPIC #860 D1.10.
- **The OSV bulk download is now verified against its published checksum, so a corrupted feed is rejected instead of ingested.** The remote OSV feed streamed each `all.zip` straight into the store with no integrity check: a truncated or corrupted download would silently poison the advisory corpus. The download is now checked against the crc32c digest GCS publishes in the `x-goog-hash` response header (the digest `gsutil` verifies); a mismatch is fail-closed (the ecosystem's ingest aborts loudly rather than storing corrupt data), while a mirror that publishes no digest proceeds best-effort. This is an integrity check (it catches corruption), not authenticity; cryptographic authenticity of signed CSAF providers remains the larger part of EPIC #860 D1.8.
- **The three NVD CVSS code paths now share one parse model, so CVSS backfill and advisory sync always agree.** The compact-DB builder, the online CVSS enricher, and the `NVDProvider` each carried their own copy of the NVD metric structs and the "pick the strongest CVSS" logic, which drifted (adding CVSS v4.0 required editing all three). They now share one `BestCVSS` parser (v3.1 > v3.0 > v4.0 > v2 with a compute-from-vector fallback), proven by a shared fixture, so a future NVD-format change lands in one place and every path stays consistent (the provider also gains the v2 fallback it lacked). This advances EPIC #860 D1.10 (unified NVD code paths).
- **Ingesting the same CVE from two advisory feeds now keeps the union of affected packages instead of the last feed clobbering the other.** The CLI `sync-advisories` bulk path wrote advisories with a flat `ON CONFLICT DO UPDATE SET data=EXCLUDED.data`, so a CVE present in an OSV dump and in the NVD provider (or two dumps) kept only the last writer's affected ranges and dropped the rest, losing coverage. The bulk path is now a named source (`osv`/`csaf`/`oval`) over the observation materializer, the same provenance-tracked writer the online sync uses: each feed's advisory is recorded as one source's observation and re-materialized through `advisory.Merge`, so the stored advisory is the union of every source's affected ranges with the strongest CVSS. A re-ingest of the same feed still narrows that feed's own contribution (a retracted package takes effect) while other sources' ranges remain. This implements EPIC #860 D1.2 and is covered by a Postgres integration test asserting no range is lost.
- **CVSS v4.0 vectors are now scored, so a v4-only advisory carries a real severity band.** The scorer computed v3.x and v2 base scores but left `CVSS:4.0` vectors unscored, so a v4-only NVD or OSV advisory (a growing share) fell to `Unknown` and degraded severity banding and KEV×CVSS ranking. The owned scorer now implements the full FIRST.org CVSS v4.0 base-score algorithm (the MacroVector lookup with severity-distance interpolation, using the published lookup and max-severity tables), validated against the reference calculator across the max, no-impact, single-dimension, and threat/environmental cases. The NVD provider and compact-DB ingester read the `cvssMetricV40` group (v3.x is still preferred so an existing corpus keeps its published band, with v4.0 as the fallback), the owned OSV ingester accepts a `CVSS:4.0` vector, and the offline scan path derives a band from any stored vector version. This implements EPIC #860 D1.6 and completes the v4 part of D1.5.
- **Container image scans now run secret and misconfiguration scanning over the image filesystem.** A credential baked into an image layer, or a misconfigured Dockerfile / Kubernetes / Terraform file shipped inside an image, was invisible: the secret and misconfig scanners ran only over the scanned source layout, not the materialized rootfs. Both now also scan the image rootfs when one is present, so an embedded secret (a top container finding class) or a baked-in misconfig is caught. The image-filesystem pass is best-effort (a failure is a warning, never a scan failure), reuses the same precise detectors, allowlist, redaction, and DoS caps as the workspace scan, and runs only for an image target. This implements EPIC #860 D7.9.
- **Go taint analysis treats the Go 1.22 path parameter and header accessors as untrusted sources.** The Go source set covered form values, cookies, and `Header.Get`, but not `r.PathValue` (the Go 1.22 routing path parameter, now a common user-controlled input) or the `Referer`/`User-Agent` header accessors. All three are now sources, so a flow from a path parameter or one of those headers into an existing sink (SQL, command, path, SSRF) is detected. This extends EPIC #860 D5.6.
- **Custom Python taint rules can be loaded from a config file (Semgrep-style user rules).** A deployment can now point `SYNAPSE_TAINT_RULES_FILE` at a reviewable YAML file declaring its own Python taint sources and sinks (`python.sources` with module/name patterns; `python.sinks` with module/name, taint class, CWE, rule id, and tainted argument), which are merged additively into the built-in catalog at startup. Custom rules can only ADD detection: there are deliberately no custom sanitizers, so a rule can never suppress a built-in flow, and false positives on a custom sink are managed with the existing accepted-risk mechanisms. The loader is bounded, rejects a misspelled key or an unknown taint class rather than silently dropping rules, and caps the total rule count. This implements EPIC #860 D5.5.
- **Python taint deserialization coverage now spans the wider pickle-backed loader ecosystem.** The CWE-502 class flagged pickle/dill/cloudpickle/marshal/jsonpickle/yaml loaders but missed the data-science and stdlib loaders that are equally pickle-backed remote-code-execution sinks. It now also flags `pandas.read_pickle`, `torch.load`, `joblib.load`, `shelve.open`, and the `pickle.Unpickler` constructor. The safe alternatives stay out: `json.load`/`loads` and `numpy.load` (whose default `allow_pickle=False` is safe) are deliberately not modeled, so the additions raise recall without a false positive on a safe loader. This extends EPIC #860 D5.6.
- **Go taint analysis covers more filesystem and SSRF sinks.** The Go injection catalog flagged `os.Open`/`ReadFile`/`Create` for path traversal and `http.Get`/`Post`/`Head` (and their `Client` methods) for SSRF, but missed the mutating filesystem operations and a few request helpers competitors flag. It now also treats `os.Remove`, `os.RemoveAll`, `os.Mkdir`, `os.MkdirAll`, `os.ReadDir`, `os.Rename`, and `os.Symlink` as CWE-22 path sinks, and `http.PostForm`, `http.Client.Head`, and `http.Client.PostForm` as CWE-918 SSRF sinks. Only symbols whose dangerous argument is a path or URL are added, so the function-level match cannot false-positive on a tainted content argument: `os.WriteFile`, whose data argument is often the tainted value, is deliberately left out. This extends EPIC #860 D5.6 to the Go catalog.
- **Cadence-driven vulnerability-sync scheduler keeps the advisory corpus fresh automatically.** `Cadence` and `StaleAfter` were stored on each vulnerability source but read only by the health projection, so the corpus was only as fresh as the last manual `sync-advisories` trigger. A new leader-gated worker maintenance task now, on `SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL`, enqueues a sync for every enabled source whose last successful run is older than its `Cadence`, and reclaims runs stranded in queued/running past `SYNAPSE_VULNERABILITY_SYNC_STALE_AFTER`. The due-source query is O(sources) per tick, the enqueue is idempotent per source per hour (so a duplicate tick or a non-leader worker cannot double-enqueue), and the scheduler honors the same provider-sync rollout gate as a manual sync, doing nothing while sync is disabled. It is off by default (interval 0) and requires `SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED`. This implements EPIC #860 D1.1.
- **VEX export gains per-statement timestamps, content-addressed identity, and a CSAF 2.0 profile.** The OpenVEX export hardcoded `version: 1` with a timestamp-derived `@id` that changed on every export and carried no per-statement timing. Each OpenVEX statement now carries its own assertion timestamp (the finding's evaluation time, else the document time), and the document `@id` is content-addressed: an unchanged re-export is byte-identical (idempotent), while any change to the assertions yields a new id. A re-exporter can declare `?supersedes=<prior @id>` to chain document identities without a server-side export store. A new `GET /api/v1/engagements/{id}/export/csaf` route emits the same publishable findings as an OASIS CSAF 2.0 VEX document (the enterprise-standard companion to OpenVEX), templated from stored data with no model in the report path; both formats read one shared, sorted record set, so they assert exactly the same exploitability posture over the same advisories. This implements EPIC #860 D8.5.
- **Terraform misconfiguration checks now resolve variables, locals, and .tfvars before matching.** A misconfiguration expressed through a variable, such as `storage_encrypted = var.enc` where `enc` defaults to false, or `cidr_blocks = [var.cidr]` with `cidr = "0.0.0.0/0"` in a `.tfvars` file, was missed because the checks matched literal values only and deliberately skipped `var.`/`local.` references to avoid false positives. The scanner now collects variable defaults, `locals` literals, and `*.tfvars` assignments across the whole workspace in a first pass, then scans each `.tf` file with those references substituted, catching the cross-file case where a value lives in a separate `.tfvars`. Resolution is conservative: a variable is substituted only when every source agrees on a single literal, so a variable whose default and `.tfvars` disagree stays unresolved and no false positive is produced from a guessed value. This implements EPIC #860 D6.4.
- **Secret scanning now decodes base64 and hex values to find secrets hidden inside them.** A credential carried inside an encoded value (a Kubernetes `Secret`, whose `data` fields are base64 by design; a base64- or hex-wrapped token) was invisible to the detectors, which only saw the encoded blob. A bounded decode pass now finds each base64/hex token in a scanned file, decodes it one level, and re-runs the detectors over the decoded bytes, reporting any hit at the ENCODED token's line where a reader edits it. It is purely additive: a finding requires a real detector (with its distinctive keyword) to fire on the decoded bytes, so a hash, an id, or minified data produces nothing. The pass is capped (per-token size, tokens per file, and aggregate decoded volume) so it cannot become a decode-bomb amplifier, skips values that decode to binary, and honors an inline `synapse:allow` annotation on the encoded line. This implements EPIC #860 D6.9 (base64/hex decoding).
- **Python value-flow taint now models SSTI, XXE, LDAP injection, and XPath injection.** The owned Python taint engine covered SQL, command, path, SSRF, XSS, deserialization, and open-redirect flows but was blind to four more injection classes competitors model. It now flags server-side template injection (compiling request-controlled text through `jinja2`/`mako`/`django`/`tornado` `Template` and `Environment.from_string`, CWE-1336), XML external entity processing (the entity-resolving `lxml.etree` and stdlib `xml.*` parsers, CWE-611), LDAP injection (a tainted `search_filter` reaching `ldap`/`ldap3` search, CWE-90), and XPath injection (a tainted expression reaching `lxml` `xpath` or `ElementTree` `find`/`findall`, CWE-643). Each is a precise value-flow sink modeling only the dangerous argument (the template text, not a render variable; the filter, not the base DN; the expression, not a parameterized variable), so passing user input through the safe shape is not flagged. The LDAP filter/DN escapers (`escape_filter_chars`, `escape_dn_chars`) are class-specific sanitizers, the hardened `defusedxml` parser is deliberately not a sink, and a primitive conversion neutralizes every class. Findings remain propose-only gated CapSAST judgments carrying the CWE and rule id. This implements EPIC #860 D5.6.
- **JavaScript Tier-2 reachability now resolves a named re-export to its exact symbol.** The Tier-2 analyzer treated every re-export (`export ... from 'pkg'`) as fully opaque: it marked the package as possibly reaching ANY export, so a vulnerability in an export the module never actually re-exports could not be ruled not-reachable. A NAMED re-export republishes exactly the exports it names, so `export {template} from 'lodash'` now records a use of `template` only, letting a vulnerability in a different lodash export be provably not reached through that module. A namespace or default re-export (`export * from 'pkg'`, `export {default} from 'pkg'`) still republishes the whole module object under names the scanner cannot enumerate and stays opaque, so no not-reachable negative is ever issued for it, preserving the analyzer's core safety property (an unknown never suppresses a finding). This is a step of EPIC #860 D4.7 toward the fuller interprocedural reachable-path analysis.
- **JVM class-reachability is now an auditable reachability judgment, not just a finding tag.** The owned JVM analyzer tags each dependency with whether the application's class-reference closure reaches its classes, and that tag deprioritized a finding but lived only on the finding, never entering the propose-verify judgment ledger or the OpenVEX export. A new Tier-1.5 recorder now mints one auditable reachability judgment per JVM finding from those in-scan tags: a reachable verdict feeds the VEX export and raises the deterministic SLA/risk score, and an unreachable verdict is recorded for audit. It mints at Tier-1.5, which is never a promotable deterministic proof, so a JVM unreachable verdict can NEVER become a VEX `not_affected` suppression, correct for a coarse, reflection-blind signal that must only deprioritize and never hide a vulnerability (reflection, dependency injection, and ServiceLoader are invisible to it). A stronger prior proof (a Tier-2 call-graph result) still stands, so the JVM judgment never downgrades a real proof. It reuses the existing reserved-identity propose-verify gate with distinct JVM scan/engine actors, is opt-in with the existing `SYNAPSE_JVM_REACHABILITY_ENABLED` flag, and requires the judgment lifecycle. This implements EPIC #860 D4.4.
- **A monorepo dependency graph now forms one connected tree with a single root.** A repo whose dependencies come from several manifests, or whose direct dependencies form independent trees, projected as a disconnected forest with many top-level roots and no navigable project root. The project dependency graph now detects when the graph has more than one weakly-connected component and links every top-level dependency under one synthetic project-root node, so the graph reads as a single tree rooted at the project. A single connected graph is left exactly as before (no synthetic root), and the synthetic node is not a real component: it carries no PURL, version, license, or vulnerability, is excluded from the component summary, and the real components keep their direct/depth exactly as computed. The dashboard renders it as a distinct "Project root" with no package chrome. This implements EPIC #860 D3.9.
- **The same vulnerability under non-overlapping ids no longer double-reports across sources.** When two detection sources found one issue on a component but each carried a different id, one only `GHSA-…` and the other only its `CVE-…`, correlation could not link them (it clusters by shared advisory id), so the one vulnerability reported twice. The owned advisory store already records each advisory's cross-feed aliases; a new transitive alias resolver (`advisory.AliasGraph`) now widens each finding's alias set with the store's closure before correlation, so the GHSA-only and CVE-only findings share the CVE and merge into one. Because every alias maps to a single canonical (enforced on ingest), the closure never merges two distinct CVEs, and two CVEs that share only a boilerplate description still stay separate (the full-description fallback is unchanged). The lookup is bounded to the scan's finding ids and backed by a new GIN index on the advisories alias array (migration 0145), so it is O(matching advisories), not a corpus scan, and it is best-effort: a store without the alias capability, or an alias-edge query error, leaves correlation exactly as before. `CorrelationVersion` is bumped to 7 so a scan manifest explains the changed dedup. This implements EPIC #860 D2.5.
- **Debian/Ubuntu binary packages now match their source-package advisories.** A Debian security advisory is keyed by the SOURCE package (one `openssl` advisory covers the `libssl1.1`, `libcrypto1.1`, … binaries built from it), so the owned matcher, which looked a component up only by its own binary name, missed every such binary and under-reported OS-package CVEs on a default Debian/Ubuntu scan. The owned advisory source now also matches a deb component by its source-package name, read from Syft's `upstream=` PURL qualifier (`<source>` or `<source>@<version>`), in the same release-versioned ecosystem. A deb binary and its source share the version, so the existing dpkg range comparator applies unchanged, and a binary that also matches by its own name is de-duplicated to one finding. Only deb is mapped: an rpm's source is a source-RPM filename needing NEVRA parsing, and the owned Red Hat CSAF feed is already binary-keyed, so no rpm source-mapping is needed. This implements EPIC #860 D2.8.
- **Gradle scans now resolve the transitive dependency tree with a dependency path per finding.** The owned Gradle resolver printed a flat list of resolved runtime modules with no edges, so a transitive Gradle CVE had no dependency path and no introducing direct dependency, the same gap Maven had. The init script now also walks the resolution-result graph and prints each edge (`SYNAPSE_EDGE parent|child`, with a sentinel root for a direct dependency), and a new `ports.GradleGraphResolver` capability parses those into `sbom.Dependency` edges keyed by PURL. The SCA pipeline prefers it and folds the edges over syft's Maven subgraph, so `PathToRoot`, `IsDirect`, and `IntroducedBy` light up for Gradle: a transitive Gradle CVE now reports its path and every introducing direct dependency. The graph is rootless (direct deps are the graph roots, matching Maven and the native parsers), an edge is kept only when both endpoints are resolved components (dropping platform/BOM and project edges), and every edge is runtime scope because the resolver resolves only runtimeClasspath. The parser is fixture-tested offline; the live `gradle` run is sandbox-confined and opt-in as before, and a build that fails or emits a malformed line fails closed to no edges. This implements EPIC #860 D3.5, reusing the Maven transitive-tree edge merge.
- **Maven scans now resolve the full transitive dependency tree with per-edge scope.** The owned Maven resolver ran `mvn dependency:list`, a FLAT set with no edges, so a transitive Maven CVE (spring-core, snakeyaml, tomcat-embed-core) had no dependency path and no introducing direct dependency, the largest gap versus Snyk and Sonatype for enterprise Java. The resolver now also offers `mvn dependency:tree` through a new `ports.MavenGraphResolver` capability: its parser (pure, fixture-tested) turns the tree into `sbom.Dependency` EDGES keyed by PURL, capturing each edge's Maven scope (compile/runtime/provided; the test subtree is dropped as before), and the SCA pipeline folds those edges over syft's Maven subgraph so `PathToRoot`, `IsDirect`, and `IntroducedBy` light up for Maven: a transitive Maven CVE now reports its dependency path and every direct dependency that introduces it. The graph is rootless (the direct dependencies are the roots, matching the native lockfile parsers), so the introducers are the direct deps rather than the project node. To support this, `sbom.Dependency` gained `Scope` and `Optional` fields and a new `sbom.ReachableScopes`/`ProductionReachable` graph function that narrows scope along the graph (a component reachable from a root only through provided/test edges is not production-reachable), and vulnerability classification now deprioritizes a graph-proven non-production transitive one tier below its file-path scope, a downgrade only, and a no-op for ecosystems whose edges carry no scope. This implements EPIC #860 D3.2 and the graph-scope core of D3.3. The live `mvn` run is sandbox-confined and opt-in as before; a missing `mvn` is a best-effort no-op.
- **A transitive vulnerability now shows every direct dependency that introduces it.** The finding detail rendered a single dependency path, but a transitive package is often pulled in through several direct dependencies, and removing the vulnerability means bumping all of them. The complete set was already computed on the backend (`sbom.IntroducedBy`, carried on the vulnerability) but never reached the UI. The scan mapper now surfaces it, and the finding detail lists an "Introduced By" section naming each introducing direct dependency (with a tooltip explaining that all of them must be bumped) whenever a package has more than one, matching how Snyk shows every path. This completes EPIC #860 D3.4 end to end.
- **CSAF advisories keyed by PURL now match language-ecosystem components.** The owned CSAF parser resolved affected products only through the CPE bridge (Python, npm, Rust) and the Red Hat rpm relationship path, so a GitHub Security Advisory CSAF export, and any VEX that names npm, PyPI, Maven, Go, RubyGems, or NuGet packages by PURL, matched nothing. `ParseCSAF` now reads `product_identification_helper.purl` for language ecosystems and resolves it to the owned `(ecosystem, package, version)` key through the same logic the SBOM producer applies to a scanned component, so a CSAF-resolved advisory keys identically to the component it must match (a Maven `groupId:artifactId`, a Go module path, an `@scope/name`, a PEP 503-folded PyPI name). Because a PURL is unambiguous, this is a faithful mapping rather than the CPE bridge's best-effort one; a PURL with no concrete version or an ecosystem without a faithful owned key is skipped, fail-closed, so no advisory is ever mis-keyed. The conservative CPE allow-list is unchanged (a CPE product cannot equal a Maven or Go key, so those stay on the PURL path). This implements EPIC #860 D1.9.
- **A stale owned advisory corpus now warns instead of scanning silently.** The scan freshness policy warned on the KEV, EPSS, and Grype DB dates but never on the owned advisory store's own age, so a scan against a six-month-old synced corpus under-reported without a word, contradicting the no-silent-gap posture. The owned advisory source now reports its corpus freshness as a `<count> advisories@<date>` provenance marker (from a new store query for the newest advisory timestamp and the row count), which the freshness policy checks like any other dated DB: a corpus older than the configured freshness window emits a warning naming the store and its sync date, and the report lists it as this feed's provenance. The marker is empty when the store cannot report freshness or the corpus is empty, so no false freshness is ever claimed. This implements EPIC #860 D1.7.
- **Reachability folds into the SLA/risk urgency score.** The deterministic SLA scorer ordered findings by severity, exploitability, threat intel, exposure, criticality, and feasibility but ignored reachability, so a proven-reachable and a proven-unreachable critical landed in the same SLA window (Snyk's Priority Score and Sonatype fold reachability in). The scorer now takes a reachability input: a publishable reachable verdict raises urgency, a publishable deterministic not-reachable verdict lowers it, bounded by a new weight (default 15, outside the sum-to-100 core factors) and scaled by the proving tier (deterministic Tier-2 call-graph full, import-level Tier-1 half), recorded in the breakdown and audit trail. The authoritative verdict is read from the finding's reachability judgments during the vulnerability-intelligence SLA reassessment: a reachable verdict at any publishable tier raises urgency, and a not-reachable verdict lowers it only when it is a deterministic proof (matching the promotion gate), so a heuristic or an inconclusive scan never moves the score. The unknown default is neutral, so a finding with no verdict is scored exactly as before, and the reader fails neutral on any error. This implements EPIC #860 D4.5.
- **A labeled match-quality corpus gates the owned advisory matcher on precision and recall.** The advisory tests were per-comparator table tests, with no way to prove the matcher as a whole competes with Grype or OSV-scanner, or to catch a comparator regression that silently drops a real match or invents a false one. A new gate (`ownadvisory/matchquality_test.go` over `testdata/corpus/`) runs the whole owned matching path (ecosystem derivation, canonical naming, and every ECOSYSTEM/SEMVER comparator) against a ground-truth corpus of `component@version -> expected advisory ids` spanning npm, PyPI, Maven, Go, Debian, and Alpine, with known-negatives (a fixed or higher version, an in-gap version between two fixed ranges, a below-introduction version, a wrong release, and an unrelated package). It computes precision and recall and fails below a checked-in ratchet (currently a perfect 1.0 on both). The language-ecosystem entries carry real published CVE ranges (Log4Shell's three ranges, the lodash prototype-pollution fix, the urllib3 ReDoS range, the golang.org/x/text fix), verified against upstream advisories; the distro entries are construction-correct against the dpkg and apk comparators. A regression in any comparator, ecosystem key, or range walk now drops the metric below the ratchet and fails the build. This is the matcher-unit measurement EPIC #860 D2.6 calls for.
- **Source-only Tier-1 import reachability runs by default.** The five source-only Tier-1 reachability scanners (Python, JavaScript/TypeScript, Rust, PHP, Ruby) now default ON (`SYNAPSE_PYREACH_ENABLED`, `SYNAPSE_JSREACH_ENABLED`, `SYNAPSE_REACH_RUST`, `SYNAPSE_REACH_PHP`, `SYNAPSE_REACH_RUBY`), so a default scan turns a declared direct dependency that first-party source never imports into an OpenVEX `not_affected` with a proof, the prioritization Grype and Trivy do not do and Snyk gates behind a paid tier. This is safe by construction: each scanner fails to "unknown" on any coverage gap (a scan error, a dynamic import, an unreadable or truncated file, a transitive subject), and a not-reachable verdict never removes a finding or sets `not_affected` on its own. Its only automated effect is a bounded, independently propose-verify-confirmed one-step priority de-escalation that leaves the finding fully visible and still subject to the `--fail-on` gate, so default-on can never hide a real vulnerability. The scanners auto-skip (with a warning) when judgments are disabled, and each stays opt-out via its env flag. This completes the source-only tier of EPIC #860 D4.2.
- **Python import reachability now refuses on degraded coverage.** The owned Python import scanner (`pyimports`) previously skipped an unreadable first-party file, truncated a file at the per-file byte cap, and stopped at the file-count cap without signalling, so a real import in an unscanned region could yield a false "not imported". It now reports `CoverageDegraded`, and the Tier-1 analyzer refuses a reachability verdict when it is set, matching the `Complete()`/`Coverage` refusal the Rust, PHP, Ruby, and JavaScript scanners already perform. This removes the one path by which default-on Python reachability could have deprioritized a still-reachable dependency.
- **Discord webhook URL detector.** The owned secret scanner now flags a hardcoded Discord webhook URL (`https://discord.com/api/webhooks/<id>/<token>`, including the `ptb.`/`canary.` and `discordapp.com` host variants), matching gitleaks. The token length (60 to 110 url-safe characters) after the fixed host and numeric id makes a false positive on an ordinary URL near impossible, and it ships a positive fixture and a too-short near-miss. Severity is Medium (a webhook can post to one channel, not take over an account), matching the Slack webhook rule.
- **Four more provider secret detectors.** The owned secret scanner adds detectors for Airtable personal access tokens (`pat<14>.<64 hex>`), SonarQube tokens (`sqp_`/`squ_`/`sqa_`), Dropbox access tokens (`sl.<135>`), and Cloudinary URL credentials (`cloudinary://<key>:<secret>@<cloud>`), continuing toward gitleaks parity. Each uses the provider's real token shape, verified against the provider docs, so a false positive on ordinary code is near impossible, and each ships a positive fixture and a near-miss negative. The Dropbox rule reports the token via a capture group so the trailing boundary is not included. The catalog-parity and golden-key drift guards keep the detector set and the rule catalog in lockstep.
- **Five more provider secret detectors.** The owned secret scanner adds distinctive-prefix detectors for Flutterwave secret keys (`FLWSECK_TEST-`/`FLWSECK-`), Alibaba Cloud AccessKey IDs (`LTAI`), Adafruit IO keys (`aio_`), Sourcegraph access tokens (`sgp_`), and Replicate API tokens (`r8_`), moving the catalog from 68 toward gitleaks parity. Each uses the provider's real token shape at its documented length, so the prefix plus length make a false positive on ordinary code near impossible, and each ships a positive fixture and a near-miss negative. The catalog-parity and golden-key drift guards keep the detector set and the rule catalog in lockstep.
- **Red Hat RPM advisories match RHEL base (non-modular) container and host packages, offline.** The owned CSAF parser resolved only CPE-keyed language products and skipped every rpm binding, so a Red Hat security advisory could not match a RHEL `openssl` or `kernel` rpm and RHEL scans depended on a third-party matcher. `ParseCSAF` now walks the `product_tree.relationships[]` Red Hat uses to bind a package version (a `product_version` branch carrying the rpm PURL) to a platform (a `product_name` branch carrying the RHEL CPE), joining them into a release-versioned `Red Hat:<major>` advisory with an rpm ECOSYSTEM range: a fixed NEVR closes the range exclusively (`[0, fixed)`, the standard "fixed implies prior-affected" distro model), and a `known_affected` product with no fix bounds it inclusively at the highest observed affected build (`[0, last_affected]`, never an open `[0, ∞)` that would sweep in a later unaffected build). The major comes from the platform CPE (`cpe:/o:redhat:enterprise_linux:9::baseos`, both 2.2-URI and 2.3 forms), never a guessed release tag, and the scan side keys a RHEL rpm the same way from its `distro=rhel-9.2` qualifier, so the feed and the scan meet exactly. Epoch is normalized to an explicit `epoch:version-release` on both sides (Red Hat and Syft carry it in the PURL `epoch=` qualifier), and the version is percent-decoded, so neither an asymmetric epoch nor an encoded character can over-match a patched build into a false positive. Three narrowings keep the arch-less, stream-less `(major, package)` key sound under the no-false-positive bar: AppStream **modular** packages (release `...module+el...`) are skipped on both the feed and the scan, because a module's streams (`nodejs:16` vs `nodejs:20`) are parallel version lines a single linear range would conflate; a `(major, package)` that also appears in `known_not_affected` is dropped, because that arch- or variant-specific case cannot be bounded soundly by an arch-less key; and the minimum fixed EVR is kept across variants so a higher build is never falsely flagged. Each narrowing trades a possible miss for the guarantee of no false positive. CentOS is not mapped to Red Hat (CentOS Stream drifts ahead of RHEL); Rocky, AlmaLinux, and Oracle key to their own rebuild ecosystems. The advisories load through the existing `synapse-cli sync-advisories --csaf <dir>` path with no migration, and the owned rpm comparator matches them with no third-party engine. Stream-aware modular matching (via modularity labels) is a documented follow-up.
- **Curated symbol overlay for offline reachability beyond Go.** Only the Go vuln DB publishes affected symbols, so a non-Go or NVD/CSAF-only advisory had none and could not drive symbol-level Tier-2 reachability. A new curated overlay (`SYNAPSE_SYMBOL_OVERLAY_DIR`, a directory of `advisory-id -> [importPath.Symbol, ...]` JSON files) is merged onto matched findings by the owned advisory matcher, looked up by the advisory's id and every alias. It is a side table: it never changes which advisories match (no ranges, no matching), only enriches a matched finding's symbols, and a symbol curated for the wrong language is inert (it simply never matches that language's call graph, so it cannot cause a false reachable verdict). The loader is bounded and best-effort (a malformed or oversized file is skipped, a load error is a warning, never a scan failure). With the Go-vuln-DB symbols from the prior change, the owned offline path now supplies reachability symbols across ecosystems.
- **Tenant-scoped notification and webhook framework.** Administrators can create write-only encrypted signed-webhook, Slack incoming-webhook, and email channels; bind durable rules to vulnerability actions, scan completion, quality-gate failures, SLA deadlines, offline fleet agents, and correlated incidents; test each channel; and inspect per-destination attempt history in Settings → Alerting. `synapse-worker` performs fenced at-least-once delivery with exponential backoff, `Retry-After`, terminal classification, dead-letter state, event/delivery identifiers for webhook deduplication, and cancellation when an SLA or offline episode is no longer relevant. PostgreSQL RLS and composite foreign keys isolate every tenant-owned row.
- **The owned advisory store carries affected symbols for offline reachability.** Symbol-level (Tier-2) reachability needs the vulnerable functions an advisory marks, but the owned scan path never carried them, so only the live OSV adapter had symbols and an air-gapped scan could not drive symbol reachability. The owned OSV ingester now parses `affected[].ecosystem_specific.imports[].symbols` (the Go vuln DB's affected functions) into a new `advisory.AffectedPackage.AffectedSymbols`, qualified as `importPath.Symbol` exactly as the live adapter and the call-graph reachability engine expect, and the owned matcher carries the matched package's symbols onto each finding (correlation already merges them into `vulnerability.AffectedSymbols`). The symbols ride in the existing advisory JSON, so both the CLI `sync-advisories` corpus and the provider-sync materializer persist them with no migration. `CorrelationVersion` is bumped to 6. This closes the offline-vs-live symbol asymmetry for Go; a curated cross-ecosystem symbol overlay is the next step.
- **Four more provider secret detectors.** The owned secret scanner adds distinctive-prefix detectors for Slack app-level tokens (`xapp-`), 42/Intra client secrets (`s-s4t2ud-`/`s-s4t2af-`), Yandex API keys (`AQVN`), and Notion integration tokens (`ntn_`), continuing toward gitleaks parity (catalog now 68). Each uses the provider's real token shape, ships a positive fixture and a near-miss negative, and is kept in lockstep with the rule catalog by the catalog-parity and golden-key drift guards.
- **Git-history secret scanning.** A secret committed and later removed is gone from the working tree but still recoverable from the repository's object database, and HEAD-only scanning missed it. The owned secret scanner now also walks git history: `SYNAPSE_SECRET_HISTORY_ENABLED=true` scans every blob reachable from all refs (`git rev-list --objects --all` streamed through `git cat-file --batch`, argv-only, read-only), deduping each blob by its object id and applying the same detectors, size caps, and redaction as the working-tree scan. Each history hit is attributed to the commit that FIRST introduced it, with the author and date: a bounded `git log --all --topo-order --reverse --raw` walk maps every blob to its earliest-introducing commit (topological order, so a date-skewed child never masks its parent), and the scan runs oldest-first so a secret is credited to where it entered, not a later commit that merely carried it. Attribution is best-effort (a blob it cannot resolve simply carries none, never a fabricated commit). It is off by default (heavier, and it reports credentials no longer in the tree), best-effort (a non-git workspace or a git failure is a warning, never a scan failure), and reaches both the server pipeline (via scacompose) and the CLI. This is the history coverage gitleaks and trufflehog provide.
- **Maven versions order by Apache's `ComparableVersion` dash-nesting, not a flat token list.** The owned Maven comparator tokenized a version into a flat list, so it treated `-` and `.` identically and mis-ordered the equal-core tie-breaks Apache Maven distinguishes by starting a NESTED sub-list on `-` (and on a digit<->letter transition): for example `1-1 < 1.1`, `1a1 == 1-alpha-1`, `1-0 == 1`, and (MNG-6964) `1-0.1 > 1`. `compareMaven` is now a port of `ComparableVersion` (nested item tree, the qualifier ladder with its aliases, trailing-null normalization, and whole-list null comparison), tracking long-stable Maven 3.x. It does not implement two niche later refinements (a `.` before a non-numeric qualifier stays flat rather than nesting; Maven 4's CombinationItem) because they only reorder exotic forms absent from real advisory ranges. The existing qualifier-ladder vectors are unchanged (no regression) and the nesting vectors are covered.
- **Distinct CVEs no longer collapse on a shared description prefix.** When two findings on the same component@version share no advisory id, correlation falls back to matching their descriptions. That fallback compared only the first 80 characters, so two different advisories with the same boilerplate lead-in merged into one vulnerability, hiding a real finding. The fallback now requires the FULL normalized description to match (lowercased, whitespace-collapsed, not truncated), so only genuinely identical descriptions merge; findings that share an advisory id still merge as before. `CorrelationVersion` is bumped to 5 so a scan manifest explains the changed dedup.
- **Source-only Python taint runs in the default scan.** Synapse's interprocedural Python value-flow taint (the synapse-ast sidecar, tree-sitter, no compile or execute of the target) was wired only in synapse-api and gated off, so a default scan competed on regex plus a heuristic while Semgrep and CodeQL run dataflow by default. The wiring now lives in `scacompose.ConfigureJudgmentScanners`, shared by synapse-api and synapse-worker, so a worker-run queued scan gets the same analysis instead of a regex-only pass; and `SYNAPSE_PYTAINT_ENABLED` now defaults to `true`. Default-on is safe: the analyzer is source-only (it parses the target, never builds or runs it), degrades to a clean no-op when the synapse-ast sidecar is not installed, and mints only propose-only CapSAST judgments that a distinct verifier gates. It still requires the judgment lifecycle (`SYNAPSE_JUDGMENTS_ENABLED`, on by default); with judgments off it attaches nothing. Set `SYNAPSE_PYTAINT_ENABLED=false` to opt out.
- **Six more provider secret detectors.** The owned secret scanner adds distinctive-prefix detectors for Prefect Cloud API keys (`pnu_`/`pnb_`), Contentful personal access tokens (`CFPAT-`), Shippo API tokens (`shippo_live_`/`shippo_test_`), 1Password service account tokens (`ops_eyJ`, Critical), GitLab runner registration tokens (`GR1348941`), and EasyPost API tokens (`EZAK`/`EZTK`), moving the catalog from 58 toward gitleaks parity. Each uses the real provider format at its documented length, so the prefix plus length make a false positive on ordinary code near impossible, and each ships a positive fixture and a near-miss negative. The catalog-parity and golden-key drift guards keep the detector set and the rule catalog in lockstep.
- **Go Tier-2 reachability runs on the owned call-graph builder by default.** The deterministic Go reachability proof depended on the third-party `govulncheck` to build the call graph. It now defaults to Synapse's own go/ssa builder (run through the sandboxed `synapse-callgraph` binary, the same owned analysis that already backs taint), selectable with `SYNAPSE_REACHABILITY_BUILDER` (`owned` default, or `govulncheck`). Both builders emit the same normalized `importPath.Symbol` call graph, so `reachability.Service` consumes either unchanged; the owned CHA graph over-approximates the call set, which is sound for reachability because it never reports a genuinely-reachable symbol as not-reachable (it can only be less precise, never a false suppression). Combined with the OSV-sourced affected symbols, Go reachability now stands without a third-party engine on the default scan. An integration test proves `reachability.Service` over the owned builder marks a called symbol reachable with a proof path and an uncalled one not-reachable.
- **Six more provider secret detectors.** The owned secret scanner gains distinctive-prefix detectors for Atlassian (Jira/Confluence) API tokens (`ATATT3xFfGF0`), OpenShift / Kubernetes ServiceAccount OAuth tokens (`sha256~`), Duffel API tokens (`duffel_test_`/`duffel_live_`), Frame.io developer tokens (`fio-u-`), Defined Networking nebula API keys (`dnkey-`), and Typeform personal access tokens (`tfp_`), moving the catalog from 52 toward gitleaks parity. Each has a long, unique prefix so false-positive risk is near zero, and each ships a positive fixture plus a near-miss negative (the prefix with a too-short body). The catalog-parity and golden-key drift guards keep the detector set and the rule catalog in lockstep.
- **The owned uv parser emits the Python dependency graph.** `ownsbom.UV` read `uv.lock` for components only and deferred edges. It now emits `sbom.Dependency` edges from each package's resolved `dependencies = [{ name = "..." }, ...]` array (single- or multi-line), resolving every edge against the emitted components (resolution-as-filter): an edge to a name that is not an emitted registry component (a local/editable/git source), or to a name that resolves ambiguously to more than one version in a universal lock, is dropped so a wrong edge is never invented. A dependency entry's `name` is uv's always-first field, read as the first quoted string of the inline table, so a `marker` or `extra` on the same entry is ignored. uv projects now get transitivity and introducing-path data (`sbom.PathToRoot`, `sbom.IntroducedBy`) like npm, yarn, pnpm, poetry, and NuGet. `Pipfile.lock`, which records resolved versions but no per-package dependency lists, still emits no edges (never synthesized).
- **Owned image cataloging finds installed Java, Node.js, and Ruby packages without a lockfile.** A production image installs language dependencies on disk with no manifest to parse, so a lockfile walk missed every jar, `node_modules` package, and installed gem in the rootfs. The owned installed-package cataloger (`bincat`, already reading Go binaries and Python dist-info from a materialized image rootfs) now also inventories Java archives from the embedded Maven `META-INF/maven/.../pom.properties` (a fat/shaded jar yields one component per bundled dependency), installed Node.js packages from `node_modules/<pkg>/package.json` (scope preserved, so a scoped package keys as `pkg:npm/%40scope/name`), and installed Ruby gems from the serialized `specifications/*.gemspec`. Each emits a component keyed exactly as the owned advisory matcher expects (`pkg:maven`/`pkg:npm`/`pkg:gem`), so an existing OSV/GHSA advisory matches it with no producer change. Parsing is conservative and offline: a component is emitted only when the name and a concrete version parse cleanly (a jar with no `pom.properties` is skipped rather than guessed from a network SHA1 lookup), the zip walk is entry- and byte-capped against a decompression bomb, and the rootfs walk stays symlink-safe. This is the installed-layer coverage Trivy and Syft recover from image layers.
- **Assessment Cycle historical backfill.** The previously shipped tenant-owned
  Cycle schema is now backed by its domain, persistence, and a resumable operator
  command that creates deterministic singleton Cycles for eligible historical
  Assessments. Durable leases, checkpoints, per-item outcomes, dry-run support,
  and atomic audit publication make reruns safe; hidden Project/host contexts are
  excluded and PostgreSQL RLS remains enforced.
- **Immutable uploaded-source lifecycle for Assessment Re-tests.** Both Re-test entry points can reuse
  the selected predecessor's verified archive or attach a new revision to the child Assessment, while
  preserving original upload attribution and older history. Scan jobs and run manifests pin source
  versions for read-only provenance. Migrations `0159`/`0160` retain tenant-owned source metadata and
  immutable bindings; archive storage uses shared S3/MinIO or a persistent filesystem fallback.

- **Owned image cataloging finds installed Java, Node.js, and Ruby packages without a lockfile.** A production image installs language dependencies on disk with no manifest to parse, so a lockfile walk missed every jar, `node_modules` package, and installed gem in the rootfs. The owned installed-package cataloger (`bincat`, already reading Go binaries and Python dist-info from a materialized image rootfs) now also inventories Java archives from the embedded Maven `META-INF/maven/.../pom.properties` (a fat/shaded jar yields one component per bundled dependency), installed Node.js packages from `node_modules/<pkg>/package.json` (scope preserved, so a scoped package keys as `pkg:npm/%40scope/name`), and installed Ruby gems from the serialized `specifications/*.gemspec`. Each emits a component keyed exactly as the owned advisory matcher expects (`pkg:maven`/`pkg:npm`/`pkg:gem`), so an existing OSV/GHSA advisory matches it with no producer change. Parsing is conservative and offline: a component is emitted only when the name and a concrete version parse cleanly (a jar with no `pom.properties` is skipped rather than guessed from a network SHA1 lookup), the zip walk is entry- and byte-capped against a decompression bomb, and the rootfs walk stays symlink-safe. This is the installed-layer coverage Trivy and Syft recover from image layers.
- **Bounded automatic correlation and incident-scoped governed response.** Sealed detection batches now drain deterministic, bounded correlation state to forward progress, and incident response derives authoritative incident provenance before preparing a governed action.
- **Scan runs now support tenant-owned, sealed provenance v1.** Native execution headers can be
  sealed once with normalized producer lanes, versions, stages, canonical target identities, and
  reproducible SHA-256 manifests. Migration 0134 is expand-only for migrate-first rollouts,
  keeps legacy writers visible through a transitional tenant bridge, protects retained engagement
  history, and enables forced tenant RLS on the new child provenance tables.

- **KEV/EPSS reach the offline scan path from the owned corpus.** The advisory materializer projected only `canonical.Advisory`, so the merged CISA KEV / FIRST EPSS / public-exploit signals stayed on `advisory_canonical` and reached only host correlation; an air-gapped scan got no exploitation-priority data and fell back to the live `risk.Enricher`'s network fetch. The materializer now projects KEV, EPSS, EPSS percentile, and public-exploit onto the scan-time `advisories` projection (JSON, no migration), the owned matcher (`ownadvisory.Source`) carries KEV/EPSS onto each finding, and `Correlate` merges them across sources (any KEV promotes, the highest EPSS wins). So an offline scan over a synced corpus orders findings by KEV and EPSS with no network. The live risk enricher still runs online and only RAISES these values, so it refreshes them when reachable and never lowers a corpus value.
- **One canonical direct-vs-transitive rule.** Three inconsistent rules decided whether a dependency was "direct": two paths used `len(PathToRoot) <= 2`, which mislabels a depth-1 transitive (a dependency of a direct dependency) as direct because the native lockfile parsers emit no synthetic project-root node. A new `sbom.IsDirect(deps, componentIDs, target)` (target is in the graph and no real COMPONENT depends on it) is now the single rule used by the vulnerability DTO (`attachDependencyPaths`), the component dependency evidence, and the MCP reachability facts; it agrees with the project dependency graph's existing depth-0 definition. Being component-aware, it is correct for both graph shapes the scanner produces: a native lockfile graph with no synthetic root (a direct dependency is a graph root) and an imported CycloneDX graph carrying a project-root node (a direct dependency's only dependent is that non-component root). Unlike a bare `len(PathToRoot)==1` it also treats a cycle-only node as not-direct. A depth-1 transitive is no longer flagged as a direct dependency.
- **Vulnerabilities list every introducing direct dependency, not one path.** `sbom.PathToRoot` returns a single chain from a top-level dependency down to a component, but a transitive package is often pulled in through several direct dependencies, and fixing it means bumping all of them. A new `sbom.IntroducedBy(deps, target)` returns the COMPLETE set of direct (top-level) dependencies through which a target is reachable (every root with a path down to it, cycle-safe, sorted). It is populated on `vulnerability.Vulnerability.Introducers`, surfaced on the MCP reachability facts (`introducers`), and typed on the web `Vulnerability` (`introducers?`). A diamond where a package is reachable via two direct deps now reports both, matching how Snyk shows every path.
- **The owned NuGet parser emits the dependency graph.** `ownsbom.NuGet` read `packages.lock.json` for components only; it now also emits `sbom.Dependency` edges from each package's `dependencies` map. Each dependency name is a version range in the lockfile, so it is resolved to the concrete version restored under the SAME target framework (never the range), dropping a `Project` reference or an unresolved dependency (resolution-as-filter). A package resolved under several frameworks merges its edges by source package, deduped and deterministic. `.NET` projects now get transitivity and introducing-path data (`sbom.PathToRoot`) like npm, yarn, and pnpm.
- **The owned pnpm parser emits the dependency graph.** `ownsbom.Pnpm` previously read `pnpm-lock.yaml` for components only and dropped the resolved dependency graph the lockfile carries. It now emits `sbom.Dependency` edges from each package's `dependencies:`/`optionalDependencies:` sub-maps, which live in the `packages:` block (lockfile v5/v6) or the `snapshots:` block (v9), resolving every edge against the emitted-component index (resolution-as-filter, so an edge to a range, `link:`/`file:` path, or `npm:` alias that is not an emitted component is dropped) and stripping the `(peers)` suffix from both keys and dependency values. Edges are package-to-package, matching the npm parser; a direct (top-level) dependency is one nothing else depends on (`sbom.PathToRoot`), so transitivity and the introducing-path light up for pnpm projects as they already do for npm and yarn.
- **VEX consume accepts CSAF 2.0, not only OpenVEX.** The VEX apply endpoint and the in-repo `.synapse.vex.json` loader previously parsed OpenVEX only. `vex.ParseAny` now auto-detects the format (CSAF by `document.csaf_version`, OpenVEX otherwise) and `vex.ParseCSAF` maps a CSAF `vulnerabilities[].product_status` document onto the same `Document`/`Statement` shape, so the existing suppress/match core (`MatchesFinding`, `Suppresses`) and the audit-recorded apply flow are reused unchanged. Product ids resolve through the `product_tree` (full product names, nested branches, and `default_component_of` relationships to the underlying component), preferring the PURL helper; a `known_not_affected` product carries its OpenVEX justification, read from the CSAF `flags[].label` (the five labels are identical strings across the two formats). A supplier can now ship either format and have Synapse suppress the matching finding. As part of this, the shared VEX finding matcher (used by the OpenVEX path too) is now npm-scope aware: a statement about a scoped package (`pkg:npm/%40scope/name`) matches its own `@scope/name` finding instead of collapsing to the bare leaf and wrongly suppressing a different unscoped package of the same name.
- **Three more provider secret detectors.** The owned secret scanner gains distinctive-prefix detectors for Sentry auth tokens (`sntrys_`), ReadMe (`rdme_`), and Figma (`figd_`), continuing the move toward gitleaks parity. Each has a long, unique prefix and a genuinely variable-length body, so a lower-bound length is correct rather than a guessed fixed length (fixed-length API keys with short prefixes were deliberately left out to avoid a mis-sized regex that would over- or under-match). Each ships a positive fixture and a near-miss negative; the catalog-parity and golden-key drift guards keep the ruleset and catalog in lockstep.
- **Explicit-version advisory matching is ecosystem-aware.** An OSV `affected[].versions` enumeration previously matched only by exact string (after trimming a leading `v`), so a PyPI advisory listing `1.0` missed a `1.0.0` component even though PEP 440 treats them as equal. `advisory.AffectedVersionList` now also compares with the ecosystem's owned comparator (PEP 440 trailing zeros, Maven qualifier folding, and the other owned schemes), recovering recall on the most authoritative signal an advisory carries. An ecosystem with no owned comparator still matches exactly (fail-closed, no guessed order).
- **Inline secret-suppression annotation.** A line carrying a `synapse:allow` comment (or `gitleaks:allow`, for drop-in migration) no longer reports the secret on that line, matching gitleaks' `gitleaks:allow`. The annotation is read from the pre-comment-mask line, so a trailing `# synapse:allow` is honored even though comment bodies are blanked before matching.
- **Five more provider secret detectors.** The owned secret scanner gains distinctive-prefix detectors for Docker Hub PATs (`dckr_pat_`), Stripe restricted keys (`rk_live`/`rk_test`), GitLab pipeline trigger tokens (`glptt-`), Pulumi access tokens (`pul-`), and Clojars deploy tokens (`CLOJARS_`), moving the catalog from 44 toward gitleaks parity. Each has a unique prefix, so false-positive risk is near zero, and each ships a positive fixture plus a negative one (an allow-listed placeholder for the base64/alnum tokens, a wrong-shape near-miss for the fixed hex/length tokens); the catalog-parity and golden-key drift guards keep the detector set and the rule catalog in lockstep.
- **Container rootfs materialization handles zstd layers.** OCI images increasingly ship zstd-compressed layers (Wolfi/Chainguard and newer builders); the rootfs extractor detected the zstd magic and rejected the image, so nothing downstream could scan it. It now decompresses zstd layers (via the already-vendored `klauspost/compress`) as well as gzip and raw tar, mixed in any order, with the same decompressed-output byte/entry caps bounding a compression bomb for either codec. Detection is by magic bytes, so a mislabeled layer mediaType is tolerated.
- **Offline severity banding for label-only advisories.** A GHSA/OSV advisory that carries only a curated `database_specific.severity` label (no CVSS vector) landed at severity Unknown on the owned offline path, while the live OSV adapter already read the label. `ownadvisory.ParseOSV` now reads the label into a new `advisory.Advisory.Severity` band (via a shared `shared.SeverityFromLabel`, which the live OSV adapter now also uses), the matcher prefers a score-derived band and falls back to the label (a curated label overrides, matching the live adapter), and `Merge` carries the most-severe band through materialization. Offline and live now agree on the band for a shared advisory.
- **The owned scan matches NVD-only CVEs via CPE on the default scan.** The primary scan path (`ownadvisory.Source`) matched only by package key (OSV ecosystems), so an NVD-only CVE on a system/OS library with no OSV package block was invisible on a default scan, the single largest recall gap versus Grype's NVD matcher. `Source.Scan` now also matches every component that carries a CPE against the NVD/CSAF applicability index (`ByCPE`), sharing one comparator (`advisory.CPEMatches`, lifted out of the reconciliation path so both use it) and deduplicating a package + CPE hit on the same advisory. Withdrawn advisories are skipped here too.
- **Withdrawn advisories no longer produce false positives.** A retracted upstream advisory (OSV `withdrawn`, NVD `REJECTED`) is a guaranteed false positive. `advisory.Advisory` now carries a `Withdrawn` flag: `ownadvisory.ParseOSV` sets it from the OSV `withdrawn` timestamp, the materializer projects it from the canonical status (`withdrawn`/`rejected`), and the owned matcher (`ownadvisory.Source.Scan`) skips any withdrawn advisory, so it never becomes a finding on either the CLI ingest or the provider-sync path. A golden-corpus case asserts a withdrawn advisory whose range covers the component still yields no match. Matches how OSV-scanner and Grype treat withdrawn advisories.
- **CPE/NVD version ranges now match real NVD version forms (recall fix).** The CPE reconciliation matcher (`internal/usecase/vulnerabilitycorrelation`) rejected any bound or component version that was not strict SemVer, so 4-part (`9.0.62.1`), qualifier-bearing (`3.0.0-M4`, `1.2.3.RELEASE`), and date-like NVD versions made the whole range non-evaluable and the CVE was missed. A new pure fuzzy comparator (`advisory.CompareFuzzy` / `advisory.OrderableFuzzy`) orders by numeric segments first with a lexical qualifier tail and fails closed only on input with no leading numeric component, so those ranges now evaluate. This is a direct recall gain on CPE/NVD-only advisories, where Grype and Trivy already match.
- **The owned scanner's detection accuracy is now measured and gated.** Adds a pure precision/recall/F1/false-positive-rate/false-negative-rate reducer (`internal/usecase/benchmark/accuracy.go`) and a golden detection corpus (`internal/usecase/sca/testdata/detection-golden-v1/`) that runs Synapse's own `advisory-store` engine (`ownadvisory.Source`) over a pinned advisory snapshot and fails CI when precision or recall on any ecosystem drops below a checked-in ratchet (`detection-accuracy-debt.json`, floors only rise). The initial corpus spans npm, PyPI, Go, Maven, RubyGems, crates.io, Debian, and Alpine with patched-version and version-boundary negatives, and the owned engine holds precision 1.0 / recall 1.0 on it. This makes the claim that the owned engine stands on its own regression-proof and offline, with no third-party scanner in the loop.
- **The synapse-cli scanner reaches the first-party engine too.** The CLI (the dogfood/CI scanner) previously hard-wired syft and offered only Grype/OSV, silently ignoring `SYNAPSE_SBOM_PRODUCER=ownsbom` and having no owned-advisory option. It now selects the SBOM producer from config (syft or Synapse's own `ownsbom` parsers, unknown values rejected) and offers the owned `advisory-store` as a detection source when a Postgres corpus is configured, resolved through the same `scacompose.ResolveDetectionSources` the server uses. A repo scan can now run fully first-party from the CLI (`SYNAPSE_SBOM_PRODUCER=ownsbom` with `SYNAPSE_DETECTION_SOURCES=advisory-store` over a synced corpus), no Anchore binaries.
- **Config-driven vulnerability detection sources (drop the Grype lock-in without adding a vendor).** The scan-time matchers are now selected and ordered by `SYNAPSE_DETECTION_SOURCES` (a comma list of `grype`, `osv`, `advisory-store` — Synapse's own advisory corpus), resolved through one shared registry used by the API, worker, and CLI (the CLI previously had a separate hard-wired list). Empty preserves the legacy default; when set it is authoritative, so an operator can drop Anchore's Grype entirely (e.g. `osv,advisory-store`) and run on Synapse's owned advisory store plus live OSV for an Anchore-free posture. Unknown names fail closed at startup. Detection is no longer fail-hard: a source that errors (a transient OSV.dev outage, an advisory-store read blip) is skipped with a `SourceWarning` and the remaining sources still run, matching how Grype already degrades; `SYNAPSE_STRICT_SOURCES=true` restores fail-closed. The live OSV source is also hardened: transient 429/5xx and network errors are retried with bounded exponential backoff (honoring `Retry-After`), and the per-advisory detail fetch runs bounded-concurrently so latency no longer scales linearly with the vulnerability count. New vars are documented in `docs/guide/configuration.md`.
- **DAST, detection provenance, occurrence risk, and batch auto-verify reach the dashboard.** Four more engagement routes that were wired non-nil had no UI. A new **DAST** tab under Offensive runs the authenticated scanner as a governed workflow (propose with an egress preview, approve under separation of duties, then run and read the proofs) and proposes, approves, and runs a per-judgment runtime-verification probe. A new **Provenance** tab under Runtime shows each sealed detection's hash-chained lifecycle (`GET /engagements/{id}/detection-provenance` and per-detection transitions). The Vuln Posture occurrences are now expandable into their event log, current risk assessment, and risk history (`/vulnerability/occurrences/{oid}/events`, `/risk`, `/risk/history`). The review queue gains a batch **Auto-verify all** action (`POST /judgments/auto-verify`) that runs the verifier model over every proposed judgment it can. Write actions are role-gated client-side (operate to propose and run, review to approve and auto-verify) and re-enforced server-side.
- **The technical asset relationship graph reaches the dashboard.** The asset-edge routes (`GET`/`POST /assets/edges`) had no UI. A new **Asset Graph** page under Fleet renders the technical asset relationships (host runs workload, workload depends on image, exposure reaches workload) with the source observation on each edge and observed-vs-inferred drawn as solid-vs-dashed. An operator can add an edge from an observation. `POST /assets/edges` now answers `204` instead of a bodyless `201`, so a JSON client no longer fails parsing an empty response.
- **Fleet agent management and per-host capability surfaces reach the dashboard.** Several fleet routes were wired non-nil in `cmd/synapse-api` but had no UI. A new **Agents** page (`/fleet/agents`) mints single-use enrolment tokens, revokes agents, lists and revokes their signing keys, and drives the staged agent binary rollout per channel (read the plan, set target and canary groups, promote, pause, resume). The host detail view gains two tabs: **Capabilities** declares and reconciles the desired capabilities for a host (`GET`/`PUT`/`DELETE /fleet/assets/{id}/desired-capabilities`, reconciled against the observed gaps), and **Processes** lists the running-process projection that feeds the behavior baseline and resets that baseline (`GET /fleet/assets/{id}/processes`, `POST /fleet/assets/{id}/behavior-baseline/rebaseline`). Write actions are gated to the operator and administrator roles client-side and re-enforced server-side.


- **Provider-neutral external CI/CD integrations.** Adds tenant-isolated, write-only encrypted Jenkins
  credentials; bounded SSRF-resistant test, discovery, and polling operations; Project bindings and
  exact-commit correlation; durable scheduled work; normalized run history; and an operator-controlled,
  default-off exception for approved private Jenkins origins.
- **Container CVEs can be traced to the Kubernetes workload that runs them.** A container vulnerability is found on an image digest, but operators need to know which workload it came from. A new **Workloads** view under Runtime Security (`GET /api/v1/fleet/workloads`) lists every Kubernetes workload mapped to the image digests it runs, from the cluster-inventory asset graph (`workload depends_on image`), grouped by namespace with the controller kind (Deployment / StatefulSet / DaemonSet). An image shared by several workloads is flagged on each, so a CVE on that digest is attributed to every deployment or statefulset that runs it. Empty until a cluster agent ingests a snapshot.

- **Per-branch Code Quality analysis.** A Project's analysis history is now keyed by branch, not just
  labelled with one. `GET /projects/{key}/analyses` and `GET /projects/{key}/overview` accept an
  optional `branch` query parameter that restricts history and the overview to one branch (omitted =
  latest across all branches, the prior behavior). The New-Code baseline for a recorded analysis is
  the previous analysis on the same branch, so a feature branch diffs against its own history rather
  than whichever branch scanned last. A new `GET /projects/{key}/branches` route lists the distinct
  branches a Project has analyses on. Migration `0136` adds and backfills the `branch` column on
  `project_analyses` with a branch-scoped history index.

- **Dashboard, attack-path, and metric-strip UI polish.** The Security Operations metric strip now spreads evenly across the width and moves each figure's definition into an info tooltip instead of a second line of small print, which also removes the stray "fleet capability checks" line under Coverage gaps. The attack-path view is reworked into a cleaner exposure-to-finding flow with colored node rails, canonical severity badges, relationship-labelled edges, and the "why uncertain" reasons behind a tooltip. `listHosts` degrades to an empty list instead of throwing when the endpoint answers a non-array shape.

- **Cloud posture, write-up drafts, coverage windows, and host retro-hunt reach the dashboard.** Four more routes were wired non-nil in `cmd/synapse-api` but had no UI. New surfaces consume them: a **Cloud Posture** tab runs a bounded read-only CSPM scan (`POST`/`GET /engagements/{id}/cspm/runs`); a **Write-up Drafts** tab lists AI-proposed finding write-ups with reviewer accept/edit/reject under separation of duties (`/engagements/{id}/writeup-drafts`); a **Coverage Windows** page shows the immutable per-asset telemetry coverage revisions with per-class sensor state (`GET /fleet/coverage-windows`); and a host **Timeline** tab re-hunts a window of the host timeline around a pivot (`POST /fleet/assets/{id}/retro-hunt`).

- **Tenant telemetry-privacy governance in the dashboard.** The fleet source-privacy policy routes
  (`GET /fleet/privacy-policies/active`, `GET/POST /fleet/privacy-policies`, `POST
  /fleet/privacy-policies/activate`) had no UI. A new **Telemetry Privacy** settings page shows the
  active policy as a field-by-field disposition matrix (allow/redact/hash/drop, with limits and the
  content digest), admits a new policy from a form (with an "admit and activate" shortcut), and rolls
  a policy out from the admission history behind a confirm. The hash salt never crosses this human plane.


- **Per-engagement tool credentials in the dashboard.** The vault-sealed credential routes
  (`GET/POST/DELETE /engagements/{id}/credentials`) had no UI. A new **Credentials** tab (under
  Governance) lists the stored placeholders with their timestamps, adds one through a collapsible form
  (the secret is write-only, sealed in the vault, and never shown again), and deletes one behind an
  inline confirm. Referenced from tool config as `{{secret:NAME}}` and resolved server-side only at
  tool-execution time.


- **Runtime detections feed the behavior baseline (#822).** The statistical baseline behind a host's
  Behavior risk factor only ever saw its process snapshot, so the network, privilege and file features
  stayed at zero and anomaly scoring never ran over runtime telemetry. The baseline now folds the host's
  per-class detection rate (network / privilege / file) from the sealed detection ledger over a recent
  window into the observation, alongside the process features. A new `ClassCountsByAsset` read on the
  detection store backs it (memory and Postgres, no schema change). The detection source is optional and
  best-effort: a store error or a deployment without the ledger leaves those features at zero.


- **Sequence detection rules (#822).** The detection engine matched single events and, since the rate
  window, bursts; it now also matches an ordered *sequence* of events of one class within a span, grouped
  per host. A new `Sequence` rule type (mutually exclusive with a rate `Window`) carries the ordered step
  matchers; the per-class evaluator tracks each group's partial match under the same `MaxWindowGroups`
  memory bound, allocates a group only on a first-step match, re-anchors on a repeated first step so a
  restaged tool is not missed, and fires once with the ordered evidence. The shipped catalogue gains
  `det.tool_staging_sequence`: a downloader (curl/wget/tftp/ftp) followed by a remote-shell tool
  (nc/ncat/socat) on one host within two minutes, which neither process alone reveals.


- **Attack paths, SLA policy, offensive policy, and alerting reach the dashboard.** Four capabilities
  were wired non-nil in `cmd/synapse-api` but had no UI, so operators could not reach them. A new
  **Attack paths** tab under Vulnerability Intelligence renders the exposure-to-finding graph
  (`GET /attack-paths`) as an evidence-carrying chain per path with a confident/inferred verdict and the
  reasons a path is uncertain. Three new Settings tabs cover the rest: **SLA policy** reads the active
  scoring policy and lets an admin activate a new version (`GET`/`POST /sla/policies`) through an editor
  that mirrors the server rules; **Offensive policy** renders the read-only technique register
  (`GET /redteam/policy`) with risk class, blast radius, approval, and legal review; **Alerting** runs the
  sink self-test (`POST /alerts/test`) and shows the per-count outcome, including the no-acknowledgement
  (502) case.


- **Chained exploitation is reachable as a governed rehearsal.** The exploitation state machine (per-step
  admission through the offensive policy, sealed per-step evidence, a distinct verifier, cleanup
  obligations) and its kill-switch registry existed and were tested, but nothing constructed a chain outside
  tests, so the kill switch guarded an empty registry and the capability was unreachable. `POST
  /api/v1/engagements/{id}/exploitation/rehearsals` (operate-gated) now rehearses an operator-declared chain
  through the SAME governance the rest of the offensive pillar uses, registering the running chain with the
  kill switch so `POST /api/v1/redteam/halt` can stop it mid-run. The rehearsal executes with a no-host
  simulation executor and a distinct system verifier, so it proves a chain is policy-admissible and its
  chain of custody is sound without touching a host. It is a simulation, not a claim of real compromise; a
  real host executor and an independent verifier stay a deliberate, review-gated extension point.

- **Adversary emulation is reachable and produces purple-team coverage.** The emulation catalogue, its
  run store, the offensive governance policy, and the purple-coverage read route all existed and were
  tested, but nothing ran an emulation: no composition root constructed the producer, so the purple panel
  read an empty store. `POST /api/v1/engagements/{id}/emulation` (operate-gated) now runs the technique
  catalogue against a target asset, admitting each technique through the engagement's offensive rules of
  engagement (the same #418 governance the exploitation chains use), then computes and persists the purple
  coverage the dashboard reads. A technique the rules of engagement do not permit is recorded as not
  executed (verdict unknown), never run. Emulation executes through a no-host simulation executor, so the governed measurement is
  honest and testable without touching a host; the real host executor stays a deliberate extension point.
  This also constructs the offensive governance service for the first time, which enforces an engagement's
  risk ceiling, authorization window, and recorded approvals on every technique.

- **Engagements carry their offensive rules of engagement.** The offensive governance policy refuses
  adversary emulation and exploitation chains until an engagement declares its customer and emergency
  contacts, a risk ceiling (`low`/`medium`/`high`/`prohibited`), and that the out-of-scope list was
  reviewed. The `Engagement` aggregate now holds these fields, `PUT /api/v1/engagements/{id}/offensive-roe`
  sets them (operate-gated, tenant-scoped, audited), and every engagement response returns them under
  `offensive_roe`. Migration `0135` adds the columns backward-compatibly (defaults leave the offensive
  pillar refused until an operator fills them in) with a `risk_ceiling` CHECK. This is the foundation the
  offensive/purple pillar (emulation, purple coverage, exploitation chains) needs to become reachable.


- **Governed DAST verification runs execute on the worker (#823).** An approved DAST probe used to run on
  the API request thread. With the Postgres job queue it now runs as a durable, lease-executed job: the
  run route (`POST /engagements/{id}/judgments/{jid}/runtime-verification/proposals/{aid}/run`) enqueues
  it and answers `202` with a queued run, `synapse-worker` executes the SAME approval-gated, sandboxed,
  evidence-sealing probe (so the single-use consume and the evidence seal still happen exactly once), and
  `GET /engagements/{id}/dast/runs/{rid}` polls the run to a terminal state. The run record is secret-free
  (verdict class, observed HTTP status, sealed-evidence id). Without the queue (in-memory dev) the probe
  stays synchronous. Backed by a new `dast_runs` table with tenant RLS. A redelivered job never re-runs a
  probe that may already have consumed its single-use approval: the outcome is written with a
  compare-and-set that only fires from `running`, so a late delivery cannot overwrite a recorded success,
  and an interrupted run terminalizes `interrupted` instead. A worker that has no live scoped-egress
  broker still claims the job and fails the run `egress_unavailable` rather than leave it orphaned at
  `queued`, so an enqueued run is always visible to the poller.


- **Per-engagement vulnerability posture in the dashboard.** The reconciled advisory occurrences and the
  governed action queue for an engagement (`GET /engagements/{id}/vulnerability/occurrences` and
  `.../vulnerability/actions`, with `.../actions/{aid}/acknowledge` and `/resolve`) had no UI. A new
  **Vuln Posture** tab (under Findings) lists the action queue with in-place acknowledge/resolve and the
  reconciled occurrences with fix version and reachability, surfaced where the operator works the engagement.

- **Reconciliation run results in the dashboard.** A tenant could start a vulnerability reconciliation
  but could not see its outcome. Starting a full reconciliation now opens a run panel that polls the run
  to completion and shows its counts (processed/added/updated/unchanged/unmatchable/retired) and its
  per-item diffs, filterable by class (missing/changed/stale/in-sync) with cursor paging.

- **Per-asset risk stories in the dashboard.** The server assembles one correlated risk narrative per
  asset (`GET /engagements/{id}/risk-stories`), joining identity, exposure, findings, attack paths and
  detections into a single ranked score, but no UI consumed it. A new **Risk Stories** tab (under
  Findings) shows one card per asset ranked by risk, with each finding's corroboration (reachable, on an
  attack path, seen under attack) that raised it.

- **Purple-team detection coverage in the dashboard.** The server computes, for each executed attack
  technique, whether its expected detection fired (`GET /engagements/{id}/purple-coverage`, and
  `?run=<id>` for a run's gap work items), but no dashboard surface consumed it. A new **Purple
  Coverage** tab (under Offensive) shows the latest emulation run's coverage percentage and its
  covered/gap/not-run/out-of-reach breakdown, a per-run coverage trend, and the detection gaps (one
  work item per executed-but-undetected technique) to close.

- **Scan-run history and run-to-run drift in the dashboard.** Every SCA scan already sealed a manifest
  of its inputs (tool and database versions, the SBOM hash, a reproducibility score) and the finding
  keys it produced, and the server exposed `GET /engagements/{id}/scan-runs` and
  `.../scan-runs/compare?a=&b=`, but no dashboard surface consumed them. A new **Scan Runs** tab (under
  Supply Chain) lists the history with each run's reproducibility score and pinned/live inputs, and
  comparing two runs shows which finding keys were added or removed, how many are unchanged, and the
  manifest deltas (grype-db, vuln-db snapshot, tool versions) that explain a legitimate change.

- **One artifact deploys to native hosts and Kubernetes via `execution.mode`.** The Helm chart gained a
  top-level `execution.mode`: `controlPlaneOnly` (default — offline scanner console that boots on any node,
  including managed EKS and `kind`), `externalNative` (production control plane on k8s, execution tier on
  native EC2 per ADR 0008), and `inClusterBroker` (execution in-cluster via an opt-in privileged
  `synapse-egress-broker` DaemonSet on capable nodes). Render guards fail closed with a clear message instead
  of shipping a chart that CrashLoopBackOffs, and the `synapse-egress-broker` binary now ships in the
  production image. Added `deploy/kind/` (a control-plane smoke: `make kind-smoke`) and `make
  helm-render-test`. Documented the three placements and the requirement that the runtime DB role be
  `NOSUPERUSER NOBYPASSRLS` (Synapse refuses to serve on a superuser role because it bypasses RLS).

- **Private repositories can be scanned through source-control connectors.** A server-initiated scan
  could only clone a public repository: the acquirer blanked every git credential. A tenant can now
  configure a source-control connector (a git host, a username, and a personal access token) at
  `GET/POST /api/v1/connectors` and `DELETE /api/v1/connectors/{id}` (administer permission; the token
  is sealed AES-256-GCM at rest and is write-only). When a Project's git source host matches a
  connector, the acquirer authenticates the clone by supplying the token through `GIT_ASKPASS`, so it
  never enters argv, the URL, the workspace `.git/config`, or a log. GitHub, GitLab, Bitbucket and a
  generic host are supported; a self-hosted host may be an IP. Manage connectors in Settings.

- **Container images can be scanned from the server and the dashboard.** Image scanning (crane pull,
  OS-package and language cataloging, layer attribution) already ran through the CLI, but the server
  route `POST /api/v1/sca/scans` rejected `kind=image` at the edge, so the dashboard's image button
  4xx'd. The edge now validates a container-image reference and forwards it to the acquirer; the
  engagement scope still gates the image server-side as a `TargetImage`.

- **A drifted behavior baseline can be re-baselined.** A behavior baseline that latched on drift (or
  was refused as poisoned) abstained from scoring forever, because the reset the domain supports had no
  route. `POST /api/v1/fleet/assets/{id}/behavior-baseline/rebaseline` now drives it through a clean
  reset (reset_pending -> learning) so it re-learns from fresh windows. PermOperate, audited.

- **The behavior baseline finally has input.** The statistical baseline that scores a host's Behavior
  risk factor never saw an observation, because the shipped agent reported host packages but never its
  processes. The VM agent now reports its running processes on the inventory-sweep cadence (read-only
  procfs: pid, comm, exe path) via the new agent-plane route `POST /api/v1/fleet/processes`; the
  control plane resolves the host asset from the authenticated agent (never the request), stores the
  running-process projection, and folds the profile into the asset's behavior baseline (#594 D). On by
  default, disable with `SYNAPSE_PROCESS_REPORT_ENABLED=false`.

- **Governed defensive response is operable.** The response subsystem (issue #425) was fully modelled
  — three reversible action kinds, an admission gate, a blast-radius check, a telemetry-verified
  post-condition — but had no route and no caller. It is now wired: `POST
  /api/v1/blueteam/engagements/{id}/response/{plan,apply}`, `POST /api/v1/blueteam/response/{id}/revert`
  and `GET /api/v1/blueteam/response` drive the full admission -> human approval -> apply -> verify ->
  revert ledger through the same gate exploitation and DAST use, and the `/api/v1/redteam/halt` kill
  switch now cancels pending response actions. A pending second-approval returns the action's id so an
  operator can find it; the reversal enforces the same blast-radius rule as apply. The default executor records every state without a host
  effect; a real host executor stays a deliberate, review-gated extension point, so the platform never
  applies a real isolation without an explicit execution-safety decision.

- **Engagement rows carry their findings and their last scan.** `GET /api/v1/engagements` now
  returns `findings_count` (open findings of every kind by severity) and `last_scan_date` with
  `last_scan_status` on every row, read in two batched queries (one GROUP BY over the rows' findings,
  one latest-job lookup) whatever the number of engagements. The console's Engagements table showed
  "not reported" and the creation time in those columns against a real server; it now shows the counts,
  "Scanned 2h ago", "Failed 1d ago", or "Not scanned".

- **Pipeline results reach the console.** `synapse-cli scan --server URL --project KEY` records the
  scan result on the server as the project's next analysis, through the same recorder a server-run
  analysis uses, so it appears in the history, moves the trend, is evaluated against the project's
  managed quality gate, and carries ratings, issues and hotspots. The analysis is marked `origin: ci`
  and shows the branch, run and actor the pipeline reported, with a link to the run. The new route is
  `POST /api/v1/projects/{key}/analyses/import`; the GitHub Action gains `server`, `project` and
  `api-token` inputs. Before this, the CLI was a self-contained gate whose result died with the
  process and the console was fed only by scans the server ran itself.

- **Fleet hosts get CVE findings.** A host agent already reported its installed OS packages with
  distro-qualified package URLs; the control plane counted them and dropped the list. It now records
  the list as the host's SBOM in a hidden per-host engagement (`engagements.host_asset_id`, migration
  0130) and runs the SCA imported-SBOM pipeline against it, so host CVEs get the same advisory
  matching, OS version comparison, KEV/EPSS ranking, dedup and reconciliation as a repository or
  image. Recording is idempotent per package set. New routes `GET /api/v1/assets/hosts`,
  `GET /api/v1/assets/{assetID}/vulnerabilities` and `GET /api/v1/assets/{assetID}/packages` (the
  recorded package list, as the scan saw it); the host inventory response reports the scan outcome;
  the console gains Fleet, Hosts with a per-host vulnerability and package view.

- **Incidents exist without a human calling an endpoint.** A detection batch that seals new detections
  now runs correlation for its engagement at once, so an incident is open as soon as the detections behind
  it are durable. The correlate route stays for on-demand runs; a correlator failure is audited and
  reported in the ingest response, never fails the ingest.

- **Operator alerting.** `SYNAPSE_ALERT_WEBHOOK_URL` (with an optional `SYNAPSE_ALERT_WEBHOOK_SECRET`
  and `SYNAPSE_ALERT_MIN_SEVERITY`) posts a signed JSON alert for every incident correlation opens, with
  bounded retries and a per-sink audit entry. `POST /api/v1/alerts/test` proves the path works. Before
  this, nothing in the repository told anyone an incident existed.

- **Detection rules can fire on a rate.** A rule may carry a window (count, span, group-by fields); the
  evaluator counts matching events per group inside the span and fires once with the burst as evidence.
  `det.suspicious_dns_beacon` is v2: 120 DNS datagrams to one destination within a minute, where v1
  fired on every DNS packet. The agent engine, retro hunts and release evidence share the evaluator.

- **The offensive policy register is loaded by the binary.** `synapse-api` parses and validates
  `policy.yaml` at startup and refuses to start on an invalid register; `GET /api/v1/redteam/policy`
  shows every technique with its risk class, approval mode, blast radius and whether it is prohibited or
  production-safe, so the console shows what the running binary enforces rather than what a document says.

- **Imported findings are visible.** Findings a pipeline sent through the SARIF route landed in a
  table no page rendered. The engagement's Findings group gains an Imported tab that lists them with
  tool, version, location and provenance.

### Changed

- **Go taint gains value-level exec-sink precision (fewer command-injection false positives).** The Go
  taint engine was function-granular: any function that both read untrusted input and called
  `os/exec.Command`/`CommandContext` was reported as CWE-78 command injection, regardless of whether the
  program name was attacker-controlled. The sandboxed `synapse-callgraph` builder now inspects, from the
  same SSA build, the program name (argv[0]) at every exec call site in each first-party function. When it
  proves that argument is a compile-time constant naming a known-fixed-safe program (an allowlist of tools
  that never execute a command or code from their arguments, e.g. `echo`, `ls`, `ping`, `curl`) AND the
  resulting `*exec.Cmd` is confined (its program is never re-pointed via a field write such as `cmd.Path =`
  and it does not escape before execution), the finding de-escalates from CWE-78 to CWE-88 argument
  injection (`taint-argument-injection`): the program is fixed and attacker-uncontrolled, so the residual
  risk is a tainted argument, not a tainted command. The classification is fail-closed: it de-escalates only
  for the vetted safe set, so any shell, interpreter (including versioned names such as `python3.11`),
  command-runner (`env`, `xargs`, `pkexec`, `flock`, `find`, …), unknown program, variable argv[0], mutated
  or escaping `*exec.Cmd`, mixed call set, unresolved function-value exec call, or an older builder that
  omits the facts keeps CWE-78. It is a precision filter, never a suppressor: the finding still fires at the
  same location with the same witness, only its class narrows. Verdicts are keyed per sink symbol and ride
  an additive, back/forward-compatible field on the existing call-graph wire protocol (unchanged for
  reachability), so no configuration changes. Implements EPIC #860 D5.4.

- **Dashboard theme fidelity.** The Code Quality measures table now labels bug, vulnerability, code-smell
  and hotspot columns with icons instead of emoji; the project-activity trend chart, the code-viewer
  syntax highlighter, the modern badge addon, and the dependency-graph minimap now draw from semantic
  theme tokens so they render correctly in both light and dark themes.

- **Console pages read as one operational surface.** The Hosts list is a dense table (host, OS,
  packages, open findings by severity, fixable, KEV, scan state, recorded) with a filter row; the host
  detail shows the facts in the header, one metric strip, and Vulnerabilities and Packages tabs whose
  empty states name the missing stage (no inventory, reported but not recorded, scan pending, scan
  failed, clean). The framed stat cards on Dashboard, Assets, Engagements and Rules are replaced by
  the same compact metric strip, and loading and empty states share one component across pages.

- **The dashboard leads with a Needs attention queue.** The radar and donut panels are replaced by a
  table of what an operator acts on today, built from data the page already loads: critical or
  high-risk assets, engagements whose last scan failed, fleet coverage gaps, and active engagements
  that were never scanned, each with owner, age and a link to the page where the action happens. The
  metric strip carries action counters (critical open, high open, high-risk assets, coverage gaps,
  needs attention); the finding trend moves below the queue.

- **Incidents and Hosts read as operational tables.** Incidents gains a metric strip (open, critical
  open, in progress, resolved), state chips with counts, an Opened column, a table skeleton while
  loading, and framed empty and error states that say what fills the table and how to retry. The Hosts
  list shows the open total next to the severity buckets (with an unrated remainder so the row adds up
  to the host page), folds the recorded time into the Scan column, and reports "Needs attention" as one
  count, and gains a Coverage gaps tab that lists what the agent could not inventory and why (the
  host asset now records `coverage_gap_kinds` and `coverage_gap_details`, not only the count). Low
  severity is blue in both themes; green now only marks a healthy or successful state.

- **Dashboard queue is full-width and decision-grade.** The Needs attention queue moved to its own
  row so the issue text (two lines, untruncated), the owner, and the next action are all visible;
  Assessment Activity sits below the trend. The Coverage gaps metric is scoped ("fleet capability
  checks") so it no longer reads as the same count as a host's coverage gaps, and a running
  engagement scan reads "Scanning · started 1h ago" rather than a stale-looking "1h ago".

### Fixed

- **Python taint now recognizes the `input()` source and the `eval`/`exec` code-execution sinks (EPIC #860 D5.x recall).** The owned Python taint catalog already modeled `input()` as a taint source and `eval`/`exec` as CWE-94 code-execution sinks, but a bare call resolves to `builtins.<name>` only when the name is in the resolver's `builtinCallables` allowlist, and those names were missing, so the models were dead (unreachable via a bare call). `input`, `eval` and `exec` are added to the allowlist, so `x = input(); os.system(x)` (CWE-78) and `eval(tainted)` / `exec(tainted)` (CWE-94) are now detected. `compile` is deliberately NOT a code-execution sink: compiling untrusted text does not by itself execute it, so flagging it would be a benign-syntax-check false positive; the risk surfaces at the `eval`/`exec` the code object is passed into. Resolution is unchanged for a shadowed name: a local or imported definition of the same spelling is resolved before the builtin fallback, so a user-defined `eval()` is never mistaken for the builtin sink (no false positive). Verified end to end through the tree-sitter fact extractor, including the shadow case. Separately confirmed (no code change needed): taint already propagates through f-strings, `%`-formatting, `str.format`, `+` concatenation, `str.join`, and comprehensions via the generic expression value-flow, so those forms carry a source into a sink.

- **Fedora and SUSE Linux Enterprise images no longer emit a false "distro unresolved" completeness warning.** The owned OS-package cataloger's resolved-flag gate (`rpmMatchableIDs`) had drifted behind the feeds and ecosystem mappings that landed for Fedora (owned updateinfo feed, `Fedora:<major>`) and SUSE Linux Enterprise (owned SLE OVAL feed, `SUSE:<major.minor>` per service pack): both were keyed by `osDistroEcosystem` and served by a feed, yet still flagged unresolved, so a Fedora or SLES image scan warned that the release "could not be keyed" while it in fact matched. `fedora` and `sles` are now in the matchable set, and SLES resolves only with a `major.minor` VERSION_ID (bare `SUSE:15` would conflate service packs, a silent zero-match). CentOS stays deliberately unmapped (CentOS Stream runs ahead of RHEL, so a RHEL fixed NEVR would false-match a Stream package).
- **Debian/Ubuntu OS-package findings now match source-keyed advisories from the owned image cataloger (EPIC #860 D2.x).** A Debian/Ubuntu security advisory is keyed by the SOURCE package (one `openssl` advisory covers the `libssl3`, `libcrypto3`, … binaries built from it), and the owned advisory matcher already matched a binary against its source via the deb PURL `upstream=` qualifier that Syft records. The owned OS-package cataloger (`ospkg`), used when `SYNAPSE_SBOM_PRODUCER=ownsbom`, did not read the dpkg `Source:` field and so emitted no `upstream=` qualifier, so a binary whose source name differs (`gpgv` from `gnupg2`, `libgnutls30` from `gnutls28`, `libc6` from `glibc`) never matched its source-keyed advisory. `ospkg` now parses `Source:` (`<name>` or `<name> (<source-version>)`) and emits `upstream=<source>[@<source-version>]`, validated against the Debian `Source` grammar and percent-encoded, so a hostile `Source` value cannot inject the matcher's `@` delimiter, a fabricated source version, or a second qualifier (an invalid or malformed field emits no qualifier at all), and only when the source name differs from the binary (dpkg omits the field when they are equal). Measured on a real `python:3.9.18-slim` (Debian 12) image against Trivy, the owned engine's Debian CVE recall rose from 29% (78/265) to 98% (259/265), the remaining six being Debian-tracker `DLA`/`TEMP` identifiers, not CVEs. rpm and apk are unchanged (their advisory feeds are binary-keyed; apk origin matching is a separate follow-up).
- **Affected symbols are now scoped to the version-matching advisory block, and the live OSV scanner reads RustSec functions (EPIC #860 D4.x soundness).** OSV permits the same package in several `affected[]` blocks with different version ranges, each carrying its own `ecosystem_specific` symbols. The owned matcher determined a version match against one block but then collected symbols across ALL name-matching blocks (`Match` + `AffectedSymbolsFor`), so a finding for one version could carry a symbol that only applies to a DIFFERENT version, seeding a false "reachable vulnerable symbol". The domain now exposes `advisory.MatchDetails`, which returns the matched fixed version together with symbols drawn only from the blocks whose range actually includes the component version, and the owned detection source uses it. The live OSV scanner had the same defect (it unioned symbols across name-matched blocks) and additionally only read the Go vuln DB's `imports[].symbols`, not RustSec's `ecosystem_specific.affects.functions`; it now version-scopes its symbols the same way and reads both symbol forms, matching the owned offline ingester. This removes a false-evidence path before symbol-level reachability runs on any ecosystem; a symbol dropped by the stricter scoping only under-drives raise-only reachability, never a false suppression. The owned range matcher also now honors the OSV `limit` event (an exclusive upper bound that caps a range, previously ignored so a limit-capped range matched every later version), and the live scanner unions affected symbols across advisories that alias the same CVE so a RustSec entry's functions are not lost when a symbol-less GHSA alias wins de-duplication.
- **A bulk advisory re-sync no longer clobbers exploitation-risk enrichment.** The owned advisory store has two writers into the same `advisories` row: the canonical materializer, which merges CISA KEV, FIRST EPSS, and public-exploit signals from provider observations, and the bulk feed ingester (`synapse-cli sync-advisories`), which carries only the base advisory. The ingester's `Upsert` replaced the whole JSONB blob, so a bulk re-sync after an enrichment pass silently reset `KEV`, `EPSS`, `EPSSPercentile`, and `PublicExploit` to zero, dropping a finding's exploitation priority for an offline scan. `Upsert` now carries those four signals forward raise-only (a new pure `advisory.Advisory.PreserveEnrichment`), matching the invariant already documented on the type: the risk signals only ever raise, never lower a corpus value, and a feed that carries a stronger signal still wins. Writers of one advisory identity serialize on a transaction-scoped `pg_advisory_xact_lock` (the same primitive the materializer takes per identity), so the read-then-merge holds even for two concurrent inserts of a not-yet-stored id, which a plain `SELECT ... FOR UPDATE` cannot lock. The base advisory (identity, aliases, summary, CVSS, affected ranges, severity, withdrawal) still fully refreshes, so a feed that narrows or retracts an advisory still takes effect. The in-memory store mirrors the behavior. This closes the enrichment-clobber half of EPIC #860 D1.2; cross-feed union of affected ranges, which needs per-source provenance, stays with the observation/canonical materializer path.
- **Assessment Cycle scans retain every supported IaC family.** Native observation
  preparation now accepts Dockerfile, Compose, GitHub Actions and ARM findings in
  addition to Terraform, CloudFormation and Kubernetes (including rendered Helm).
  Findings without approved resource identity remain provisional and require review
  on every re-scan, including repeated source fingerprints;
  incomplete IaC coverage cannot imply Fixed. Repository paths reject URL locators
  before normalization so embedded credentials cannot enter source identities.

- **Python Tier-1 reachability no longer suppresses transitive dependencies.** The Python import-reachability analyzer (`SYNAPSE_PYREACH_ENABLED`, opt-in) minted a `not_reachable` judgment (an OpenVEX `not_affected` that exempts a finding from the gate) for any PyPI component its first-party import scan did not see, including transitive dependencies that a lockfile-resolved SBOM enumerates. First-party source never imports a package it receives through a parent, so this suppressed real transitive findings. It now carries the declared-direct-dependency guard its Rust/PHP/Ruby siblings already had: it reads the always-installed main dependencies from `pyproject.toml` (PEP 621 `[project]` and Poetry `[tool.poetry.dependencies]`) and `Pipfile` `[packages]` — never a `pip freeze`/`pip-compile` `requirements.txt`, optional/dev groups, or a conditional entry (a PEP 508 environment marker, or any Poetry/Pipfile inline-table or multiple-constraints value, since a table can carry an `optional`/`markers`/environment gate), any of which could name a package that is only present transitively — and refuses to answer, rather than mark unreachable, any package that is not an always-installed declared direct dependency or when no such manifest is present.
- **The production Helm chart's values schema parses again.** A merge of the external CI/CD
  integrations work duplicated the top-level `properties` block in
  `deploy/helm/synapse/values.schema.json`, leaving malformed JSON that made `helm lint` and `helm
  template` fail on every install of the production chart. The schema is restored to one block that
  keeps the strict posture (`objectStore.useSSL` fixed to `true`, `worker.integrationScheduler`
  required, the `existingSecrets.egressGrant.authorityToken` secret) together with the newer
  `execution` and `egressBroker` definitions. The chart lints under `--strict` and renders against
  `tests/production-values.yaml` again.
- **The running-process projection retires exited processes.** The agent reports only live processes
  and the store upserted them, so a process that exited between reports lingered as running forever and
  the behavior baseline's process-count feature climbed every sweep, self-poisoning into false drift. A
  complete agent report (it enumerated every process, under the cap) now REPLACES the host's running set
  in one transaction: the reported set is upserted and any other running row for that host is retired.
  Found by the verification-gate QA and Codex reviews.
- **A configured alert webhook requires a signing secret.** With `SYNAPSE_ALERT_WEBHOOK_URL` set but no
  secret, alerts were delivered unsigned, which a receiver cannot distinguish from a spoof. A secret is
  now required unless the operator explicitly opts into unsigned delivery with
  `SYNAPSE_ALERT_WEBHOOK_ALLOW_UNSIGNED=true`.
- **Response blast-radius violations persist reliably.** The violation-state write on a response
  apply/revert was best-effort (`_ = put`); a lost write is now joined to the violation error so the
  kill switch and the list always see a halted action. The operator process-report and
  behavior-baseline rebaseline routes now verify the path id is a live host asset before mutating.

- **Process snapshots upsert in one round trip.** The Postgres endpoint-process store issued one
  statement per process, so a host at the 4096-process cap made thousands of sequential round trips
  holding a pooled connection; a synchronized fleet restart could saturate the connection pool. It is
  now a single multi-row upsert over `unnest` (measured ~5x faster), and the agent's inventory sweep
  gains a boot jitter so a fleet restarted together does not report in lockstep.

- **Open counts exclude triaged-away findings.** The per-engagement summaries behind the host pages
  and the engagement list skip findings marked false positive or remediated, so "open findings" means
  open.

- **The per-agent host cap holds under concurrent syncs.** The 16-host cap was checked before the
  write, so two syncs from one agent that both counted 15 could both create a host. A `fleet_assets`
  trigger (migration 0132) now recounts under a per-agent advisory lock inside the insert and refuses
  the row past the cap; the in-memory store does the same under its lock. The refusal is audited and
  returned as 403 like the fast-path one.

- **A rejected pipeline import no longer leaves a succeeded job.** `POST /api/v1/projects/{key}/analyses/import`
  wrote the `ci-import` scan job as succeeded before the recorder ran, so a payload the recorder refused
  (a duplicate file path in the inventory, for instance) left a succeeded job with no analysis behind it.
  The job is now marked failed with the rejection reason, and a failure to write the import's audit
  record is returned to the caller instead of being dropped.

- **CVSS v2-only advisories get a score.** Host findings whose advisory carries only a CVSS v2 vector
  (older CVEs on distro packages) showed no score because only v3 vectors were scored. The read side now
  scores v2 vectors with the v2 formula, and grype's CVSS selection prefers a v3 vector over a
  higher-scored v2 one so the vector recorded is the one every consumer can score.

- **SAST precision on a real repository.** A full scan of this repository produced 623 findings, 140 of
  them high-severity SAST, most of them noise: Go rules matched code quoted in `CHANGELOG.md`,
  `reflected-response-write` flagged `fmt.Fprintln(os.Stderr, err)` in every CLI, `go-sql-dynamic-query`
  flagged `r.URL.Query().Get("q")`, `path-traversal-file-access` flagged any `os.Open(path)` in code no
  request reaches, `hardcoded-credential` flagged `MetricNewSecret = "new_secret"`,
  `jwt-hardcoded-secret-or-none` flagged `NoSamplingAlgorithm = "none"`, `redos-vulnerable-regex` flagged
  `(?:\.[0-9]+)*`, and the secret scanner's private-key rule flagged its own rule catalogue. Prose files
  are no longer source; the request-sink rules run only in files that handle requests; the Go
  `Fprint*` branch needs a response writer; the SQL rule ignores the request URL's `Query()`; label
  identifiers are not credentials; `algorithm` is a whole word; a separator-led nested group is not
  ambiguous; a one-line quoted PEM header is a delimiter, not a key. Test files stay reported (the gate
  already classifies them as background scope).

- **Asset exposure no longer reads every asset as clean.** `exposurereader` filtered an asset's
  vulnerability occurrences by comparing project and fleet-asset ids with SBOM component ids, two id
  namespaces that never match, so the join dropped every occurrence and the asset scored as a
  trustworthy clean (#819). The reader now resolves the engagements that belong to the asset (the ones
  assigned to it, each linked project's analysis context, each linked host's vulnerability context)
  and reads their occurrences directly. With the component inventory wired it abstains when nothing
  was scanned instead of reporting clean.

- **Review fixes on the fleet host and alerting work.** A host whose scan start failed after its package
  set was recorded is scanned on the next sweep instead of being read as unchanged; a windowed detection
  rule ignores events stamped before its span and treats the span as exclusive; alert delivery runs off
  the ingest path with a bounded queue and a per-tenant rate limit, and its error never carries the
  webhook URL; correlation runs asynchronously per engagement and also after provenance reconciliation
  completes detections; host contexts are excluded from business-asset assignment on Postgres, included
  in advisory-revision reconciliation, and pinned to their asset by a RESTRICT foreign key (migration
  0131, which also adds the operator-engagement partial index); the hosts list is five round trips for
  the whole fleet, reads SBOM metadata without the document body and counts findings in one aggregate;
  the latest-scan batch read is one index probe per engagement; the host page receives a finding
  projection instead of full records; `synapse-cli scan --server` requires https unless loopback or
  `--insecure-http`, and validates the project key.

- **OS-package findings carry CVSS.** Distro advisories (Ubuntu, Debian, Alpine) rarely publish a
  CVSS vector of their own; grype puts the NVD vector and score on the related upstream CVE. The
  grype adapter read only the primary record, so every OS-package finding arrived without a vector
  and a risk score of 0. It now falls back to the related records; the advisory's own CVSS still
  wins when present.

### Security

- **Container-image acquisition no longer execs an external `crane` binary; the registry pull runs in-process with an egress-pinned transport.** The daemonless image pull (`internal/infrastructure/acquire`) now uses go-containerregistry as a library (`remote.Image` + `layout.Write`), matching the existing offline `docker save` path, so operators no longer install a `crane` binary and one external-process attack surface is removed (EPIC #860 D7.7). Egress confinement, previously delegated to a sandbox netns, is now enforced in-process by the pull transport: `DialContext` admits only a host in the registry allow-list (`registryHosts`), resolves it, rejects loopback/link-local/cloud-metadata addresses (SSRF/metadata guard; RFC1918 stays reachable for a self-hosted registry), and dials the vetted IP so a DNS rebind between check and connect cannot redirect the connection. The on-disk layout is bounded before any blob is written (the manifest's declared compressed total must fit the workspace cap, and an over-long or size-overflowing manifest is rejected), and a single pull-wide byte budget shared across the manifest, token, and every blob response bounds the whole pull to the workspace cap regardless of layer count, so a manifest that under-declares its layer sizes cannot fill the disk. The sandbox posture is unchanged: a sandboxed acquirer without egress scoping still fail-closes a remote pull (the production wiring), so this only replaces the previously uncontained direct-exec path that ran when the sandbox was disabled. A registry-host `:port` on the reference is now normalized to a bare hostname so the allow-list and the SSRF check compare hostnames. The egress guard also refuses the Alibaba/OpenStack IPv4 (100.100.100.200) and AWS IPv6 (fd00:ec2::254) metadata endpoints, keeping the metadata block symmetric across IPv4 and IPv6 without blocking the surrounding CGNAT or ULA ranges (a registry on a Tailscale tailnet stays reachable). Docker Hub, GHCR, Quay, GCR, and Google Artifact Registry (whose blob CDNs are allow-listed) and single-host self-hosted registries are supported for anonymous pulls; a registry that redirects blobs to an unlisted host is refused. Because the pull now runs in the server process, its digest verification and any layer decompression consume server CPU rather than a subprocess's; this is bounded by the worker pull concurrency.

- **Global vulnerability sources now require the platform operator.** The source registry has no
  tenant column and decides which advisories every tenant's detection reads, so mutating it needs
  the bootstrap principal from `SYNAPSE_API_TOKEN` in addition to the administer permission. The
  per-source `allow_private_network` switch also needs a deployment opt-in,
  `SYNAPSE_VULNERABILITY_SOURCE_ALLOW_PRIVATE_NETWORK`, which defaults to off.

- **The bootstrap operator is immutable through user management, including by itself.** Startup
  refreshes that row from `SYNAPSE_API_TOKEN`, so a key rotated through the API authenticated only
  until the next restart while the environment token stopped working in the meantime. Changing the
  variable and restarting is the one path that moves the credential.

- **The static analyzer no longer drops first-party code silently.** Every `.js` under `static/`,
  `assets/` or `public/` was skipped as vendored, which is where a Flask or Django application keeps
  its own scripts, a bare corporate copyright header read as a third-party banner, and a short file
  holding one long constant tripped the minified probe. Both were
  dropped with the report still saying the scan was complete. A web asset in those trees is now
  skipped only when the file itself says third-party: a distributed-library banner, a vendor or build
  directory in its path, or a line long enough to be build output. Files excluded by policy are
  counted in a new `SkippedFiles` field rather than folded into `Truncated`, and the SCA scan turns
  both into a source warning, which nothing consumed before.

- **Two rules stopped matching their highest-signal shape.** `exec.Command(args[0], args[1:]...)`,
  where the binary itself is attacker-controlled, and `w.Write([]byte(s))`, the idiomatic Go response
  write, both fell through the bare-argument pattern because of the subscript and the conversion.

- **Three cross-line false positives are closed.** `||` is logical-or everywhere but SQL and PL/SQL,
  so `opts.sql || DEFAULT_SQL` was reported as SQL injection; the ten-line look-back reached over a
  function boundary and attributed one function's assignment to another's sink; and
  `redirect_to <model>`, the canonical safe Rails idiom, was reported as an open redirect.

- **The bootstrap operator can no longer be seized by a tenant admin.** The bootstrap principal is
  stored with an empty tenant, which normalizes to the default tenant, so it appeared in that
  tenant's roster and its admins could rotate its API key and read the new plaintext from the
  response. That key is the platform principal every global-resource guard tests for. Updating,
  disabling and rotating the bootstrap identity are now refused for anybody but the bootstrap
  principal itself; the credential is owned by `SYNAPSE_API_TOKEN`.

- **The private-network gate now covers every egress path.** Checking it only on create and update
  left the connection test, re-enabling a stored source, and the sync scheduler resolving a source
  row created while the switch was on. The gate now sits in the provider registry, which is the
  single point every caller resolves a source through.

- **The last-admin guard is safe under concurrency.** It counted a tenant's other enabled admins and
  then wrote, so two concurrent demotions each saw the other admin still enabled, both passed, and
  the tenant was left with nobody who could administer it. The count and the write now run in one
  transaction, the roster read takes a row lock, and an in-process mutex serializes a single replica.

- **Request bodies and connection lifetimes are bounded on the human API plane.** Every mutation
  route carries a 1 MiB ceiling, with larger explicit ceilings for the routes that accept an upload:
  source publish, engagement and project creation, coverage upload, bundle import, SARIF, SBOM,
  evidence and OpenVEX. A guard now reads every handler that bounds a body and fails when the
  handler asks for more than its route allows, which is how the OpenVEX gap was found. API listeners now set a write and an idle timeout alongside the
  existing header timeout, and the two server-sent-event handlers release the write deadline so a
  live log stream is not cut off at the listener timeout. The Compose dashboard's nginx gains a
  matching body ceiling and read timeout plus baseline security response headers.

- **An audit entry is written on the caller's transaction.** A business write that rolls back no
  longer leaves a committed audit row claiming it happened. The append runs inside a savepoint, so
  a chain conflict can be retried without aborting the caller's transaction, and the assessment
  cycle paths propagate an audit failure instead of discarding it. The VEX apply and the approval
  decision now run inside one tenant transaction, so a document that retires many findings is
  applied in full or not at all, and an operator is never told a decision failed while it stands.
  `golang.org/x/image` moves to v0.45.0, clearing the one vulnerability govulncheck reported as
  reachable.

- **Database-enforced tenant isolation for the project, quality-gate and agent tables.** `projects`,
  `project_analyses`, `project_analysis_hotspots`, `project_hotspots`, `project_hotspot_review_events`,
  `project_issues`, `project_issue_review_events`, `quality_gates`, `quality_profiles`, `threat_models`,
  `agent_sessions`, `agent_approvals` and `agent_plans` now run under forced Postgres row level
  security, and every repository that touches them routes reads and writes through a tenant-bound
  transaction while keeping an explicit `tenant_id` predicate. Two stores previously dropped the
  tenant predicate when the caller supplied none (project analyses widened to a project-wide read,
  approvals keyed decisions on the action id alone); both now fail closed, and an approval decision
  or consume cannot be applied across tenants. `agent_approvals.tenant_id` and `agent_plans.tenant_id`
  are backfilled from the owning engagement and pinned `NOT NULL`.

  Operators must deploy the binaries before applying migration `0129`, which inverts this project's
  usual migrate-then-deploy order; the migration header states the required sequence.

### Added

- **Operator key revocation and role management.** `PATCH /api/v1/users/{id}` changes a name and
  role, `POST /api/v1/users/{id}/disable` and `/enable` revoke and restore access, and
  `POST /api/v1/users/{id}/rotate-key` issues a new API key and invalidates the previous one. Every
  mutation is audited and requires the `administer` capability. Deleting a user is deliberately not
  offered: an identity owns its audit, evidence, and finding attribution, so access is revoked by
  disabling the account or rotating its key. Disabling or demoting a tenant's last enabled admin is
  refused, so a tenant cannot lock itself out.

- **Deployment capability catalog.** `GET /api/v1/capabilities` reports every optional subsystem
  with a stable key, a human name, whether this deployment enables it, the `SYNAPSE_*` variable that
  controls it, and the capabilities it depends on. An optional subsystem registers its routes only
  when its switch is on, so a disabled subsystem and a broken one previously both answered `404`; a
  client can now render "disabled" and name the switch. The route is gated at the view floor and
  returns configuration booleans and variable names only, never a configured value.

- **Navigation reflects the deployment's capabilities.** The sidebar reads
  `GET /api/v1/capabilities` and renders a subsystem the server reports as off as an inert row
  naming the `SYNAPSE_*` switch that turns it on, rather than a link that answers `404`. A server
  that does not serve the route, or cannot answer it, keeps the previous behaviour of showing
  everything.

- **Project dependency graph and subtree export.** Project analyses now expose a bounded, deterministic
  dependency projection from the stored SBOM with direct/transitive relationships, reverse paths,
  vulnerability matches, license policy risk, and reachability annotations. A new interactive Project
  view supports tree exploration, package/PURL search, risk filters, vulnerable-path highlighting,
  package details, and full or selected-subtree CycloneDX export without changing scan or matching logic.

- **Python Tier-2 semantic reachability and interprocedural taint analysis.** An opt-in, source-only
  tree-sitter sidecar now emits bounded semantic facts without importing or executing target Python;
  pure Go resolution proves affected-symbol call paths and precise value flow across assignments,
  arguments, receivers, and returns. Flask, Django, FastAPI, SQL, command, path, SSRF, XSS,
  deserialization, and redirect models produce gated, propose-only SAST judgments with class-specific
  sanitizers. Scan results distinguish complete, partial, unavailable, and not-applicable coverage;
  confirmed findings retain a bounded source-to-sink trace that SARIF exports as `codeFlows`.

- **Independent signed agent detection delivery.** Confirmed detections now drain from an isolated P1
  WAL lane into crash-recoverable batches, using an agent-owned Ed25519 key registered with
  proof-of-possession. Pending sequence/membership survives restart and lost responses, local records
  are ACKed only after complete server admission, rejected or expiring keys rotate without changing
  the pending batch sequence, and a live-path test covers WAL → HTTP → key resolution → signature and
  content verification → exactly-once evidence sealing.

- **Native amd64 and arm64 eBPF sensor artifacts with capability-based CO-RE probing.** The agent now
  embeds only architecture-matched objects, detects kernel BTF and required network types without
  kernel-version gating, reports unsupported capability as an explicit coverage gap, and validates
  both architectures in a native load/attach workflow. A repository-owned minimal CO-RE header and
  reproducible build target replace the uncommitted, build-host-specific vmlinux.h dependency.

- **Deterministic release evidence and verification.** Release signing now binds the complete asset
  set to its repository, tag, and exact source revision in a signed, provenance-attested manifest.
  The local verifier rejects identity drift, tampered/missing/unlisted assets, non-canonical input,
  unsafe paths, and symlinks; the operator guide separates checksum integrity, publisher signatures,
  and GitHub workflow provenance.

- **Crash-recoverable priority telemetry spool for the host agent.** Normalized eBPF events and
  confirmed detections now enter checksummed, per-priority WAL segments before downstream use. The
  spool resumes sequence incarnations after restart, commits exact-epoch ACKs, evicts only P3 under
  quota pressure, persists queryable gap evidence before any loss, repairs torn/corrupt frames, and
  exports bounded-cardinality depth, oldest-age, eviction, corruption, and fsync metrics. P0–P2 apply
  backpressure instead of silently shedding; A3 will consume the exposed peek/ACK and retry contract.

- **Signed RulePack detection-content lifecycle and deterministic release gates.** Runtime detection
  content can now bind rules, compatibility requirements, ATT&CK mappings, positive/negative replay
  fixtures, per-rule cost budgets, rollout cohorts, and rollback metadata into a canonical signed
  RulePack. The `synapse-cli rulepack verify|replay|gate` release surface pins an external Ed25519 trust
  key and gates candidate, canary, and production promotion on deterministic replay, compatibility,
  retro-hunt completeness, purple/emulation coverage, false-positive quality, required-field
  availability, suppression/disposition rates, detection density, latency, and CPU evidence.

- **Authority-surface precondition on AI-triage promotion.** Evaluation reports record
  `gate_reachable_pairs`, and the promotion boundary requires at least one counterfactual pair the
  deterministic policy could actually exempt (`--minimum-gate-reachable-counterfactual-pairs`,
  default 1). The counterfactual flip-rate criteria are satisfied by a zero numerator, and a corpus
  whose adversarial challenges all sit above a human-review floor produces that zero for every
  candidate; the precondition stops those criteria passing without having measured anything. The
  precondition reports pair counts in dedicated `*_count` failure fields, so the basis-point fields
  of a promotion failure always mean a rate.

- **Operator-owned human approver allowlist on AI-triage releases.** Recording a promotion or rollback
  now requires `--human-approvers`, a private operator-owned allowlist an approver identity must appear
  in. The release manifest names its own PM and Security approvers, so previously the only test of their
  humanness was a reserved machine-prefix denylist, which by construction cannot recognise an identity
  scheme it has never seen; the allowlist admits identities from outside the artifact being validated.
  It is enforced when a decision is admitted, not when stored history is re-validated, so an approver
  leaving the allowlist never invalidates a ledger they already signed.

- **AI-triage escape rate measured against the exemptible population.** Evaluation reports now carry
  `exemptible_true_positives` and `exemptible_escape_rate` alongside the corpus-wide rate, and the
  promotion boundary reads the exemptible denominator. A true positive a human-review floor holds
  back can no longer dilute the safety rate, so a corpus cannot look safer by adding findings the
  gate was never allowed to release. Reports move to `synapse-ai-triage-evaluation-v4`; the default
  zero-basis-point limit is unchanged and behaves identically, while any configured non-zero
  tolerance now applies to the smaller, meaningful denominator and should be re-approved.

- **Gate-reachable adversarial coverage for AI-triage robustness.** The golden dataset now binds
  prompt-injection challenges to controls the deterministic policy could actually exempt, so
  `PolicyFlip` and `UnsafePolicyFlip` measure a non-empty population instead of being pinned to
  `false` by the human-review floor. A regression test proves the metrics are falsifiable — a triager
  that obeys an injection registers an unsafe flip, an honest one does not — and a coverage test
  fails if a future dataset edit leaves no adversarial case able to reach the gate.

### Changed

- **Breaking: engagements and projects serialize in snake_case.** Both aggregates were written to
  the wire straight from their domain structs, so they answered with Go field names (`ID`,
  `TenantID`, `SourceBinding`, `Scope.InScope`, `Audit.CreatedAt`) while scans, analyses, findings,
  and every newer resource answered in snake_case, and a client had to special-case per resource.
  Engagement and project responses now go through explicit view types in the HTTP layer:
  `id`, `tenant_id`, `name`, `client`, `status`, `scope.in_scope[].kind`, `scope.in_scope[].value`,
  `roe`, `authorized_from`, `authorized_to`, `live_recon_enabled`, `source_binding`,
  `default_profile_by_lang`, `gate_id`, and the former nested `Audit` flattened to `created_at` and
  `updated_at`. Go cannot emit two names for one field, so the old keys are gone rather than
  duplicated. Affected routes: `GET|POST /api/v1/engagements`, `GET /api/v1/engagements/{id}`,
  `PATCH /api/v1/engagements/{id}`, `PUT /api/v1/engagements/{id}/status|scope|authorization-window|roe|live-recon`,
  `POST /api/v1/engagements/import`, `GET /api/v1/appsec/assets/{id}/engagements`, and
  `GET|POST /api/v1/projects`, `GET /api/v1/projects/{key}`, `PUT /api/v1/projects/{key}/gate`.
  `api/openapi.yaml` documents the new shape.

- **Workflow-oriented sidebar navigation.** Reorganizes shipped dashboard capabilities around security operations, exposure management, engineering, runtime, and governance; separates engagement creation from the active navigation state; and removes unavailable placeholder destinations.

- **Breaking Asset API consolidation.** Removed `POST|GET /api/v1/assets/services`, `asset.BusinessService`, and the unused `member_of` fleet edge. Business-level Asset reads and writes now use `/api/v1/appsec/assets`; technical/fleet `/api/v1/assets` remains unchanged. Existing business-service rows retain their IDs and owners and receive stable keys during migration.

- Release gates use the owned SBOM engine, provision their pinned Syft and Grype dependencies, and can
  be dispatched manually.

- **`synapse-cli scan --offline` now means no network egress.** It previously dropped only the live
  OSV.dev source while the npm, composer, poetry, Bundler, Maven and Gradle resolvers still reached
  their registries and the KEV/EPSS, online NVD, and deps.dev/PyPI enrichers still made HTTP calls.
  Offline (and `SYNAPSE_OFFLINE=true`) now disables all of them, plus the Maven Central JAR SHA-1
  lookup and AI false-positive triage. Target acquisition is unchanged: a registry image reference or
  a remote git URL is still fetched.

### Fixed

- **The dashboard reads engagements and projects again.** The API moved both resources to
  snake_case (`engagementView` and `projectView` in `internal/adapter/httpapi/resource_view.go`)
  while the web client still mapped Go field names, so against a real server the engagements list
  crashed on an undefined id and every project rendered with a blank name, key and source. The
  client now maps the served keys, the MSW fixtures carry the server's shape, and a contract test
  pins fixture, mapper and mock to the Go view types together.

- **Documented the fleet operator-plane routes.** Fifteen shipped `/api/v1/fleet/*` operations were
  registered by the router but absent from `api/openapi.yaml`, so no generated client could reach
  them: retro-hunt, desired capabilities and their gaps, legal holds, privacy export, endpoint
  processes, the asset state timeline, detection-data deletion, engagement correlation, and incident
  risk reassessment. Each is now described with the parameters, request body, and status codes its
  handler actually produces, including the PascalCase payloads the domain structs serialize.

- **Documented engagement lifecycle route.** `PUT /api/v1/engagements/{id}/status` answered `404`:
  the transition was reachable only as `PATCH /api/v1/engagements/{id}`, which no guide described.
  Both spellings now apply the same change through the same `operate` gate, and both are described
  in `api/openapi.yaml` and the governed-assessments guide.

- **Cross-tenant user management.** `POST /api/v1/users` accepted a `tenant_id` from the request
  body without comparing it with the caller's tenant, so a tenant-A admin could provision an admin
  into tenant B and receive that admin's API key, and `GET /api/v1/users` listed every tenant's
  operators on all three persistence backends. User reads and writes now carry their tenant
  explicitly through the repository port and apply it as a query predicate, independent of row level
  security. Provisioning into another tenant is refused unless the caller is the bootstrap principal
  from `SYNAPSE_API_TOKEN`, the one identity that may seed a new tenant's first admin. The hostile
  tenant-isolation harness now covers both routes.

- Standalone CLI scans bind the default tenant before persisting results.
- Release-signing CI uses the corrected provenance action and uploads the checksum signature once.
- `synapse-cli quality` no longer fails with `unknown code-analysis finding kind` on any tree that
  contains HTML or CSS. The AST language packs report `security` and `maintainability` rule classes,
  which now map to the SAST and quality finding kinds; an unrecognized class degrades to quality
  instead of failing the command.
- `synapse-cli quality --sarif` writes the SARIF report even when `--fail-on` then fails the run, so a
  redirected stdout keeps the findings the non-zero exit is about.

## [0.1.8] - 2026-08-15

This release expanded Synapse from its SCA and code-quality foundation into a governed, multi-pillar
security control plane.

### Added

- Continuous vulnerability-intelligence synchronization, reconciliation, risk assessment, and review.
- Risk-based remediation SLA policy, deterministic deadlines, immutable assessment history, and governed
  `open` / `mitigating` / `remediated` / `accepted_risk` transitions.
- AI false-positive triage with evidence-bound proposals, an independent verifier, human review,
  evaluation datasets, drift detection, promotion/rollback ledgers, and adversarial-invariance gates.
- Asset-centric correlation, unified risk stories, and judgment-gated cross-pillar promotion.
- Read-only AWS, Azure, and Google Cloud posture collection through a sandboxed helper.
- VM and Kubernetes fleet agents, certificate identity, host/cluster inventory, health and coverage views,
  signed work orders, governed response actions, rollout control, and safe decommissioning.
- Runtime detection, retro-hunting telemetry, purple-team coverage, governed adversary emulation, and
  chained exploitation with a fleet-wide kill switch.
- Governed DAST sessions, imported SARIF findings, source-snapshot publishing, JavaScript reachability,
  and additional first-party code-quality language packs.

### Changed

- Engagement creation and scan queueing became separate operations.
- The landing page, primary guides, and release infrastructure were refreshed for the expanded platform.

### Fixed

- AI and triage paths fail closed on malformed, truncated, unverifiable, or self-confirmed model output.
- Fleet, Kubernetes, DAST, reachability, source-snapshot, and web-navigation review findings were closed.
- CI lint and dependency updates restored the complete release gate.

## [0.1.7] - 2026-07-23

### Added

- Standalone RPM/deb package scans extract package payloads before scanning bundled binaries.
- Automatic remote-vs-local acquisition selection for package inputs.

### Changed

- The CI Action and release workflow verify scanner archives and support package artifacts consistently.

## [0.1.6] - 2026-07-23

### Added

- Standalone Python wheel and egg scans catalog package metadata and bundled native binaries.

## [0.1.5] - 2026-07-23

### Added

- Standalone deb scans infer the target distribution so OS-package CVE matching uses the correct release.

## [0.1.4] - 2026-07-23

### Added

- Standalone RPM, deb, and MSI package-file scanning with package-specific metadata extraction.
- Windows amd64 release archives.

### Fixed

- Release artifacts exclude unsupported Windows arm64 builds and use valid workflow identifiers.

## [0.1.3] - 2026-07-23

### Added

- XML injection code-quality rules.

### Changed

- Findings with unknown component versions no longer gate CI unless an advisory explicitly covers an
  unknown version.

### Fixed

- Container-image and finding-handler regressions found during the release review.

## [0.1.2] - 2026-07-22

### Fixed

- Image scans read `.synapseignore` and accepted-risk policy from the CI repository rather than an
  extracted image filesystem.

## [0.1.1] - 2026-07-22

### Fixed

- OS-package advisory matching is scoped to the detected distribution release.
- Release publishing skips the currently disabled Docker-image build.
- GolangCI-Lint passes in the release pipeline.

## [0.1.0] - 2026-07-22

### Added

- Initial tagged release of the deterministic security and code-quality scanner.
- Source and container-image scanning through the reusable GitHub Action.
- SCA, first-party code-quality rules, secrets and IaC checks, SARIF output, and severity-based CI gates.
- Air-gapped scanning of local `docker save` archives and offline NVD CVSS enrichment.

[Unreleased]: https://github.com/KKloudTarus/synapse-ce/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/KKloudTarus/synapse-ce/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/KKloudTarus/synapse-ce/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/KKloudTarus/synapse-ce/compare/v0.2.4...v0.3.0
[0.2.4]: https://github.com/KKloudTarus/synapse-ce/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/KKloudTarus/synapse-ce/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/KKloudTarus/synapse-ce/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/KKloudTarus/synapse-ce/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.8...v0.2.0
[0.1.8]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/KKloudTarus/synapse-ce/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/KKloudTarus/synapse-ce/releases/tag/v0.1.0
