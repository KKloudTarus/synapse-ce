# Engine-neutral benchmark core

The benchmark core (`internal/usecase/benchcore`, #1640) scores any engine that an adapter can describe, through one scorer that never sees which engine produced the observations. It replaces engine-specific floors with absolute criteria that every enrolled engine is graded against the same way.

## Documents

| Document | Schema | Who writes it |
| --- | --- | --- |
| Closure manifest | `synapse-benchmark-closure-manifest-v1` | maintainers, before any run; current revision `docs/benchmarks/closure-manifest-v4.json`, earlier ones kept unchanged |
| Truth set | `synapse-benchmark-truth-v1` | the oracle owner; subjects with digests, labels, provenance, alternate identities |
| Observation | `synapse-benchmark-observation-v1` | an adapter, per engine and subject; no label, count or verdict field |
| Run-start receipt | `synapse-benchmark-run-start-receipt-v1` | the runner, before scoring |
| Run measurement | `synapse-benchmark-run-measurement-v1` | the operator's runner, one file per scheduled run |
| Measurement set | `synapse-benchmark-measurement-set-v1` | the core only, through `measure` |
| Scorecard | `synapse-benchmark-scorecard-v1` | the core only |
| Standalone report | `synapse-benchmark-standalone-report-v1` | the core only, through `scorecard` |
| Comparison | `synapse-benchmark-comparison-v1` | the core only, through `compare` |
| Closure report | `synapse-benchmark-closure-report-v1` | the core only, through `closure` and `publish` |

Every document decodes strictly: an unknown field is refused, so an adapter cannot slip a label or a verdict into an observation.

The manifest freezes, per profile, the corpus, the truth set, the scorer and the matching policy by digest, the unit kinds, the absolute thresholds, the minimum truth support, and each enrolled engine with its declared capabilities. A receipt copies those digests at run start. `BindScorecard` computes the cells itself, runs the control suites itself, and refuses:

- an engine that is not enrolled with the same adapter and scored component;
- a truth set, corpus, scorer or enrollment other than the one the receipt and the profile froze;
- a truth set whose `closed_world` differs from the profile's;
- an observation normalized under another matching policy, or of a subject whose digest differs from the one the truth labels.

A truth correction is a new manifest revision; `ValidateSuccession` refuses a revision that downgrades a required profile without disclosing it.

## Scoring

`Score` matches findings to truth units by subject, unit kind and identity, or any alternate identity the truth declares. Identity keys and unit kinds must be lower-case and trimmed, and values are compared byte for byte: folding case in a value is the adapter's published normalization, because only the adapter knows which parts of an identifier are case-sensitive. A subject may have one observation. Each unit lands in exactly one state, and `Score` checks that the states add up to the denominator:

| State | When |
| --- | --- |
| `true_positives`, `false_negatives` | a positive the engine reported or missed, on a complete observation |
| `false_positives`, `true_negatives` | a negative the engine reported or did not |
| `unknown` | a unit labelled unknown (open world only), or a subject the observation reports unknown |
| `unsupported` | a unit of a kind the engine did not declare, or a subject the observation reports unsupported |
| `incomplete`, `execution_failed`, `abstained` | an incomplete or truncated run, a failed run, or no observation for the subject |

Findings that match no unit are counted apart from units: `unmatched_findings` in a closed world, where they are false reports, and `unadjudicated_findings` in an open world, where they wait for adjudication. Both count distinct identities, so one issue reported under two identities the truth does not relate counts twice. A finding on a subject or unit kind the truth does not contain lands in no cell; the scorecard reports it as `out_of_scope_findings`.

Only a complete, untruncated observation's findings are evidence. Each unit kind gets two cells, end to end (every unit) and assessed only (declared kinds), reported side by side and never pooled. Recall is true positives over every labelled positive in the cell, so a positive the engine did not assess counts against it end to end. Precision is true positives over true positives, false positives and unmatched findings.

## Grades and validity

Validity is about the measurement: a scorecard is valid when every control suite in the manifest passed when `BindScorecard` ran it. Grade is about the engine:

- `ungraded`: the measurement is invalid.
- `no_criteria_published`: the profile sets no recall or precision floor above zero. A rationale or an unknown ceiling alone passes an engine that reports nothing, so the core grades nothing against it and invents no threshold.
- `descriptive`: some unit kind of the profile has fewer labelled positives or negatives than the profile's minimum truth support.
- `pass` or `fail`: every unit kind's end-to-end cell is held to the thresholds; one failing kind fails the profile. An engine that reported nothing judgeable fails a precision threshold above zero, and in a closed-world profile any out-of-scope finding fails the grade. The unknown ceiling applies only to closed-world profiles, where `unknown` counts units only.

From revision 3 a scorecard also carries `truth_support`, each unit kind's labelled positives and negatives, which the support minimum was applied to.

## Standalone report

`synapse-benchcore scorecard` takes the same inputs as `score` and writes the standalone report for one engine on one profile. It binds the scorecard itself, so it never accepts a scorecard from a caller, and it reads no other engine's output. The report embeds the scorecard and the run-start receipt and adds, per unit kind and for both cells:

- counts with recall and precision as Wilson score intervals at 95%. The interval treats units as independent; units that share a subject are not, and the report says so and how many subjects there are.
- coverage in separate states: `assessed`, `unsupported`, `unknown`, `not_executed` (no observation), `incomplete` and `execution_failed`, plus `positives_not_assessed`, the labelled positives the engine never judged. A profile that could not run because an authorization was not obtained is `blocked` in `status`; it has no report.
- the assessment: each kind's support against the minimum and each criterion with its threshold, observed value and whether it applied and was met. The grade is derived from these checks, so the explanation cannot disagree with it.
- the per-subject cells, which sum to the scorecard's cells and are what a comparison resamples.
- the performance section (see [Operational measurement](#operational-measurement)). Without `-measurements` it is `not_measured`, and its reason says whether the profile publishes an operational protocol.

Evidence validity (the scorecard's validity, its control suites, and the manifest, receipt, truth and observation digests) is a separate section from the engine grade. A complete, correctly scored run stays valid when the engine misses positives, reports false ones or fails a threshold.

`-format markdown` renders the same report for a reader; the default is JSON. Both are byte-deterministic for the same inputs. `ValidateReport` checks a report against the manifest: its scorecard binds to the manifest and the embedded receipt, every derived section (metrics, assessment, support bounds, limitations, interval method) equals what the scorecard implies, subject ids are unique, every subject cell places each unit in one state, and the id matches the content. It does not see the truth set, so it bounds a report's truth support by its own cells and cannot tell a renamed or split subject from a real one; `compare` holds every report to the frozen truth. Reports are content-addressed like scorecards: rerunning `scorecard` over the same inputs and comparing ids attests that the core computed one.

## Comparison

Comparison is optional and never blocks a standalone evaluation. `synapse-benchcore compare` consumes standalone reports bound to one manifest revision and profile and has two modes:

- `multi-engine`: `-engines` lists the requested engine ids and the report paths follow the flags. Every requested engine must be enrolled in the profile. Each pair is differenced once, oriented by engine id.
- `regression`: `-baseline` and `-candidate` name two runs of one enrolled engine, such as a previous and a current version. Both must be the same engine, adapter and scored component, and their observations must differ.

`-truth` is the profile's frozen truth set. Every report is held to it: its truth support and the units and positives on each of its subjects must be the truth's, so a report whose subjects were renamed, split, merged or duplicated cannot be paired.

A requested participant without a report is `missing`, one whose report does not validate is `rejected`, and one whose measurement is invalid is `invalid`. Each stays listed with its reasons and makes the comparison `incomplete`. Participants on different tracks make it `incomparable`. An enrollment may declare a `track` (`default`, `enhanced`, `tuned` or an edition's name); a tuned variant is enrolled under its own engine id. `compare` exits 3 unless the comparison is `complete`, and a malformed request (an unknown mode, fewer than two engines, an unrequested or duplicate report, a truth the profile did not freeze) is a usage error.

Each difference is participant minus reference on one unit kind's end-to-end recall or precision. A profile's `comparison` plan preregisters the endpoints, the noninferiority and superiority margins, the family-wise confidence, the resamples, the seed, the minimum clusters and the multiplicity rule, with a rationale. The interval is a paired percentile bootstrap over subjects as clusters: each resample draws subjects with replacement from the truth's subjects and sums both sides over the same draws, so the pairing and the correlation within a subject are kept. The generator is SplitMix64, specified in the core, so a recorded seed reproduces the same resamples on any Go release; every test replays the same draws. The family-wise confidence is split evenly over every test the request could make (Bonferroni), counted from the request and never from the results. The cost is O(T x B x S) for T tests, B resamples and S subjects. Because each tail needs 10 resamples after the Bonferroni split, a request can make a claim on at most (1 - confidence) x B / 20 tests: 50 at 20000 resamples and 95%, which is seven engines on one kind with two endpoints. A larger request is inconclusive throughout, and the bootstrap is skipped for it.

The decision rules are symmetric, and `favors` names the side a claim is about:

| Decision | When |
| --- | --- |
| `superior` | the whole interval lies beyond the superiority margin on one side |
| `equivalent` | the interval lies inside the noninferiority margin on both sides |
| `noninferior` | the interval clears the noninferiority margin on one side |
| `inconclusive` | the interval clears no margin, the endpoint is undefined on the full sample or in some resample, or fewer than 10 resamples fall in each tail at the adjusted confidence |
| `descriptive_only` | the profile has no plan or no published criteria, a participant's truth support is below the minimum, a multi-engine track is undeclared, or fewer subjects carry the kind than the plan's minimum clusters |
| `withheld` | the comparison is not complete, or the claim would favor a side that does not grade `pass` |

A claim never substitutes for the absolute criteria: superiority or noninferiority is withheld unless the favored side passes, and equivalence unless both do. No overall winner is named. A plan needs at least 20 clusters, between 1000 and 20000 resamples, a noninferiority margin in (0, 1) and margins of at most six decimals, because bounds are rounded to six decimals before the decision. When any participant's report carries a measurement set, the comparison also checks operational comparability: every included participant must be measured, on one runner class (host class, CPU model, cores, memory, OS and kernel; the tool digest may differ, so a regression stays possible) and under one protocol and budget. Otherwise the comparison is `incomparable` and every difference is withheld. Performance values are listed per participant and never differenced.

## Operational measurement

Work package F adds performance to the standalone report without relabelling local timings as service levels. Nothing here runs an engine: an operator's runner executes the scheduled runs and writes one file per run, and the core checks and summarizes them.

### Protocol

A profile may publish an `operational` protocol in the manifest. It is frozen with the manifest digest, so it is published before any run. A profile without one is never measured, and `measure` refuses run files for it.

| Field | Meaning |
| --- | --- |
| `workload` | id, version and digest of what every run executes (subjects, data, configuration) |
| `assets` | inputs every run must report loading, by id and digest |
| `runner_class` | optional constraints on `host_class`, `cpu_model`, `cores`, `memory_bytes`, `os`; an empty field is unconstrained |
| `conditions` | up to 8, each an id, a `cache` state (`cold` or `warm`), a `concurrency` (1 to 64) and the operator's `definition` of how the runner establishes it |
| `repetitions` | runs per condition, 3 to 100 |
| `order` | `design` (`fixed`, `crossover` or `randomized`) and `seed` |
| `setup` | `excluded` (not timed), `separate` (each run records `setup_ms`) or `included` (inside the timed run) |
| `metrics` | what every completed run records: `wall_ms`, `cpu_ms`, `peak_rss_bytes`, `read_bytes`, `written_bytes`, `storage_bytes`, `setup_ms` |
| `budget` | optional per-run ceiling per metric |
| `criteria` | optional ceilings on a statistic (`median`, `p90`, `p95`, `p99`, `maximum`) of a metric under a condition |
| `analysis` | confidence, resamples (1000 to 20000) and seed of the median interval |
| `order_effect_tolerance` | optional ratio bound on the first run against the later median, in both directions; zero publishes none |
| `rationale` | why these conditions, repetitions, budget and criteria |

A protocol with no criteria and no budget is measured and graded `no_criteria_published`: the core invents no number. `ValidateSuccession` refuses a later revision that removes or changes a published protocol unless one change line names both the profile and its `operational protocol`; a line about the scorer does not disclose it.

### Schedule

`synapse-benchcore schedule -manifest M -profile P` prints the runs the protocol requires, in execution order, with the protocol digest. Slots are listed repetition by repetition, each running the conditions in declared order. `crossover` reverses that order on every even repetition (AB, BA, AB, BA); it needs exactly two conditions and an even number of repetitions, the only case where alternation balances position. `randomized` then shuffles the whole list with Fisher-Yates driven by SplitMix64 from the order seed: for i from n-1 down to 1, swap slot i with slot `below(i+1)`, where `below` is the rejection-sampled draw the comparison bootstrap uses. A runner that follows another order fails the measurement set.

### Run measurement file

The runner writes one JSON file per scheduled run. Unknown fields are refused.

```json
{
  "schema_version": "synapse-benchmark-run-measurement-v1",
  "run_start_receipt_digest": "sha256:<digest of the run-start receipt>",
  "profile_id": "sca.component-advisory.v1",
  "engine": {"engine_id": "owned", "adapter_id": "scabench-owned", "scored_component_id": "owned"},
  "tool_version_digest": "sha256:<digest of the executed binary>",
  "workload_digest": "sha256:<protocol workload digest>",
  "assets": [{"id": "image:debian-12-13-slim-amd64", "digest": "sha256:2749..."}],
  "condition": "cold",
  "repetition": 1,
  "order_position": 3,
  "concurrency": 1,
  "runner": {"host_class": "lab-a", "cpu_model": "...", "cores": 4, "memory_bytes": 8589934592, "os": "linux", "kernel": "6.8.0"},
  "outcome": "completed",
  "metrics": {"wall_ms": 41230, "cpu_ms": 39870, "peak_rss_bytes": 612368384, "read_bytes": 0, "written_bytes": 0, "storage_bytes": 0, "setup_ms": 0}
}
```

`outcome` is `completed`, `failed` or `timed_out`; a run that did not complete names its `failure` and may omit metrics. Metric values lie in [0, 2^52], so every value and the mean of any two is exact in a float64. A report with measurements requires the observations to name the engine's `binary_digest`, and the measured `tool_version_digest` must equal it.

`synapse-benchcore measure -manifest M -receipt R run-*.json` builds the measurement set. It fails closed (exit 1, nothing written) and lists every problem when:

- a scheduled run or repetition is missing, duplicated, outside the schedule, or at another order position or concurrency than the schedule gives;
- a run is bound to another receipt, profile, engine, tool or workload, or the engine is not enrolled;
- a declared asset is missing or has another digest, or a run lists an undeclared asset;
- a runner identity is incomplete, outside the protocol's runner class, or differs between runs of one set;
- a completed run lacks a declared metric, or any run records an undeclared or negative one.

The set sorts runs by order position, so its bytes do not depend on file order. `scorecard -measurements set.json` embeds it in the report; `ValidateReport` rebuilds the set from its runs and recomputes the performance section, so an edited run or section is refused.

### Performance section

Per condition: runs, completed, failed and timed out, and per metric over completed runs the minimum, Tukey hinges (medians of the lower and upper halves, each including the median when the count is odd), median and maximum. The median carries a percentile bootstrap interval over runs with the protocol's seed, resamples and confidence; it is withheld with one completed run or when fewer than 10 resamples fall in each tail. Medians of an even count are the mean of the two middle values, criterion percentiles are nearest-rank, and every statistic is a recorded value or the mean of two, so the bytes are the same on every platform.

- **Budget compliance**: per budgeted metric, runs within, over and not completed. Every breach is listed with its order position, condition, repetition, observed value and ceiling. A run that did not complete breaches every budget.
- **Order effects**: per condition and metric, the first completed run in execution order against the median of the later completed runs, as a difference and a relative difference. When the first run did not complete, the next completed one is compared and a note says so. They are always reported. Only a published tolerance decides on them, as a ratio bound in both directions: a first run outside [median / (1 + tolerance), median x (1 + tolerance)] makes the performance measurement `invalid`, because the cache or warm-up definition was not enforced. Each condition and metric is checked once with no multiplicity adjustment, so a noisy workload needs a wider tolerance; the limitations say so.
- **Validity and grade**: validity is the order-effect check only, and it is separate from the accuracy validity. A run that did not complete or a breached budget is a fact about one run that no order effect explains, so either grades `fail` whatever the validity and whether or not criteria are published. Otherwise the grade is `ungraded` when the measurement is invalid, `no_criteria_published` without criteria or budget, `fail` when a criterion is unmet, and `pass`. Criteria hold the point statistic; the interval is reported beside it.

Every value is observed on the recorded runner for the declared workload. The section assumes no price, capacity or other deployment, and its limitations say so, together with thin conditions (fewer than 10 completed runs) and a missing tolerance. Measurement sets are content-addressed, not signed: an operator could measure twice under one receipt and publish the faster set, and the limitations say that too. Residual confounders it does not control: host noise between runs, thermal state, and carryover between conditions in a crossover beyond the first-run check.

## Control suites

Three suites validate the scorer itself (#1640 work package D). All run over `internal/usecase/benchcore/controls/known-outcome-v1.json`, whose expected cells were written from the scoring rules above:

- `benchcore-known-outcome`: 15 cases. Correct, missing-positive, noisy (closed and open world), unsupported, failed, abstained, incomplete, truncated, alias, case-sensitive value and out-of-scope kind reproduce their expected cells; a non-canonical identity key, a duplicate subject and an unknown state are refused.
- `benchcore-identity-invariance`: renaming the engine and reversing observation, finding and truth order changes no cell.
- `benchcore-oracle-isolation` (from revision 2): each case is scored against its truth and against a second truth version with positive and negative labels swapped. The normalized observations must stay byte-identical before and after both scorings, and the swap must have exactly its implied effect on every cell: true positives trade with false positives, false negatives with true negatives, the positives are those of the swapped truth, and every label-independent state stays put. Each suite runs over its own decoded copy of the fixture, so a scorer that changed its inputs in one suite cannot hide it from the next.

The access-denial half runs through the CLI (`TestTheAdapterStepCannotReachTheOracle`). The adapter step, `observe-scabench`, runs from a copy of the repository layout in which the oracle, at the path the corpus keeps it, is in turn a faithful copy, rewritten, unreadable and absent, over observations that also report not-affected relations. Its output is byte-identical every time, so it neither reads the oracle at its corpus path nor shapes findings by it. A runtime test cannot reach an oracle compiled into the binary or found through the source tree, so a static guard (`TestTheObservePathNeverNamesTheOracle`) parses the observe command and the bridge's `Observation`, with every package function they call: neither names an oracle type or decoder, opens a file other than the paths passed as flags, or locates the source tree or the binary, and no `go:embed` in the SCA benchmark packages embeds the oracle. Each command accepts only its own flags, so `observe-scabench -oracle` is a usage error. The rewritten oracle yields another truth version, and `score` refuses it because the manifest froze the original.

The manifest freezes the fixture digest and the expected-outcome digest. A suite run against any other fixture fails. A caller cannot supply control results: `BindScorecard` runs the suites.

## Closure and publication

Work package G turns the artefacts above into an automated closure decision and a reproducible publication. The code is in `internal/usecase/benchcore/publication`, outside the core package: the scorer digest covers every source file of the core, and closure and publication change no score, so they change no scorer identity. Neither command runs an engine.

### Single-engine evaluation

Each adapter evaluates one engine at a time. For the SCA adapter, with `E` one engine id the profile enrolls:

```bash
synapse-benchcore observe-scabench -observations observation-set.json -manifest $M -profile $P -engine E > E.json
synapse-benchcore scorecard -manifest $M -receipt receipt.json -truth truth.json -observations E.json > artefacts/reports/E.json
```

Nothing in this path launches the owned engine or any other engine: `observe-scabench` converts the captured observations of the named engine only, and `scorecard` reads only that engine's observations. `compare` is the only command that reads more than one engine's report, and only the reports it is given.

### Artefact directory

`closure` and `publish` read one directory. Every file in it is a JSON document in one of five subdirectories; any other file or a document that does not decode is an artefact problem, and a symbolic link is refused.

| Directory | Holds |
| --- | --- |
| `manifests/` | every earlier revision of the manifest, back to revision 1 |
| `truth/` | the frozen truth set of each profile that has reports or comparisons |
| `reports/` | the closure evidence: exactly one standalone report per enrolled engine and profile |
| `comparison-inputs/` | further reports only a comparison uses, such as a regression baseline |
| `comparisons/` | comparison documents written by `compare` |

### Closure evaluation

`synapse-benchcore closure -manifest M -artefacts DIR` writes the closure report (`-format markdown` for a reader). It accepts no control result, scorecard or claim from the directory; it computes or recomputes each one:

- **Control suites.** It runs every suite the manifest names. A suite that fails, or a manifest that names none, blocks closure.
- **Succession.** It walks `supersedes` back to revision 1 through `manifests/` and runs `ValidateSuccession` on every step. It also requires a change line naming a required work package that a revision makes not required (`work package X`), a lane that a revision removes or downgrades (`lane X`), and a kept profile that loses an enrolled engine, a declared capability or a work package (the profile id). A predecessor that is not supplied, an invalid step or a manifest outside the chain leaves the chain `unverified`, which blocks closure. Disclosed removals and downgrades are listed as `scope_reductions`: closing a reduced revision is not closing the scope an earlier revision declared.
- **Work packages.** A required work package that no required profile and no control suite names is `not_entered` and blocks closure.
- **Reports.** Each report in `reports/` must pass `ValidateReport` against the manifest, be held to the profile's truth set in `truth/` (its truth support and the units and positives on every subject), carry a valid measurement, and, when the profile enters work package F with an operational protocol, a valid measurement set. A report for a profile whose own or lane authorization is `not_obtained` is refused. Two reports for one engine and profile are refused, so a run cannot be chosen after its result is known.
- **Comparisons.** Each comparison is recomputed with `Compare` from the reports it names and the truth set, and accepted only when the result is byte-identical. Every multi-engine participant and every regression candidate must be its engine's report in `reports/`; only a regression baseline may come from `comparison-inputs/`, so a comparison cannot use a run chosen after its result is known. A comparison input that no verified comparison uses is an artefact problem.
- **Lanes.** A required lane that names no profile, or holds a profile that is not executed, blocks closure, whatever that profile's own disposition.
- **Names.** An enrolled engine, adapter or scored component id shorter than three characters, or one the neutral labels would contain (`engine`, `engine-2`), is refused before anything is evaluated (exit 1).

Each enrolled engine gets an evidence state, and each profile a status:

| Engine evidence | When |
| --- | --- |
| `valid` | its one report passes every check; it then carries its grade and a quality of `passed`, `failed_quality` or `descriptive` |
| `invalid` | its report fails a check, it has more than one report, or a report exists for a profile that may not execute |
| `not_executed` | no report was supplied |
| `blocked` | no report was supplied and the profile's or a lane's authorization is `not_obtained` |

| Profile status | When |
| --- | --- |
| `passed` | every engine is valid, every accuracy grade passes, and every measured performance grade passes |
| `failed_quality` | every engine is valid and an accuracy or measured performance grade fails |
| `descriptive` | every engine is valid, none fails, and some grade is `descriptive` or `no_criteria_published` |
| `not_executed`, `blocked`, `invalid` | the worst engine evidence, in the order invalid, blocked, not executed |

Closure is `closed` only when every control suite passes, the succession chain is verified, every required work package is entered, every required profile is `passed`, `failed_quality` or `descriptive` (and the core's `ClosureStatus` agrees), and no artefact has a problem. Otherwise it is `blocked` and `reasons` lists every cause. An engine that fails its criteria is a valid result and never blocks closure. The report is content-addressed: the same manifest and artefacts give the same id whatever the file order and names, except that an artefact problem names its path. Each engine appears under a neutral label (`engine-1`, `engine-2`, ... in engine id order) beside its enrollment identity.

### Claims guard

A comparative sentence is generated only for a difference that `compare` decided `superior`, `noninferior` or `equivalent`, with its interval and favored side, in a comparison that the closure evaluation reproduced, whose status is `complete` and whose profile preregisters a comparison plan. Every other comparison yields one statement that begins "No comparative claim:" and gives the reason. No overall winner is named, and the publication states that it makes no market-readiness claim, because the manifest defines no market-readiness criterion.

### Publication bundle

`synapse-benchcore publish -manifest M -artefacts DIR -out NEW_DIR` writes the bundle to a directory that must not exist; `-tar FILE` writes a POSIX ustar archive to a file that must not exist. The bundle is built whether or not closure is blocked, and says which.

| Path | Content |
| --- | --- |
| `README.md` | closure status, closure report id, manifest digest and an index |
| `closure-manifest.json` | the manifest as supplied |
| `closure-report.json`, `closure-report.md` | the closure evaluation |
| `methodology.md` | claim and population, scope and coverage, every profile's corpus, truth, scorer and matching identities, thresholds and their rationale, minimum support, enrollment, comparison plan and operational protocol, the scoring rules, uncertainty methods, control suites, revisions and scope reductions, and the method's limitations |
| `validity.md` | control suites, succession, identity and evidence checks and artefact problems; it carries no engine grade |
| `results.md` | each engine's grade per profile, every unmet criterion, and the gaps (unentered work packages and unexecuted profiles) |
| `claims.md` | the claims guard's output |
| `reproduction.md` | the commands that rebuild each report, the closure report and the bundle, with the digest each must produce |
| `control-receipts.json` | the control suite receipts |
| `artefacts/` | the validated reports, comparison inputs, comparisons and predecessor manifests, laid out as an artefact directory |
| `receipts/` | each report's run-start receipt |
| `rendered/` | each report and comparison as Markdown |
| `SHA256SUMS` | the SHA-256 of every other member |

Members are sorted by path. Each tar member has mode 0644, owner and group 0 with no names, and the modification time `SOURCE_DATE_EPOCH` gives (0 when unset); no document carries any other timestamp, so two builds from the same inputs are byte-identical. Adding the truth sets to the bundle's `artefacts/truth/` and running `closure` over `artefacts/` reproduces the published closure report when the original artefacts had no problem and no report was invalid; otherwise the refused files are not published, the rebuilt report differs, and `reproduction.md` says so. `-tar` encodes the whole archive before it creates the file, so a failure leaves no partial file.

The bundle publishes no truth set and no observation, because the manifest marks neither publishable; reproduction names each by the digest `digest -kind truth` and `digest -kind observations` print. Generated Markdown names engines only by their neutral labels: every enrolled engine id, adapter id and scored component id is replaced, and `publish` refuses a bundle whose Markdown still contains one. The JSON documents keep the enrollment identities, because their ids are digests over them.

| Command | Exit 0 | Exit 3 | Exit 1 | Exit 2 |
| --- | --- | --- | --- | --- |
| `closure` | closed | blocked; the report is written | the manifest or the directory cannot be read | usage |
| `publish` | closed | blocked; the bundle is written | the manifest or the directory cannot be read, or the output exists | usage, both or neither of `-out` and `-tar`, or a `SOURCE_DATE_EPOCH` that is not an integer from 0 to 8589934591 (the ustar limit) |

## Closure manifest revisions

Revision 4 (`docs/benchmarks/closure-manifest-v4.json`) supersedes revision 3 by digest. Its one profile moves its scorer identity to version 4, because the scorer digest covers the operational protocol, the measurement set and the performance section, and publishes an operational protocol: the catalog as workload, its three images as assets by digest, `cold` and `warm` conditions at concurrency 1, 5 repetitions in a randomized order (seed 1640), setup timed separately, all seven metrics, and a 95% median interval over 10000 resamples. It publishes no criteria, no budget, no runner constraint and no order-effect tolerance, because no deployment owner has published service levels or resource ceilings for this profile, so its performance grades `no_criteria_published`. Corpus, truth, population, accuracy thresholds, enrollment and control suites are unchanged. Work package F stays `not_entered`: no required profile names it yet, and `status` does not require a measurement set.

Revision 3 (`docs/benchmarks/closure-manifest-v3.json`) supersedes revision 2 by digest. Its one profile changes only its scorer identity, to version 3, because the scorer digest covers the standalone report, the comparison and the grade's new `no_criteria_published` outcome. Corpus, truth, population, thresholds, enrollment and control suites are unchanged. The profile preregisters no comparison plan and declares no track, so comparisons on it stay `descriptive_only`: the revision publishes no margin it could not justify, and three images are too few clusters for one anyway.

Revision 2 (`docs/benchmarks/closure-manifest-v2.json`) supersedes revision 1 by digest and adds the oracle-isolation suite. Its one profile changes only its scorer identity, to version 2, because the scorer digest covers the control code; corpus, truth, population, thresholds and enrollment are unchanged, so everything below about revision 1's profile holds for revision 2. Revision 1 stays committed unchanged. Its scorer digest no longer matches the current source, so it cannot be rebuilt from it, and a scorecard bound to revision 1 with a current binary still claims `benchcore@1`: score new runs against the current revision. `ValidateSuccession` refuses a revision that drops a profile or a control suite without listing it in its changes.

### Revision 1

`docs/benchmarks/closure-manifest-v1.json` enters one profile, `sca.component-advisory.v1`: the legacy SCA oracle (91 relations on three pinned images; 1 Debian and 18 RPM positives, 72 negatives), open world, with the owned engine, Grype, Trivy and OSV-Scanner enrolled. Their declared capabilities come from the oracle's expected coverage: OSV-Scanner declares only the Debian kind. The matching policy is the bridge's identity rule (`scabench.BenchmarkKey`), identified by `scabridge.NormalizationDigest`.

The profile needs 30 positives and 30 negatives per unit kind before it grades: with n of n positives found, the one-sided 95% Clopper-Pearson lower bound on recall is 0.05^(1/n), and n = 30 keeps it at 0.905. The bound assumes independently sampled units and holds per kind; relations clustered on three images are fewer independent samples than their count. Revision 1 therefore grades every engine `descriptive` on this profile, a perfect one included.

Work packages B, E, F and G have no required profile in revision 1, so `status` reports them `not_entered` and the manifest cannot report closure. They enter through later revisions. A profile counts as executed only when every engine it enrolls has a valid scorecard bound to this manifest's digest whose id matches its content. Scorecards are content-addressed, not signed: `status` checks that they are consistent with the manifest; `verify` recomputes a scorecard from its receipt, truth and observations and fails unless the id matches.

`TestClosureManifestIsFrozen` rebuilds the current revision from the committed oracle, catalog, matching policy and control fixture, and a scorer digest over every non-test source file of the core, the SCA bridge and `scabench`'s key normalization. Changing any of them fails the test until a new revision is published with `UPDATE_CLOSURE_MANIFEST=1`.

## Running it

`synapse-benchcore` executes no scanner. It turns captured outputs into a scorecard:

```bash
M=docs/benchmarks/closure-manifest-v4.json
P=sca.component-advisory.v1
synapse-benchcore controls -manifest $M
synapse-benchcore truth-from-scabench -oracle internal/usecase/scabench/corpus/oracle.json \
  -catalog internal/usecase/scabench/corpus/catalog.json -profile $P -version oracle@same-sbom-linux-20260922 > truth.json
synapse-benchcore receipt -manifest $M -profile $P -run-key run-1 -commit "$(git rev-parse HEAD)" -runner ci > receipt.json
synapse-benchcore observe-scabench -observations observation-set.json -manifest $M -profile $P -engine owned > owned.json
synapse-benchcore score -manifest $M -receipt receipt.json -truth truth.json -observations owned.json > owned-card.json
synapse-benchcore verify -manifest $M -receipt receipt.json -truth truth.json -observations owned.json -card owned-card.json
synapse-benchcore status -manifest $M owned-card.json grype-card.json trivy-card.json osv-scanner-card.json
synapse-benchcore scorecard -manifest $M -receipt receipt.json -truth truth.json -observations owned.json > owned-report.json
synapse-benchcore scorecard -manifest $M -receipt receipt.json -truth truth.json -observations owned.json -format markdown
synapse-benchcore schedule -manifest $M -profile $P > schedule.json
# the operator's runner executes schedule.json and writes one run measurement file per run
synapse-benchcore measure -manifest $M -receipt receipt.json owned-runs/*.json > owned-set.json
synapse-benchcore scorecard -manifest $M -receipt receipt.json -truth truth.json -observations owned.json -measurements owned-set.json > owned-report.json
synapse-benchcore compare -manifest $M -truth truth.json -profile $P -mode multi-engine -engines owned,grype owned-report.json grype-report.json
synapse-benchcore compare -manifest $M -truth truth.json -profile $P -mode regression -baseline owned-previous-report.json -candidate owned-report.json
synapse-benchcore closure -manifest $M -artefacts artefacts
SOURCE_DATE_EPOCH=1700000000 synapse-benchcore publish -manifest $M -artefacts artefacts -tar bundle.tar
synapse-benchcore digest -kind observations -file owned.json
```

`observe-scabench` takes the engine's capabilities from the manifest enrollment, reads no oracle, and refuses an observation set of another catalog than the profile froze. `controls` prints the control results for inspection; `score` runs them itself. `status` takes its flags before the scorecard paths and exits 3 while the manifest is not closed; `compare` takes its flags before the report paths and exits 3 while the comparison is not complete; `measure` takes its flags before the run files; `closure` and `publish` exit 3 while closure is blocked. `digest -kind` takes `manifest`, `truth`, `observations` or `receipt`. Exit 2 is a usage error and exit 1 any other failure.

The legacy reduction in `internal/usecase/scabench` keeps running unchanged. `TestBridgeReproducesLegacyCells` scores the same observations through both, for all four engines, over a scenario with an aliased relation, a duplicated finding, an invalid purl, an incomplete run, declared-unsupported targets and a missing engine, and requires equal counts. The legacy reduction folds three core states into its own: a covered relation with no observation is legacy `incomplete` and core `abstained`, and an unmatched or unnormalizable finding is legacy `unknown` and core `unadjudicated_findings` or `unmapped`. The legacy reduction counts unnormalizable findings once per advisory; the core counts each one.

## Output equivalence for CLI performance claims

A speedup on `synapse-cli scan` counts only when the faster run did the same work. `internal/usecase/scanequivalence` checks that on paired full-scope results: the `scan --json` document from a baseline run and from a candidate run on the same input and configuration.

`Compare` normalizes both documents under a frozen policy and lists every difference. The default policy (`scan-equivalence-policy-v1`) removes only run timing and run identity: `started_at`, `finished_at`, `duration_ms`, `sealed_at`, `EvaluatedAt`, and the record timestamps `CreatedAt` and `UpdatedAt` that every finding and the SBOM carry, at any depth; `scan_id` at the root; and `findings.ID` and `findings.EngagementID`, because the CLI creates a new engagement for every run, so each finding's ID changes while its `DedupKey`, location and content stay the same. A path such as `findings.ID` removes that key only there, so a vulnerability's `ID` is still compared. Every other field is compared, including tool versions, the advisory snapshot and the manifest, because a pair run on different inputs is not a paired comparison. Arrays are multisets, so the order records come out in does not matter but their multiplicity does. A data-flow trace's `steps` and a vulnerability's dependency `Path` keep their order. Each difference names its dimension (`records`, `coverage`, `exclusions`, `truncation`, `errors`, `status`, `inputs`), path, kind (`dropped`, `added`, `changed`), counts on each side and an element digest. A dropped record, a changed location, a coverage or status change, an additional skipped input and an omitted analysis dimension all make the pair not equivalent. The policy digest is recorded with the result, so a policy changed after reading either result is visible.

`Assess` applies the check to a study: the policy and a performance criterion frozen before any run is read, then one or more inputs, each with its paired runs. The criterion is stated on wall time as the largest median ratio of candidate over baseline per input, with at least three eligible pairs per input.

- A pair is eligible only when both runs completed with a positive wall time, the baseline result names at least one engine outcome, and the two results are equivalent. An incomplete pair is kept with its reason. A non-equivalent pair is listed under `reduced_work` with its differences and never counts towards a speedup.
- Every pair keeps both sides' full costs: wall seconds, CPU seconds and peak RSS when measured, and output bytes. For eligible pairs each input reports the median and range of every paired difference.
- The decision is `claimed` only when an `original` input and a separate `panel` input were both measured (a panel whose normalized baseline result equals an original input's is a copy, not a panel; a copy of the original's files scanned at another path reports a different `target` and is not detected, so a panel's independence still has to be checked by whoever assembles the study) and every input has the required eligible pairs, no non-equivalent pair and a median ratio within the criterion. Otherwise it is `unmeasured` with the reasons, and the baseline stays the reference.
