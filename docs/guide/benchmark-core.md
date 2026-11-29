# Engine-neutral benchmark core

The benchmark core (`internal/usecase/benchcore`, #1640) scores any engine that an adapter can describe, through one scorer that never sees which engine produced the observations. It replaces engine-specific floors with absolute criteria that every enrolled engine is graded against the same way.

## Documents

| Document | Schema | Who writes it |
| --- | --- | --- |
| Closure manifest | `synapse-benchmark-closure-manifest-v1` | maintainers, before any run; current revision `docs/benchmarks/closure-manifest-v3.json`, earlier ones kept unchanged |
| Truth set | `synapse-benchmark-truth-v1` | the oracle owner; subjects with digests, labels, provenance, alternate identities |
| Observation | `synapse-benchmark-observation-v1` | an adapter, per engine and subject; no label, count or verdict field |
| Run-start receipt | `synapse-benchmark-run-start-receipt-v1` | the runner, before scoring |
| Scorecard | `synapse-benchmark-scorecard-v1` | the core only |
| Standalone report | `synapse-benchmark-standalone-report-v1` | the core only, through `scorecard` |
| Comparison | `synapse-benchmark-comparison-v1` | the core only, through `compare` |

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
- performance as `not_measured`: observations carry no duration, resource or cost fields yet (work package F).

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

A claim never substitutes for the absolute criteria: superiority or noninferiority is withheld unless the favored side passes, and equivalence unless both do. No overall winner is named. A plan needs at least 20 clusters, between 1000 and 20000 resamples, a noninferiority margin in (0, 1) and margins of at most six decimals, because bounds are rounded to six decimals before the decision. Duration, resource, data and cost budgets are not recorded by observations, so the comparison does not check that they were comparable.

## Control suites

Three suites validate the scorer itself (#1640 work package D). All run over `internal/usecase/benchcore/controls/known-outcome-v1.json`, whose expected cells were written from the scoring rules above:

- `benchcore-known-outcome`: 15 cases. Correct, missing-positive, noisy (closed and open world), unsupported, failed, abstained, incomplete, truncated, alias, case-sensitive value and out-of-scope kind reproduce their expected cells; a non-canonical identity key, a duplicate subject and an unknown state are refused.
- `benchcore-identity-invariance`: renaming the engine and reversing observation, finding and truth order changes no cell.
- `benchcore-oracle-isolation` (from revision 2): each case is scored against its truth and against a second truth version with positive and negative labels swapped. The normalized observations must stay byte-identical before and after both scorings, and the swap must have exactly its implied effect on every cell: true positives trade with false positives, false negatives with true negatives, the positives are those of the swapped truth, and every label-independent state stays put. Each suite runs over its own decoded copy of the fixture, so a scorer that changed its inputs in one suite cannot hide it from the next.

The access-denial half runs through the CLI (`TestTheAdapterStepCannotReachTheOracle`). The adapter step, `observe-scabench`, runs from a copy of the repository layout in which the oracle, at the path the corpus keeps it, is in turn a faithful copy, rewritten, unreadable and absent, over observations that also report not-affected relations. Its output is byte-identical every time, so it neither reads the oracle at its corpus path nor shapes findings by it. A runtime test cannot reach an oracle compiled into the binary or found through the source tree, so a static guard (`TestTheObservePathNeverNamesTheOracle`) parses the observe command and the bridge's `Observation`, with every package function they call: neither names an oracle type or decoder, opens a file other than the paths passed as flags, or locates the source tree or the binary, and no `go:embed` in the SCA benchmark packages embeds the oracle. Each command accepts only its own flags, so `observe-scabench -oracle` is a usage error. The rewritten oracle yields another truth version, and `score` refuses it because the manifest froze the original.

The manifest freezes the fixture digest and the expected-outcome digest. A suite run against any other fixture fails. A caller cannot supply control results: `BindScorecard` runs the suites.

## Closure manifest revisions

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
M=docs/benchmarks/closure-manifest-v3.json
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
synapse-benchcore compare -manifest $M -truth truth.json -profile $P -mode multi-engine -engines owned,grype owned-report.json grype-report.json
synapse-benchcore compare -manifest $M -truth truth.json -profile $P -mode regression -baseline owned-previous-report.json -candidate owned-report.json
```

`observe-scabench` takes the engine's capabilities from the manifest enrollment, reads no oracle, and refuses an observation set of another catalog than the profile froze. `controls` prints the control results for inspection; `score` runs them itself. `status` takes its flags before the scorecard paths and exits 3 while the manifest is not closed; `compare` takes its flags before the report paths and exits 3 while the comparison is not complete. Exit 2 is a usage error and exit 1 any other failure.

The legacy reduction in `internal/usecase/scabench` keeps running unchanged. `TestBridgeReproducesLegacyCells` scores the same observations through both, for all four engines, over a scenario with an aliased relation, a duplicated finding, an invalid purl, an incomplete run, declared-unsupported targets and a missing engine, and requires equal counts. The legacy reduction folds three core states into its own: a covered relation with no observation is legacy `incomplete` and core `abstained`, and an unmatched or unnormalizable finding is legacy `unknown` and core `unadjudicated_findings` or `unmapped`. The legacy reduction counts unnormalizable findings once per advisory; the core counts each one.
