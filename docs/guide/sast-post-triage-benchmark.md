# SAST post-triage benchmark

The required sast-benchmark.yml job measures post-triage precision against the
[Securibench Micro](https://github.com/too4words/securibench-micro) answer key. It builds the historical Synapse scanner at the pinned
BASELINE_SOURCE_SHA and the current scanner at the routed source SHA, then runs
both against the same pinned public corpus. The job requires a real named test pass,
a precision improvement over the historical report, the per-CWE floors, no recall
regression, no newly lost true case, and a nonempty scorecard artifact. It runs on
fork pull requests as well as same-repository changes; the aggregate fails if it
is skipped or has no artifact.

## Fresh deterministic proof triage

Each scanner first exports a fresh blinded proposal packet. The workflow creates
an ephemeral 32-byte packet salt on the runner; it does not need a repository
secret. Only the packet is given to scripts/sast_proof_verifier.py, which checks
every proposal with the narrow scripts/sast_proof_gate.py grammar. It rejects a
finding only when it proves that the identified sink is within a literal
if (false) body. Ambiguous or unsupported syntax stays confirmed. The verifier
does not read the corpus answer key. Its complete decision set, source policy
digests, packet digest, and response digest are replayed by the Go scorecard
against a second fresh scan. The current scan compares against a report measured
from the pinned historical scanner during the same job.

The workflow uploads only the two scorecards and proof counts. Packets, responses,
verdicts, scanner binaries, and the salt remain in runner temporary storage.
Local replay outputs belong under .git/taurus/, outside the tracked source tree.
The proof verifier is identified as syntactic-proof-v1. It does not claim to
reproduce an earlier model-assisted run.

The last hosted scorecards measured CWE-79
precision from 0.750 (78 TP, 26 FP) on the historical scanner to 0.788
(78 TP, 21 FP) on the candidate, with recall 0.629 in both and zero proven
rejections. The gain therefore comes from scanner behavior, not the proof
verifier. A future change must earn its own fresh CI result.

## Optional model audit

scripts/sast_offline_verifier.py remains available for an optional local model
audit. Its model decisions do not satisfy the required deterministic proof gate.
Keep raw model exchanges, transcripts, attestation, verdicts, and reports under
`.git/taurus/`; they are not committed benchmark inputs or required CI artifacts.
The previous model-assisted capture is retained locally at
.git/taurus/sast-post-triage-artifacts. Do not treat it as the result of the
required deterministic proof job.

## Semgrep CE comparison

The separate hosted Securibench scorecard runs Semgrep CE from a pinned image
and a pinned local rules revision without runtime network access. Its SARIF is
required for the comparator and retained with source/tool metadata. Semgrep
scores are comparison data; the owned scanner's ratchet is evaluated against
the independent Securibench answer key.

## Per-language panel replay

`sastbench.ReplayPanels` scores recorded engine decisions against adjudicated
labels, one language panel at a time. Panels with different input populations,
such as the Python and Java panels, are never pooled. The input is a
`synapse-sast-panel-replay-v1` document: each panel names its language, its
label source, its labelled cases (id, property such as a CWE, `positive` or
`negative`) and the recorded decisions (`flagged`, `not_flagged` or
`unsupported`).

The scoring unit is one adjudicated case, and each case lands in exactly one
bucket:

| Case | Bucket |
| --- | --- |
| positive, flagged | TP |
| positive, not flagged | FN |
| negative, flagged | FP |
| negative, not flagged | TN |
| decision `unsupported` | unsupported |
| no decision recorded | missing |

Precision is TP over TP plus FP. Recall is TP over every labelled positive, so a
missing or unsupported positive lowers recall without becoming a TP or an FN.
F1 is the harmonic mean of the two. A ratio with no denominator is reported as
`null` and listed in `undefined`, never as 0 or 1. Each panel reports totals and
one cell per property, with both denominators and the label source.

A case decided twice with the same decision counts once and is reported in
`duplicate_decisions`. A case decided twice with different decisions, a
decision for a case the panel does not label, and two panels for one language
are refused. The result does not depend on the order of panels, cases or
decisions.

Run the replay with the benchmark command. It reads the document from
`-input` or standard input, writes the report to `-output` or standard output,
and never runs the engine:

```bash
synapse-bench -mode sast-panel-replay -input panels.json -output report.json
```

The report is a `synapse-sast-panel-report-v1` document with one entry per
language panel. The input is refused, and no output file is written, when a
member name is unknown, repeats within one object, differs from a known name
only in case, or is followed by more data. `encoding/json` would otherwise let
the last of two such names win and read one document two ways.

`internal/usecase/sastbench/testdata/panel-replay-synthetic.json` is a
synthetic fixture that exercises every bucket. It is not the archived
assessment panel; replaying that panel needs its sanitized observations and
adjudicated labels in this format.

`TestPanelReplayFromEngineDecisions` in `internal/infrastructure/tools/sast`
runs the owned engine over a sanitized Python and Java fixture and replays its
decisions. A case is `flagged` when a security finding with its CWE lands in
its file, and otherwise `unsupported` when no security rule that runs on its
language covers its property. Generic rules run on every language, so their
properties count even though the coverage report lists only language-specific
ones. Each fixture case carries the reviewer's frozen label
and the engine decision the test pins, and each panel's totals must equal the
counts those imply. A rule change that flips one decision fails the test and
names the case; when the change is intended, updating that case's pinned
decision is the whole update. The negatives include
safe inputs that rules have reported, such as a shell string built with
`shlex.quote`, an MD5 digest declared `usedforsecurity=False` and a SQL string
built from a `static final` constant; the fixture marks each one a rule still
reports as a known false positive.
