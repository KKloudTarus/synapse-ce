# Project code quality

[Documentation home](README.md) · Next: [Governed assessments](governed-assessment-workflows.md)

A **Project** is a long-lived code-quality identity that accumulates analysis history. It is a separate
aggregate from an [Engagement](governed-assessment-workflows.md), which is a time-bounded security
assessment. Neither owns the other, and both can invoke the same analysis pipeline.

Use a Project when you want to track a codebase over time: issues, security hotspots, measures, ratings,
duplication, coverage, and a quality gate that can block a merge.

![Code Quality project portfolio showing the empty state and project creation action](assets/ui/desktop_code-quality.webp)

*The Code Quality portfolio keeps long-lived projects separate from time-bounded engagements. This sanitized local view contains no repository or customer data.*

## Analyses

An analysis is one deterministic run against a revision. Create one, then read its results:

```
POST /api/v1/projects                                   create a project
POST /api/v1/projects/{key}/analyses                     start an analysis
GET  /api/v1/projects/{key}/analysis-status               poll progress
GET  /api/v1/projects/{key}/analyses                     list history
GET  /api/v1/projects/{key}/analyses/{id}                one analysis
```

Analysis history is append-only, so a rating change is always attributable to a specific run.
`SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT` bounds how long the server waits for completion.

### Source code views

Uploaded project sources land in `SYNAPSE_PROJECT_UPLOAD_DIR`. When an analysis has retainable source,
the dashboard can render annotated code:

```
GET  /api/v1/projects/{key}/analyses/{id}/code/files      inventory
GET  /api/v1/projects/{key}/analyses/{id}/code/file       one file
GET  /api/v1/projects/{key}/analyses/{id}/code/diff       new-code diff
POST /api/v1/projects/{key}/analyses/{id}/source          publish source
```

Upgrade all API replicas before deploying the web client. The Code page requires support for
`include_withheld`. An older API rejects the request and the page stays closed because that API can return
restricted diff text. If you need to roll back the API, restrict access to project source and analysis routes
until the fixed API is available again.

Both versions of a file must qualify for the diff. The server checks the old contents at the base revision
independently of the current inventory, including for moves and deletions. A Terraform file recognized as
code in the base revision keeps its diff after deletion. Without base inventory evidence, only recognized
source code extensions qualify for the old side. Both paths must also pass the retention policy.

The Code page lists withheld files as changed and explains why the content is hidden. The `code/files`
endpoint includes them with `include_withheld=true`. The analysis preserves line numbers for new-code measures.

For older analyses and pipeline imports, the server checks diff lines against the retained versions of the
file. The diff stays hidden if those versions are missing or the lines do not match. This check does not erase
data stored by older releases.

Only files the analysis listed as retainable are accepted. `synapse-cli publish-source` uploads the
source files an existing analysis listed, so the console can annotate code; it does not upload
findings. To record a pipeline's scan result as an analysis, use
[`synapse-cli scan --server`](cli.md#push-results-to-the-console), which posts the result to
`POST /api/v1/projects/{key}/analyses/import` and marks the analysis `origin: ci`.

## Issues

An issue is a maintainability or reliability finding tracked across analyses. Its lifecycle is a closed
set of human transitions:

| Status | Meaning |
| --- | --- |
| `open` | Newly reported, not yet triaged |
| `confirmed` | A reviewer agrees it is real |
| `accepted` | Knowingly retained; no longer counted as new debt |
| `false_positive` | Not a real defect |
| `wont_fix` | Real, but deliberately not being fixed |
| `fixed` | Resolved and no longer detected |

```
GET  /api/v1/projects/{key}/issues
GET  /api/v1/projects/{key}/issues/{id}
GET  /api/v1/projects/{key}/issues/{id}/history
POST /api/v1/projects/{key}/issues/{id}/transitions
```

The list covers every issue the project has recorded. Add `?branch=<name>` to list only the issues in
that branch's latest analysis, with the file, line, severity and new-code state from that analysis. The
status is shared: an issue accepted on one branch is accepted on every branch that has it. A branch
without an analysis returns an empty list. When the analysis is older than issue tracking, `untracked` in the
response says how many of its issues cannot be listed. A paging cursor stops working when a newer analysis of the
branch completes; start again from the first page.

Every transition is recorded, so `history` explains how an issue reached its current status and who
decided.

## Security hotspots

A hotspot is security-sensitive code that requires a human judgment rather than an automatic verdict.
Its review lifecycle is deliberately separate from issues:

| Status | Meaning |
| --- | --- |
| `to_review` | Awaiting a reviewer |
| `acknowledged` | Reviewed, needs follow-up work |
| `safe` | Reviewed and judged not exploitable in this context |
| `fixed` | Changed so the sensitive pattern is gone |

```
GET  /api/v1/projects/{key}/hotspots?status=to_review&severity=high
GET  /api/v1/projects/{key}/hotspots/{id}
GET  /api/v1/projects/{key}/hotspots/{id}/history
POST /api/v1/projects/{key}/hotspots/{id}/transitions
```

Hotspots are never auto-resolved. `to_review` is the honest default, and the
`new_security_hotspots_reviewed` gate condition can require reviews on new code before a merge.

## Measures, ratings, and overview

```
GET /api/v1/projects/{key}/overview     current ratings and headline measures
GET /api/v1/projects/{key}/measures     latest measures for one path, with paginated children
GET /api/v1/projects/{key}/analyses/{analysisID}/behavioral-hotspots
                                        ranked files from one immutable analysis
```

`overview` and `measures` accept `?branch=<name>` and then read that branch's latest analysis. Without it
they read the latest analysis of any branch.

Measure pagination cursors are signed with `SYNAPSE_MEASURE_CURSOR_SECRET`, which is required in
production. Ratings are A–E grades for security, reliability, and maintainability, computed
deterministically from stored findings.

Issue counts and remediation effort in the measures count each issue once. In releases up to v0.5.0, a full
scan counted issues from the code-quality report (rule engine and duplication check) twice there, while the
issue list, ratings and gate were correct. Stored analyses are immutable and keep the inflated numbers, so
run a new analysis to get the correct ones. The drop between the two is a correction, not an improvement in
the code. The measures cover rule-based findings only, so dependency vulnerabilities appear in the issue
list but not here. Severity counts in the measures include security hotspots.

Each grade names the checks it depends on. Maintainability needs the duplication walk and the structural
check; reliability needs the structural and bug checks; security needs the structural check, next to the
rule engines that run on every analysis. When a required check did not run, the analysis `rating.gaps`
lists the dimension and each missing check with a status: `unavailable` (for example
`confined_tool_runner_unavailable` when no sandbox runner is configured), `failed`, or `not_requested`. The stored grade is unchanged and reads as
a lower bound. When a required check is `unavailable` or `failed`, the Project overview and the measures
API report that grade, overall and on new code, as unavailable with `rating_not_available` instead of
a letter, and the analysis page marks the grade `incomplete` with a tooltip naming the missing checks
(`partial` for a check nobody requested). An `unavailable` or `failed` check marks the `code_quality`
engine coverage partial (reason `unavailable` or `engine_error`), and a quality gate with a condition
on that grade reports the analysis incomplete instead of passing. When the structural or bug check is
missing, a condition on a count of new or critical issues does the same. Without the structural check, so do
conditions on new vulnerabilities and on reviewed security hotspots. The analysis response carries
`gate.incomplete: true` and the console shows "Gate incomplete". A failed check does not fail the
scan: the rule engine, the duplication walk and every check that ran keep their findings, and the
scan records a warning naming the failed check. A check that a server deliberately did not request leaves
engine coverage and the gate unchanged. In a pushed analysis such a check is recorded as `unavailable` with
the reason `not_requested`, so it is judged as missing; see
[Push results to the console](cli.md#push-results-to-the-console). The API and worker run the structural
and bug checks through the same confined `synapse-ast` runner as complexity; complexity stays metrics-only there, so it adds
no maintainability findings. A `code_quality` engine that the scan time budget stopped
(`deadline_exceeded`) or skipped (`budget_exhausted`) ran none of its checks, so the analysis lists
duplication, structural and bugs as `unavailable` with that reason, and a gate with a condition on a
grade or a count that needs them reports the analysis incomplete.

Static analysis that stops at a file, source-byte or finding limit, meets a path it cannot read, or runs out
of scan time leaves findings out, so every count and grade built on it is a lower bound. The analysis then
carries a `security` gap for the check `static_analysis` with the reason (for example `truncated`), and the
managed gate cannot pass, whichever conditions it has. A code-quality walk that stops early is recorded the
same way as `code_quality` under maintainability and, when it can have missed findings, reliability and
security. A file that does not parse completely is not a stopped walk: its own complexity coverage gives the
reason `parse_error`, and the gate is judged on what was found. A failure the findings already prove still counts: one new critical finding fails
`new_critical <= 0` however many more there are, so that gate reads failed, not incomplete. The Project overview returns the gaps under
`latest_analysis.gaps` and reports the security grade as unavailable, unless it is already E and cannot get
worse. The Overview page names the missing checks and says that the counts are a lower bound, whatever the
gate decided. The pull request comment says the gate has no verdict and names the check. Server scans, worker scans
and CLI pushes follow the same rule. Analyses recorded before this release keep the verdict they were
stored with.

The first analysis after upgrading to a release with these checks can report structural and bug findings
that earlier analyses never looked for. They have no match in the previous analysis, so they count as new
issues once and can fail new-code gate conditions such as `new_high`. No automatic baseline exists for
newly enabled checks; triage those findings through the issue statuses above. When an analysis and its
baseline completed different checks, for example because a project mixes server scans with pushes from a
runner without `synapse-ast`, the analysis lists them in `new_code.added_checks` (their existing problems
count as new) and `new_code.dropped_checks` (their issues are missing, not fixed). The console's
Overview, Analysis and Activity pages, the CLI and the pull request comment repeat this.

A metric is reported as unavailable rather than guessed when its analyzer could not run. Complexity and
structural metrics need the `synapse-ast` sidecar; without it they degrade to Go-only counts instead of
reporting a false zero. The Coupling tab derives direct first-party dependencies for Go packages and
JavaScript/TypeScript modules from source imports. It reports afferent coupling (Ca), efferent coupling
(Ce), and instability (`Ce / (Ca + Ce)`) for each module or directory boundary. An isolated module has
no defined instability, and an incomplete dependency graph is shown as unavailable instead of zero.

Complexity is rolled up from functions to files, directories, and the project root only when the AST
report proves that each eligible file was parsed successfully. The Measures complexity view exposes the
current cyclomatic and cognitive totals, signed deltas (`Δ`) against the most recent compatible analysis,
and a measured/eligible coverage count. A negative delta is a real reduction; it is never clamped to zero.
When the previous analysis is on an unknown or incompatible source, or a file was unsupported or failed
to parse, the API returns an unavailable reason and the UI shows `—` instead of inventing a value. Each
delta carries the baseline analysis ID, timestamp, and source ref used to compute it, so a historical
analysis remains reproducible even after later scans are recorded. Legacy analyses without per-file AST
coverage remain readable, but their complexity trend is explicitly unavailable.

### How complexity is counted

Cyclomatic complexity is 1 plus one per decision point (each `if`, `else if`, loop, switch case, catch,
conditional operator) plus one per `&&` / `||` (also spelled `and` / `or`). Cognitive complexity starts
at 0 and adds:

| Construct | Adds |
| --- | --- |
| `if`, loop, `switch` / `match` / `when` / `case` (including Ruby `case ... in`), `catch` / `except` / `rescue` (including Ruby `a rescue b`), conditional operator, Swift `guard` | 1 plus the current nesting depth, and nests its body one level deeper |
| `else if` / `elif` / `elsif` / `elseif`, and the final `else` of an if chain | 1, with no nesting surcharge; the branch body sits at the same depth as the leading `if` body |
| each `&&` / `||` / `and` / `or` | 1 |

Equivalent code gives the same cognitive complexity in every supported language, except for the
differences listed below. Tests write the same functions in Python, JavaScript, TypeScript, TSX, Java,
Go, C, C++, C#, Rust, Ruby, PHP, Scala, Swift, and Kotlin and require one value per function. An `else`
block that contains an `if` (`else { if … }`, Python `else:` followed by an indented `if`) is real
nesting, so the inner `if` pays the depth surcharge.

The count differs from the published cognitive complexity definition in these ways, for every
language alike:

- Each boolean operator adds 1, rather than 1 per run of the same operator.
- A nested function is a separate function record and does not add nesting to the enclosing function. The
  same holds for lambdas, except in the languages listed in the table below.
- Jumps add nothing: `goto`, `break` or `continue` with a label, and `break 2` or `continue 2` in PHP.
  The published definition adds 1 for each.
- Recursion adds nothing. The published definition adds 1 for each function in a recursion cycle.
- Preprocessor conditionals such as `#if` and `#ifdef` add nothing themselves, but in C, C++, and C# each
  `&&` / `||` in their condition still adds 1. The published definition counts them like `if`.

Some constructs exist in only some languages, so equal intent can still score differently:

| Language | Difference |
| --- | --- |
| Go, Rust, Kotlin, Scala | No conditional operator. The usual replacement, `if a { 1 } else { 2 }`, scores 2 (if and else) where `a ? 1 : 2` scores 1. |
| Go, C, Rust | No `try`/`catch`, so error handling through return values adds only the `if` that checks the error. |
| Scala | One `catch` block with several `case` handlers adds 1; languages with one `catch` clause per exception type add 1 per clause. |
| Python | `else` on a `for`, `while`, or `try` statement adds 1. |
| Ruby | `else` after `rescue` adds nothing, although the same `else` on a Python `try` adds 1. |
| Python, Java, Ruby, Scala, C# | A lambda (in C#, only the `delegate` form) has no record of its own. Its body counts in the enclosing function, at the nesting depth of the lambda. |
| Swift | Conditions separated by a comma (`if a, b`) add nothing, although `if a && b` adds 1. |
| Rust | An `&&` that joins a `let` to the rest of a condition (`if let Some(x) = o && a`) adds nothing. |
| Swift, Rust | Swift `guard ... else` adds 1 plus nesting; Rust `let ... else` adds nothing. |
| Ruby | Statement modifiers (`work if ready`, `retry while busy`, `work rescue fallback`, `return(foo rescue 1)`) count like the block form. The parser rejects some forms such as `return(foo() rescue 1)`; the file is reported as not parsed cleanly and the enclosing method has no complexity metric. |

Cyclomatic complexity is not equalized in the same way. The default branch of a `switch` or `match`
adds 1 in Python (`case _`), Java, C, C++, C#, Rust, Scala, Swift, and Kotlin, and adds nothing in
JavaScript, TypeScript, Go `switch`, Ruby, and PHP.

A release that changes these rules changes the stored score of unchanged code. The delta between the
last analysis before such an upgrade and the first one after it is a scoring correction, not a change in
the code. The correction that made languages comparable changes cognitive scores in most languages. It
also changes cyclomatic scores in these:

| Language | Cyclomatic change |
| --- | --- |
| Ruby | Lower for `if`, `elsif`, `unless`, `while`, `when`, `rescue`, and similar keywords, which were counted twice; higher for `and` / `or` and for `case ... in` branches |
| C# | Higher for `foreach` loops and `switch` expression arms |
| Scala | Higher for `&&` / `\|\|` and `do ... while` loops |
| PHP | Higher for `and` / `or` and `match` arms |
| C++ | Higher for `and` / `or` |
| Python | Higher for `except*` |

Ruby `return(foo rescue 1)` and similar forms were not counted before; they now add 1 to both scores,
like the block form.

Cyclomatic complexity feeds the behavioral hotspot score, the high-complexity findings, and
`synapse-cli metrics --fail-on-complexity`. For these languages the hotspot order can change, and a
complexity limit or a quality gate can pass or fail differently on unchanged code. Review such limits
after the upgrade.

The **Behavioral Hotspots** tab combines static complexity with recent change frequency. For each
measured source file, `score = cyclomatic complexity × number of first-parent commits that touched the
path`; files are ranked by score, changes, complexity, and then path. The default comparison depth of
256 evaluates at most 255 commits (one revision is reserved for the boundary). History is collected
without fetching, follows the first-parent chain, treats renames as delete/add paths, and is pinned to
the analysis commit. Results may be `complete`, `partial` (some inventory files lack complexity), or
`unavailable` with a reason; missing history or AST coverage is never represented as a zero score.
Behavioral hotspots are code-maintenance signals, not the separately reviewed **Security Hotspots**, and
they do not add findings or change a quality gate.

Managed server scans require both the confined tool runner and the `synapse-ast` sidecar. Local
`synapse-cli scan --server` uploads the snapshot computed from its checked-out repository. Shallow CI
checkouts must fetch at least `SYNAPSE_PROJECT_GIT_COMPARISON_DEPTH` revisions to obtain the configured
window; Synapse never deepens or otherwise mutates the checkout itself.

## Quality gates

A gate is a named set of conditions evaluated against an analysis. Gates are managed centrally and then
bound to a project:

```
GET    /api/v1/quality-gates
POST   /api/v1/quality-gates
GET    /api/v1/quality-gates/{key}
PUT    /api/v1/quality-gates/{key}
DELETE /api/v1/quality-gates/{key}
PUT    /api/v1/projects/{key}/gate          bind a gate to a project
```

Available metrics include `new_critical`, `new_high`, `new_medium`, `new_issues`, `new_vulnerability`,
`new_secret`, `new_misconfig`, `new_coverage`, `coverage`, `new_duplication`, `duplication_density`,
`maintainability_rating`, `max_efferent_coupling`, `max_instability`, and
`new_security_hotspots_reviewed`. Coupling gate metrics use the maximum complete per-module value;
collection gaps fail closed as unmeasured conditions rather than passing a threshold.

Conditions on `new_*` metrics implement Clean as You Code: a legacy codebase can adopt a strict gate for
changed lines without first repaying all existing debt.

`coverage`, `duplication_density`, `new_coverage`, and `new_duplication` are measurements rather than
counters, and an analysis may have nothing to measure: no coverage or duplication report was supplied, the
analysis had no diff, or the diff touched no line the report knows about. A condition on one of these then fails closed and is reported as
**unmeasured** (`"unmeasured": true` in the API, `no data` in the CLI) rather than being judged against a
0 nobody computed, a `new_duplication <= 3` condition does not pass on the strength of a missing
measurement. `new_coverage` is line coverage over the lines the diff added; `new_duplication` is the share
of those lines that sit inside a duplicated block. The measures snapshot's `new_code_coverage` carries the
specific reason when it is unavailable: `no_coverage_report`, `no_changed_lines`, or
`changed_lines_not_in_report`. Analyses recorded before those reasons existed keep the single reason they
were stored with, `changed_line_coverage_not_available`.

`duplication_density` is the duplicated share of the code lines the duplication report considered. A
supplied report that considered no code line is a measured 0, and the gate, Measures, Overview, Activity,
the analysis detail card and the pull request comment all show 0%. An analysis imported without a duplication report has no
`duplication_density`, so a condition on it is unmeasured and the gate fails; Measures, Overview, Activity
and the analysis detail card show the percentage as unavailable, with `duplication_not_available` where a
reason is shown, and the pull request comment shows `n/a`. The stored `duplication` object is the zero report in both cases, so the analysis responses carry
`duplication_available` to tell them apart. Analyses evaluated before this rule keep the decision they were
stored with, but a 0 they recorded without a report is shown as unavailable. To clear an unmeasured condition, import the analysis again with its duplication report.

## Quality profiles

A profile decides which rules are active for a language and at what severity:

```
GET    /api/v1/quality-profiles
GET    /api/v1/quality-profiles/{key}
POST   /api/v1/quality-profiles/{key}/copy
POST   /api/v1/quality-profiles/{key}/activate
POST   /api/v1/quality-profiles/{key}/deactivate
POST   /api/v1/quality-profiles/{key}/severity
DELETE /api/v1/quality-profiles/{key}
PUT    /api/v1/projects/{key}/profiles/{language}
```

Built-in profiles are not edited in place. Copy one, adjust the copy, then bind it. To author new rules,
see [Code quality rule authoring](code-quality-rules.md).

## Gate the same rules in CI

The CLI runs the same analyzers without a server or database, so a pipeline can enforce the gate before
a merge:

```bash
synapse-cli gate . --new-code-only --base origin/main --coverage coverage.info
```

See the [CLI guide](cli.md#code-quality-gate-clean-as-you-code) for the gate flags, the code-health
commands, and the exit-code contract.

Next: [Governed assessments](governed-assessment-workflows.md)
