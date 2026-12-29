# Scan engine coverage

Synapse records a bounded outcome for each planned scan engine. An outcome separates
whether an engine executed from whether it fully covered its required scope. A finding
is positive evidence; complete required-engine coverage is necessary but not sufficient
to conclude that zero findings means clean. Source warnings can identify values that
remain unresolved within an engine's documented evaluation bounds.

Each outcome contains the engine name, execution (`completed`, `failed`, `timed_out`,
`cancelled`, or `not_run`), coverage (`complete`, `partial`, `unknown`, or
`not_applicable`), a closed reason code, whether the engine was required, and bounded
numeric counts. `engine_coverage` summarizes required engines only. Dependency
resolution confidence remains a separate signal and does not prove engine coverage.

The CLI, API result, asynchronous job, report, and engagement UI expose the same
server-computed facts. A finished job means the worker reached a terminal state; it
does not mean every engine completed. Results which include retained prior findings
are labelled as such.

After scan execution, publication has one bounded ten-second window to seal and
persist a supported partial result. This allows completed work and partial coverage
to survive an exhausted scan budget. Caller cancellation or worker lease loss still
cancels publication; the window does not extend analyzer execution.

Fatal core failures return an error together with the available attempt diagnostics.
Failed asynchronous jobs retain engine outcomes and coverage. Earlier positive
observations remain available on the returned attempt, but that attempt does not
replace the latest published result or establish sealed coverage proof.

For CI, the established `--fail-on` severity gate remains the default. Add
`--require-complete` when a pipeline must also reject partial or unknown coverage. The
report is emitted before either gate determines the exit code, so the result remains
available for inspection even when a gate fails. With `--json`, the CLI also ends the run
with a summary on stderr, read from these outcomes rather than from warning text: each
required engine that did not complete, its execution and reason, the engines excluded on
purpose, and the source warnings in full.

## SBOM inventory reuse

Inventory caching does not cache advisory matching. A reused SBOM keeps its actual
producer provenance and is matched against the advisory data available to that scan.
Changing producers cannot relabel a cached inventory as another producer's output.

The owned producer bypasses inventory reuse for Maven trees, whose resolution can
change through an external local repository or fetcher without changing the target.
Syft identity includes executable contents and the effective configuration loaded
through the same runner used for generation. Unidentifiable or mutable external
inputs bypass both cache lookup and storage; generation still runs. With a sandbox
runner, use an absolute Syft path to identify its executable rather than assuming
the host and sandbox resolve a bare PATH name identically.

## Lockfile digests

A component carries the artifact digests its lockfiles record. When several lockfiles pin one package
version and record different digests for one algorithm, the component carries none for that algorithm,
whichever lockfile the scan reads first. Different digests can mean a changed or wrong artifact, so compare
the lockfiles in the component's locations. The scan gives no warning for this, because the inventory itself
is complete. With `SYNAPSE_SBOM_PRODUCER=syft`, a digest that Syft leaves out is filled from the lockfiles
under the same rule. A version that one lockfile splits into several graph nodes, such as pnpm peer variants
or Bun copies, keeps that lockfile's digest on those nodes.

A Python lockfile lists one digest for each file of a release, and two lockfiles can list different files.
The component carries the smallest digest that all of them list. If they have no file in common, it carries
none, although no file has two different digests.

For registry packages in `uv.lock`, the scan reads the hashes of the source distribution (`sdist`) and
the wheels. If two registries supply the same package version, the scan compares their hashes as it would
for two lockfiles. Missing or malformed hashes leave the package in the inventory. The scan does not
download the files or verify their contents.

A `mix.lock` entry has two checksums. The component carries the last one, the SHA-256 of the archive that Hex
serves. The first one covers files inside the archive and is not reported, so an entry that has only that one,
from an old version of Hex, gives no digest. When two entries of one `mix.lock` name the same package version
and disagree, the component carries none.

## Declared requests on dependency links

A dependency row records the version a parent requested for each target beside the
resolved version. `RequestedRanges` maps each target to its declared request, and a
pnpm project row adds `Declarations`: one entry per importer declaration, with the
declared name, the manifest group (`dependencies`, `devDependencies`,
`optionalDependencies`), the resolved target and the literal request. Two declarations
that select one package, such as an alias beside the package's own name, stay separate
entries. `RequestedRanges` names a target only when all its declarations agree.

Only version requests are exported: ranges, exact versions, dist-tags and `npm:`
registry aliases. A `link:`, `file:` or `workspace:` path, a git or tarball URL and a
hosted shorthand still resolve to their target, but the declaration carries no request,
so a local path or a URL holding credentials never reaches an export. A declaration
whose lock records no specifier carries no request either.

The CycloneDX dependency row carries only its endpoints (`ref` and `dependsOn`).
Requests and declarations are in the native JSON result only.
An [offline measurement](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/evidence/pnpm-direct-requests/README.md)
reconciles both exports with the pinned frontend lockfile.

## Ruby gem platform builds

A Gemfile.lock can lock several builds of one gem version, such as the source build
`nokogiri (1.19.5)` and the precompiled `nokogiri (1.19.5-x86_64-linux-musl)`. Each build
is its own component, keyed by its locked version with the platform suffix, and keeps the
dependencies listed under it. Only the source build of nokogiri depends on
`mini_portile2`.

A dependency line names a gem, not a build. When that gem has several locked builds, the
edge goes to one of them, in this order:

1. the build for the same platform as the dependent build;
2. otherwise the generic `ruby` build, the one without a platform suffix;
3. otherwise the only build, when the gem has one;
4. otherwise every build, because the lockfile does not say which one applies, when the
   gem has at most 64 builds and the scan has added at most 100,000 edges this way;
5. otherwise the first build in version order.

Rule 5 keeps the work linear in the lockfile size. A scanned lockfile is untrusted, and
linking every dependent build to every build of its dependency is quadratic: 6,000 builds
of a gem depending on a gem with 6,000 builds would make 36 million edges. The
limit of 64 leaves room for gems with many platform builds: `sass-embedded` 1.77.8 has 27.
When rule 5 applies, the scan warns with the number of such dependencies and the names of
the gems, and reports partial inventory coverage. A build that several lockfiles hold counts
once.

The order of entries in the lockfile does not change the result. The same edges reach
dependency paths, the CycloneDX export and the SPDX 2.3 export.

## Maven profiles, version ranges and mirrors

The owned Maven parser evaluates `<profiles>` as Maven 3 does for a build. Active
profiles are injected into each POM before inheritance, in declaration order, so their
properties, dependencies, managed dependencies and repositories shape the effective
model the same way. The build-side inputs come from the project's `.mvn/maven.config`
(`-P`, `-D`), searched from the module up to the scan root, then
`SYNAPSE_MAVEN_PROFILES`, `SYNAPSE_MAVEN_PROPERTIES` and the `<activeProfiles>` of the
operator's settings.xml.

| Activation | Static decision |
| --- | --- |
| `activeByDefault` | Active when no other profile of the same POM is active. Possibly active when another profile of that POM is only possibly active. |
| `<property>` | Decided against the known `-D` properties, with `!name` and `!value` negation. POM `<properties>` never activate a profile. A JVM or environment property (`java.*`, `os.*`, `user.*`, `env.*`, ...) is undecidable. |
| `<file>` | Decided against the checked-out tree, relative to the project directory, with `${basedir}` expanded. An absolute path, another property, or a path outside the scan root is undecidable. |
| `<jdk>`, `<os>` | Undecidable: they describe the machine that runs the build. |
| `-P id`, `!id` | Explicit activation and deactivation, applied to the project and its parent POMs only, never to a dependency's POM. |

Conditions inside one `<activation>` are combined with AND. A profile whose activation
is undecidable is reported as possibly active. The determined tree is resolved first,
without any possibly active profile, so a conditional declaration never displaces the
version the build ships when the profile is off. The profile's dependencies are then
walked on their own and added; one that names an artifact the determined tree holds at
another version, at the same depth or nearer the root, is reported beside it. Its
property and dependencyManagement overrides are not applied to the other dependencies.
Each possibly active profile, including one in a dependency's POM, and each inactive
profile of the project that declares dependencies, is stated in the source warnings.

A child POM's dependency, or one its active profile declares, replaces the parent's
entry for the same artifact, type and classifier.

A version range (`[1.0,2.0)`, `(,1.0]`, `[1.5,)`, `(1.0,1.2),(1.2,2.0]`) resolves to
the highest release version it contains, read from `maven-metadata.xml` of the
project's repositories and Central through the same fetcher, mirrors and address
policy as POM fetches. SNAPSHOT versions are never selected. A hard pin `[1.2]` needs
no metadata. Advisories match the resolved version; the edge into the component keeps
the declared range in `RequestedRanges`. A range on a `<parent>` or a BOM import
resolves the same way. Offline, without metadata, when any repository could not be
asked for its metadata, or with no version in range, the component is unresolved: it
is left out of the inventory, never replaced by its lower bound or by the highest
version a partial answer lists, and the range is named in the source warnings.

Mirrors come from the operator's settings.xml (`SYNAPSE_MAVEN_SETTINGS`, otherwise
`~/.m2/settings.xml`). A mirrored repository is fetched from the mirror only. No
repository credential is read or sent. A repository or mirror that answers 401 is
stated and not asked again.

## Passive DAST evidence

A source-map finding requires captured source-map content from a served, nonempty
response. New public-artifact proofs use version 3. Stored versions 1 and 2
remain verifiable under their original rules. The configured-authentication check
matches only its explicit marker in the captured response.

## Infrastructure-as-code capability gaps

The `iac` engine reports partial coverage when a capability could not evaluate its input,
separately from whether the engine executed. A Helm chart that was not rendered is
reported as `unrendered_charts`; a Kustomize overlay that was not rendered is reported as
`analysis_incomplete` with the unassessed input count. Both cases carry a reason naming
what to enable, and the raw manifests behind them are still scanned, so the findings that
were available remain. A file whose Kubernetes `List` holds an item that could not be read, or a
Kubernetes object whose aliases take more work to read than the file size allows, is also counted as
`analysis_incomplete`, with a reason that names the file. Execution completing never implies that
every input was assessed.

The stored result lists up to 200 unprocessed charts and overlays in `iac_unprocessed_inputs`.
Each entry gives the directory relative to the scan root, the kind (`helm_chart` or
`kustomization`), the reason recorded during the scan, and `scope: image_filesystem` for
inputs inside a container image.

At the cap, the console and CLI show `200+`. The `unrendered_charts` count can include
charts beyond the first 200 names. The `files_unscanned` count covers both unprocessed
overlays and other inputs, such as skipped Terraform files and partly read Kubernetes
lists. For example, 200 named overlays and 230 unscanned files establish a lower bound of
200 overlays. The displays call the totals exact only when a single `iac` outcome accounts
for every named chart and the named overlays account for every unscanned file.

The console shows the names beside a scan job only when the stored result carries that
job's `scan_id`, so a cached result from an older run is never paired with a newer job's
counts. Installing or removing a renderer later leaves the stored result unchanged. Run
a new scan to evaluate those inputs as rendered.

Workspace and materialized image-rootfs coverage are merged conservatively: a successful
pass cannot erase the other's gap. Indexed Kustomizations unreachable from every render
root, including cyclic components, remain unassessed and retain their raw resource findings.
Both passes retain bounded `file:line: attribute` diagnostics for unresolved Terraform
values. Persisted IaC and inventory coverage warnings appear in report scan sections, so image-rootfs
uncertainty is not silently presented as evaluated-and-clean. These diagnostics do not
change complete coverage of the documented bounded capability or the coverage gate.

[Infrastructure-as-code evaluation](iac-evaluation.md) states the full contract, including
the Terraform constructs that are evaluated and the ones that stay unresolved.

## Installed-package catalog bounds

The owned installed-package catalog walks a materialized image root filesystem under a
file cap and a component cap. Reaching either returns the packages found so far and
reports the catalog as a lower bound, naming the bound that was reached. Unreadable
directory entries and regular-file read failures—including installed metadata,
archives and binary candidates—are counted as inventory gaps. Both bounds and read
failures clear the inventory's confidence, mark the `inventory` engine's coverage
partial with `analysis_incomplete`, and add a source warning. The components that
were cataloged are kept and still match advisories.

## Withheld advisory records

An advisory import withholds a record it cannot merge, for example one that joins two CVE
identities, and keeps it by source and record id. A scan of a package version the record
names lists it in `withheld_advisories` and adds a source warning. When the record's ranges
include the version or cannot be evaluated for it, the `sca` engine's coverage is partial
with `advisory_withheld`. A version the ranges exclude keeps complete coverage. A later
import of the record from the same source clears the notice once it merges. So does a catalog that reports
the record's id and every CVE it names for that version, with the same affected ranges and at least its severity
and CVSS score. [CLI](cli.md#advisory-sync-optional-owned-store) describes the
import side.

## Go build metadata and dependency resolution

A Go executable carries build metadata that lists every module linked into it, each at
the exact version it was built from. The `dependency_resolution` engine treats that
metadata as the resolving source for those modules and records it as
`go-build-metadata` in `completeness.lockfiles`, next to `os-package-db` when the image
also has installed OS packages. The assessment of the Go modules is the same with or
without OS packages.

The metadata records versions only. It does not record which module requires which, so
a result whose Go modules have no dependency edges carries a note saying their
dependency paths are not reported. A copy of the module sums elsewhere in the image does
not add edges. Go build metadata vouches only for the modules it lists: a pinned
component from another ecosystem beside the binary still needs its own lockfile, even
when the image also has installed OS packages. The lockfile has to record that
ecosystem: a `go.sum` beside an npm component does not count, and the warning names the
ecosystem that has no lockfile. An
unpinned application component, an unresolved build system or a missing OS package
inventory keeps its own incomplete signal.

## Semantic engine selection

Selection and availability are separate facts. The configured flags are the selection, and
whether a process could build the adapter is recorded against it, so an engine that was
asked for and could not run reports `unavailable` with required coverage rather than
`not_selected`. An entry point that does not support a capability at all reports
`not_applicable`; the CLI does this for the semantic taint engines, which run in
`synapse-api` and `synapse-worker`. [CLI](cli.md#engines-the-cli-does-not-run) lists the
contract per entry point.

## Compatibility and rollout

Native scan-run schema v2 stores canonical engine outcomes in the lane record that is
sealed with the run. Existing v1 hashes and the v1 canonicalization fallback remain
unchanged. Historical results without outcomes read as `unknown`; they are not
resealed or regraded.

Deploy the additive migration before enabling v2 writers. Keep readers that understand
both v1 and v2 during rollout and rollback. Older readers do not verify v2 seals, so a
rollback must retain the new readers until v2 data is no longer served. This preserves
the original evidence chain and avoids inventing historical coverage claims.

The migration refuses to drop the new columns while any scan lane or job contains
engine outcomes. For an application rollback, leave the additive columns in place;
removing recorded coverage would discard evidence.
