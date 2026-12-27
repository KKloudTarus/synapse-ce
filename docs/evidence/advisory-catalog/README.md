# Advisory catalog import and version order

The offline comparison uses the same synthetic documents at two revisions.

| Measurement | Git commit |
| --- | --- |
| Baseline | `8182c72e08d762566b9170e543f4b4be976db6f8` |
| Tested revision (Now) | `7d896b0b07b23c9197a345c8e29f3469f5003cf3` |

## Import

| Input | At `8182c72e` | Now |
| --- | --- | --- |
| `rhel94-eus`: two RHEL 9.4 EUS documents, six expected package associations | 0 of 6. Four records skipped as unparseable | 6 of 6, and one of the neighbouring 9.2 stream |
| `rhel94-eus`: bindings without an association | not reported | 3, each with its platform and reason. The import ends with `status: partial` |
| `npm-feed`: three records that join two CVE ids each | skipped, without their ranges and without a status | skipped with identities and ranges. The import ends with `status: partial` |
| `npm-feed`: one ordinary record, given twice | ingested | ingested |
| `npm-project`: the four versions that the skipped records name | no finding and no notice. Engine coverage `complete` | a notice for each of the four. Engine coverage `partial` |
| `npm-project`: the version that the ordinary record names | found | found |

The two RHEL documents are
[baseos](../../../internal/infrastructure/tools/ownadvisory/testdata/csaf-redhat-rhel94-eus-baseos.json) and
[appstream](../../../internal/infrastructure/tools/ownadvisory/testdata/csaf-redhat-rhel94-eus-appstream.json).
Importing the files in the opposite order, or once more, gives the same lines and the same counts.

The skipped npm records do not become findings. Each names two CVE ids, and the catalog does not guess which one
its ranges belong to.

`npm-project` is only for scanning. Its package names are not registered on npm, and its `.npmrc` points to a
registry that does not exist, so that nobody installs a package that takes one of the names later.

## Version order

[versions.csv](versions.csv) has 213 rows. Each row asks whether a version is affected by a range with one bound.

| Column | Meaning |
| --- | --- |
| `bound`, `value` | `introduced`, `fixed` or `last_affected`, and its version. The last two start at the first version |
| `position` | where the version stands to the value: `before`, `equal`, `after` or `undecided` |
| `affected` | the expected verdict, which is also the current one |
| `supported` | `no` when the order of the two versions does not tell which has the fix. The version then stays affected |
| `at_8182c72e` | the verdict at that revision |

| Difference to `8182c72e` | Rows |
| --- | --- |
| Go, PyPI and Debian versions below the first release, such as a pseudo-version of `v0.0.0`. They were missed | 12 |
| Go releases after a `fixed` or `last_affected` bound that is a pseudo-version. They were reported | 4 |
| PyPI builds with a local part such as `2.0+ubuntu.1`, against a bound with a local part | 6 |
| All other rows | 0 of 191 |

Nine rows compare PyPI builds such as `2.0+cpu` and `2.0+cu118`. PEP 440 orders them by the spelling of the local
part, which does not tell which build has the fix. The comparator leaves them `undecided`: `supported` is `no` for
them, and `yes` for the other 204.

The positions come from other implementations: node-semver 7.8.5 (npm, crates.io, Go), packaging 24.0 (PyPI),
dpkg 1.22.6, apk-tools 2.14.15, RPM 4.19.1.1, Ruby 3.4.13, Composer 2.8.10, `maven-artifact` 3.9.9 and
NuGet.Versioning of the .NET SDK 8.0.428. They agree on all 68 pairs that are decided. For PyPI, a bound without a local part takes
in each local build of its version, as a version specifier does.

## Check it again

Run these commands from the root of the tested revision with Go dependencies cached. The CLI test needs a local
PostgreSQL test server and a role that can create and drop its isolated database. Set `SYNAPSE_TEST_DB_DSN` in
the environment first. Without it, the CLI test skips.

```sh
go test -count=1 ./docs -run '^TestVersionTableMatchesTheComparators$'
go test -count=1 ./internal/infrastructure/tools/ownadvisory -run '^TestCSAFRedHatEUSReconcilesLabeledAssociations$'
go test -count=1 -v ./cmd/synapse-cli -run '^TestAdvisoryCatalogEvidence$'
```

The first test compares all 213 current decisions with the table. The second checks each CVE, release stream,
package and version bound in the [expected associations](../../../internal/infrastructure/tools/ownadvisory/csaf_rhelstream_test.go).
For RHEL 9.4, CVE-2099-10001 covers `openssl` and `openssl-libs`, CVE-2099-10002 covers `kernel`,
CVE-2099-10003 covers `python3.11` and `python3.11-libs`, and CVE-2099-10004 covers `git`. The test checks
the separate RHEL 9.2 `openssl` fix and the reasons for all three unresolved bindings as well.

The third test imports each feed three times with the built CLI, once in the opposite order, and scans
`npm-project`. It checks four withheld package versions across three conflicting records and one control finding.

These commands exercise the tested revision only. To check the historical version decisions, use the same
`versions.csv` and the baseline's `advisory.Affected` with the event construction in
[the table test](../../docs_advisory_catalog_evidence_test.go). Compare the result with `at_8182c72e`.
For the historical imports, give the baseline CLI the same two CSAF files in a directory of their own with
`sync-advisories --csaf`, then import `npm-feed` with `sync-advisories` and scan `npm-project` against that
catalog. Start with an empty migrated test database for each revision.

## Limits

- The feeds behind the first measurements are not in the repository. These documents have the same shape and the same
  numbers of records and associations.
- The table shows the bounds that were in dispute and one or two usual ones for each ecosystem. It is not a sample of
  real advisories.
- The 32 disputed Go decisions came from 16 records. The table has their two forms, a release and a zero release after
  a pseudo-version, and not each record.
