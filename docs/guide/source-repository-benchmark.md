# Source-repository benchmark

This benchmark answers one question: on the same public source tree, what does Synapse find that Trivy,
gitleaks and OSV-Scanner find, and what does each find that the others do not? It complements the
[SCA accuracy benchmark](sca-accuracy-benchmark.md), which measures the owned matcher over frozen
container-image SBOMs, by covering the other case a user actually runs: a working copy of an application
repository, scanned in a pipeline.

Comparator scanners are benchmark-only. They are not product detection sources and are never added to
`SYNAPSE_DETECTION_SOURCES`.

## Corpus

Seven repositories across six ecosystems, each cloned at depth 1 from its public default branch.

| Repository | Language | What it exercises |
| --- | --- | --- |
| `terraform-aws-modules/terraform-aws-eks` | Terraform | IaC rules, rendered user-data fixtures |
| `spring-projects/spring-petclinic` | Java | Maven resolution with no local repository |
| `prometheus/prometheus` | Go | a large Go module tree, `testdata` secret fixtures |
| `vitejs/vite` | JavaScript, TypeScript | pnpm workspace, documentation assets |
| `apache/superset` | Python | a polyglot tree: Python, TypeScript, Docker, Helm |
| `monicahq/monica` | PHP | Laravel with Vue single-file components |
| `pixelfed/pixelfed` | PHP | Laravel with 368 Blade templates |

## Method

Every tool reads the same working copy. No tool is given a warmed cache the others do not have, and none is
given credentials.

```sh
synapse-cli scan "$repo" --json --fail-on critical
trivy fs --scanners vuln,misconfig,secret --format json "$repo"
gitleaks dir "$repo" --report-format json
osv-scanner scan source --recursive --format json "$repo"
```

Two normalisations make the counts comparable:

- **Advisory identity.** The three tools report an advisory under different ids: Synapse uses the CVE where
  one exists and the GHSA id where none does, OSV-Scanner uses `GO-` and `GHSA-` ids, and Trivy uses the GHSA
  id for a language-ecosystem advisory. The OSV report is the only artefact that states the mapping, so its
  `aliases` build a GHSA-to-CVE table that is applied to every tool's ids before they are compared. Both
  halves of this matter: without it the `prometheus` overlap with OSV-Scanner reads as 3 of 63 rather than 63
  of 63, and `monica` shows 5 advisories Trivy found and Synapse missed when all five are advisories Synapse
  reports under their CVE aliases.
- **Absent capability.** A dimension a tool does not cover is recorded as absent, never as zero. gitleaks
  reports secrets only; OSV-Scanner reports dependency advisories only. Reading a missing capability as a
  clean result is the error this benchmark exists to avoid.

Every number below comes from one sweep with one Synapse build, with two exceptions. `superset` was
re-scanned after the GCP service-account rule was tightened, and that rule reported nothing on any other
repository even in its looser form. The `terraform-aws-eks` IaC count was re-measured after the Terraform
coverage work described under [IaC coverage](#iac-coverage-on-terraform-aws-eks), on the tree the sweep
read (commit `1b4508762bc6`, the default branch when the sweep ran) with Trivy 0.74.0 and the check
bundle the sweep had cached. Trivy reproduces its 107 on that tree exactly, so the comparator side is
unchanged.

## Results

Synapse:

| Repository | Packages | SCA | Secret | IaC | SAST | Code quality |
| --- | --- | --- | --- | --- | --- | --- |
| terraform-aws-eks | 0 | 0 | 0 | 104 | 1 | 0 |
| spring-petclinic | 154 | 44 | 0 | 56 | 0 | 52 |
| prometheus | 2171 | 63 | 0 | 105 | 447 | 53 |
| vite | 1304 | 19 | 0 | 8 | 84 | 416 |
| superset | 4218 | 15 | 26 | 176 | 500 | 0 |
| monica | 781 | 148 | 5 | 38 | 33 | 467 |
| pixelfed | 1180 | 49 | 2 | 39 | 223 | 277 |

Two `superset` numbers are floors rather than totals, and the scan says so in its own output rather than
presenting them as complete. It reaches the whole-tree SAST cap of 500, so its code-quality count is 0
because the security class takes the budget first; and its `pyproject.toml` tree did not resolve because the
machine has no `poetry` on `PATH`, so its component and advisory counts come from the pinned
`requirements/*.txt` files and the JavaScript side only.

Comparators, on the same trees:

| Repository | Trivy SCA | Trivy secret | Trivy IaC | gitleaks secret | OSV-Scanner SCA |
| --- | --- | --- | --- | --- | --- |
| terraform-aws-eks | 0 | 0 | 107 | 0 | no package source |
| spring-petclinic | no result | no result | no result | 0 | no result |
| prometheus | 17 | 0 | 38 | 20 | 63 |
| vite | 4 | 0 | 0 | 0 | 0 |
| superset | 8 | 8 | 26 | 226 | 15 |
| monica | 52 | 0 | 2 | 0 | 148 |
| pixelfed | 32 | 0 | 2 | 1 | 49 |

Advisory overlap, on the normalised identifier space:

| Repository | Synapse and Trivy | Trivy only | Synapse and OSV | OSV only |
| --- | --- | --- | --- | --- |
| prometheus | 17 | 0 | 63 | 0 |
| vite | 4 | 0 | 0 | 0 |
| superset | 8 | 0 | 15 | 0 |
| monica | 51 | 0 | 148 | 0 |
| pixelfed | 32 | 0 | 49 | 0 |

## What the numbers say

**Advisory matching agrees exactly with OSV-Scanner where both resolve the tree.** On `prometheus` all 63
advisories match, on `superset` all 15, on `monica` all 148 and on `pixelfed` all 49, with nothing found by
only one of the two. Trivy resolves a strict subset on every tree: 17 of 63, 4 of 19, 8 of 15, 51 of 148 and
32 of 49, with nothing Trivy finds that Synapse does not.

**A throttled registry stops two of the three scanners outright.** On `spring-petclinic` Maven Central
answered `429 Too Many Requests` while resolving `spring-boot-starter-parent`. Trivy exited fatally on it and
OSV-Scanner returned zero advisories; neither degrades to a partial answer. Synapse hit the same `429`, and
its result records it:

```
maven repository repo.maven.apache.org rate-limited this scan (Retry-After: 1800);
the dependency tree resolved from it is a lower bound
```

It still resolved 154 components, 129 of them to a version, and 44 advisories. How many it retrieves before
the throttle lands varies between runs, which is why the tree is reported as a lower bound rather than a
total. Three properties of the POM fetcher produce that: the scanned project's own declared repositories are tried before Central, a coordinate
answered "not here" is never asked for again, and a host that throttles stops being asked for the rest of the
scan without failing it. The result is a stated lower bound rather than a crash, which is the difference
between a pipeline that reports something and one that reports nothing.

**Reading every secret finding against its rule removed 293 of 326.** Each of the five repositories that
reported a secret was triaged finding by finding, and nine false-positive classes came out of it, every one a
shape that is high-entropy or credential-shaped by construction: a base64 CA certificate, a CDN asset URL, a
webfont content hash, a codec alphabet, a translation catalogue, a documented connection-URI template in two
forms, a documented GCP key format, an empty key reaching onto the next line, and a keyword binding to the
next line's attribute. Secret counts went from 19 to 0 on `terraform-aws-eks`, 6 to 0 on `vite`, 8 to 5 on
`monica`, 26 to 2 on `pixelfed` and 267 to 26 on `superset`. Every guard carries a test that fails without it
and a second test pinning the real credential it must still report.

What remains was read too. On `monica` and `pixelfed` it is one genuine committed Laravel `APP_KEY`, reported
once per file that sets it, plus one hit inside a vendored Yarn bundle that this deliberately does not skip: a
credential in build output is still a leak, and one false positive is a cheaper price than that blind spot. On
`superset` the 26 are 14 keyword-anchored credentials, 5 high-entropy values, 3 connection strings, 3 basic
authorization headers and a kubeconfig token, and none of them sits under a test path.

**A secret-scanning difference can be a policy difference, or a recall difference.** gitleaks reports 20
secrets on `prometheus` where Synapse reports none by default. All 20 sit in `testdata/` and `*_test.go`,
which Synapse classifies as background scope and holds out of the gate; `--include-test` reports 45 of them
across 33 files. That gap is about which findings a pipeline should fail on rather than what either tool can
see. It runs the other way on `monica`, where gitleaks reports nothing and Synapse reports a committed
Laravel `APP_KEY` in four files, and on `superset`, where Synapse reports 267 secrets against gitleaks' 226.

**IaC coverage on `terraform-aws-eks` was a measured gap, and the in-tree part of it is closed.** The
sweep recorded Trivy at 107 misconfigurations against Synapse's 96. The two counts are not the same unit:
Trivy reports one finding per module instance, so a line of the root module instantiated by eight examples
counts eight times, while Synapse reports one finding per source location. The comparison below is
therefore made finding by finding, by rule and by resource, and the full disposition is in the next
section.

Before this work, every Trivy finding that Synapse did not also report fell into one of three classes: 32
instances of 7 real defects in the scanned tree, 22 findings located in modules Trivy downloaded from the
Terraform registry during the scan, and 1 comparator false positive. The 7 defects now have owned checks
or evaluator fixes, and on the same tree Synapse reports 104: 44 Terraform, 35 Kubernetes and 25 GitHub
Actions findings. The build this started from reported 97 on that tree. What Synapse reports and Trivy
does not is unchanged in kind: 21 IAM wildcard-resource findings, 19 unpinned actions and 5 workflows with
no explicit permissions.

## IaC coverage on terraform-aws-eks

Each Trivy finding was matched to Synapse's findings on the same rule intent and the same resource. A
Trivy finding that sits in a module instance matches a Synapse finding on the module's own line or on the
caller line that sets the value.

| Trivy check (instances) | Where | Disposition |
| --- | --- | --- |
| AWS-0040 public endpoint (8) | `main.tf:83`, once per public caller | Matched before: `terraform-eks-public-endpoint` on each caller line, and now also on `main.tf:83` |
| AWS-0099 security group description (1) | `examples/eks-hybrid-nodes/remote.tf` | Matched before: `terraform-sg-no-description` |
| AWS-0104 open egress (9 in tree) | `node_groups.tf`, `tests/eks-managed-node-group` | Matched before: `terraform-open-egress` on the literal `0.0.0.0/0` and `::/0` lines the rules are built from |
| KSV checks (34) | the two example Deployment manifests | Matched by manifest: both tools report the same two workloads; KSV-0125 (2, untrusted registry) is a registry allow-list policy with no counterpart, and Synapse's digest, probe and service-account rules have no Trivy counterpart |
| AWS-0038 control-plane logging (16 in tree) | `main.tf:36`, two types per caller | Added: `terraform-eks-partial-logging` on `main.tf:44`, naming `controllerManager` and `scheduler` |
| AWS-0041 public CIDR (8) | `main.tf:84` | Added: `terraform-eks-public-cidr-open` on `main.tf:84` |
| AWS-0104 open egress (1) | `remote.tf`, a `for_each` rule map | Added: `terraform-open-egress` on the resource's `cidr_ipv4` line, `remote.tf:190`, read per `for_each` instance |
| AWS-0124 rule description (5) | `remote.tf` (4), `tests/eks-managed-node-group` (1) | Added: `terraform-sg-rule-no-description` on 3 locations |
| AWS-0131 unencrypted block device (2) | `remote.tf`, `aws_instance.hybrid_node` | Added: `terraform-instance-volume-unencrypted` |
| AWS-0178 VPC flow logs (10) | `terraform-aws-modules/vpc/aws` | Out of tree: the registry VPC module, downloaded by the scan; none of it is in the working copy |
| AWS-0038, AWS-0104 (12) | `terraform-aws-modules/eks/aws` | Out of tree: four examples call the published release of this module from the registry, and the findings sit in that downloaded copy |
| AWS-0342 iam:PassRole (1) | `modules/karpenter/policy.tf` | Comparator false positive: the statement passes only the node role ARN and only to `ec2.amazonaws.com` through an `iam:PassedToService` condition, which is the least-privilege form of PassRole |

Five of the seven defects were rule gaps, one was an evaluator gap, and one needed both:

- The logging defect needed no new resolution. The resolver already substituted the list default
  `["audit", "api", "authenticator"]`; `terraform-eks-no-logging` only asked whether the attribute was
  set. `terraform-eks-partial-logging` (low) judges a list that resolved to literals and names the types it
  omits. An empty list now reports `terraform-eks-no-logging`. A list that did not resolve is not judged.
- The public-CIDR defect is visible only per caller. The repository root is the module, and its examples
  call it with `source = "../.."`. That call bound nothing, because the resolver stored the root module as
  `.` and looked the call up as an empty path, so the root module was scanned at its own defaults, where
  `endpoint_public_access` is `false`. With the call bound, eight callers set it to `true` and others do
  not, so the merged value is unknown. A module whose callers disagree is now also evaluated once per call
  site and the findings are unioned; in the public callers' passes `endpoint_public_access = true` meets the
  default `public_access_cidrs = ["0.0.0.0/0"]`, and `terraform-eks-public-cidr-open` (high) reports it.
- The `for_each` egress defect sat behind `each.value`. The resource writes `cidr_ipv4 =
  try(each.value.cidr_ipv4, null)`, which the module context cannot know. A resource whose `for_each`
  resolves to a known map is now evaluated once per instance with `each` bound, so the `all` entry's
  `0.0.0.0/0` reaches the resource line with the resource's own direction, and an entry the resource never
  reads produces nothing.
- `terraform-sg-rule-no-description` (info) covers the standalone rule resources and the inline `ingress`
  and `egress` blocks, including the `dynamic` form. On `remote.tf` the `for_each` maps carry descriptions
  the resources never pass through, so the rules AWS creates have none; a description key inside the map
  does not count as the resource's own.
- `terraform-instance-volume-unencrypted` (medium) reports an `aws_instance` whose root or EBS block
  device does not set `encrypted`. An instance launched from a launch template, a device restored from
  `snapshot_id`, and a configuration that enables `aws_ebs_encryption_by_default` are not reported.

Reading the same tree against the new checks also removed three Synapse false positives:
`terraform-imdsv2-not-required` reported `remote.tf`, whose `metadata_options` sets `http_endpoint =
"disabled"`, and the two node-group launch templates, whose dynamic `metadata_options` reads
`http_tokens` from a variable whose default is `"required"`. A disabled metadata service no longer
reports, and a token setting that did not resolve is not judged.

The per-call-site and per-instance passes were checked against four other module repositories from the
same organisation (`terraform-aws-vpc`, `terraform-aws-security-group`, `terraform-aws-ec2-instance`,
`terraform-aws-rds`) and against this repository's own `deploy/aws/staging`, which gained nothing. Each
of the 13 new findings in the four modules is a configuration Terraform produces: 9 are values an example
binds, reaching the module line that uses them, such as `storage_encrypted = false` or
`backup_retention_period = 0` on the RDS module and its `modules/db_instance` child; 2 are `aws_instance` resources that
`terraform-aws-ec2-instance` creates with no `root_block_device` when applied at its defaults; and 2 are
that module's default `security_group_egress_rules`, whose `0.0.0.0/0` and `::/0` entries reach the egress
rule resource per instance. None came from a variable default read as a resource, or from a module
argument read as a resource rule, and none of the five scans reports a Terraform coverage gap. The
repository root is also evaluated at its own defaults, because a module repository's root is applied
directly as well as called by its examples. On `terraform-aws-eks`, which has 61 call sites that disagree
with another caller, the passes take a scan from 6.7 to 8.9 seconds.
