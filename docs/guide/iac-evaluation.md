# Infrastructure-as-code evaluation

This page states what the owned IaC engine evaluates, what it deliberately leaves
unevaluated, and how each policy decision maps to a severity. A clean result inside the
contract means the configuration was read and found secure. A clean result outside it
means nothing was evaluated, and the scan says so rather than implying safety.

## Terraform: what is evaluated

Each `.tf` and `.tf.json` file is parsed with HCL, and every attribute expression is
evaluated against the module's values before any rule runs. The rules therefore read the
effective value, not the spelling: `cidr_blocks = var.ssh_ranges` and
`cidr_blocks = ["0.0.0.0/0"]` reach the open-CIDR predicate as the same list.

A module is a directory, which is the unit of variable scope. Values resolve from:

1. the module's own `variable "x" { default = ... }`,
2. `terraform.tfvars`, then `terraform.tfvars.json`, then each `*.auto.tfvars` and
   `*.auto.tfvars.json` in lexical order, each overriding the previous,
3. the inputs a parent `module` block binds, which override everything above.

An assignment at any of those levels that the evaluator refuses, or whose value is too large
to keep, binds the name UNKNOWN at that level rather than dropping it. Dropping it would let
the level below take over, so a variable file that overrides a `true` default with an
expression nobody evaluated would read back as `true`, and an attribute depending on it would
resolve to the value the operator overrode. Which way that lands is decided by the default:
one direction hides a real misconfiguration, the other invents one. An assignment that Terraform
itself rejects is different, and is left out, because it has no value at any level.

A `*.tfvars` file Terraform loads only when it is named with `-var-file` is not applied
silently. Each such file is evaluated as its own scenario: the WHOLE workspace is resolved
again under it, so the scenario's bindings travel down every module edge, and the findings
of every scenario are unioned, because each is a configuration an operator applies. At most
eight scenarios are evaluated across the workspace, and at most 64 candidate variable
files are read from one directory. A file dropped at either bound is reported as a coverage
gap so `--require-complete` rejects the run rather than passing work that was never done.
Both bounds report through the same counter, because a file skipped before it was read and
a file skipped after the budget filled are the same thing to the operator: a configuration
nobody evaluated.

Locals resolve by repeated substitution. A local that is declared but not resolved yet is
UNKNOWN rather than missing, so an expression reading it propagates uncertainty instead of
taking a `try` fallback that Terraform would not take. Module inputs propagate down the
tree, recorded per call site: one site refining its value across rounds is the same binding
becoming accurate. Calls compare their effective bindings, including defaults and variable
files for omitted inputs. An omitted required input is unknown; it never inherits another
call's override. Different bindings leave the shared module input unresolved in the merged
pass rather than choosing one instance's value. A call into the repository root (`source =
"../.."` from an example) binds the root module like any other child. Before propagation,
every explicit input at a known call site starts UNKNOWN, so a child's default cannot become
a provisional concrete value while an overriding input is still travelling down the tree.
Omitted inputs still use their effective defaults or variable files. Both locals and module
propagation are bounded at eight rounds: a configuration that needs more is left unresolved
rather than iterated to a fixpoint. An unresolved declared input stays unknown when
forwarded to another module, including through `try`: uncertainty is not an evaluation
error that permits a concrete fallback.
Resource and other external references the evaluation context cannot resolve also stay
UNKNOWN before expression evaluation, including inside `try`; a scanner limitation
must not activate a Terraform fallback or a child default.
Caller cancellation stops resolution and the remaining variable-file scenarios.

A module whose callers disagree on at least one input is then evaluated once per call site:
the module and the local modules it calls are resolved with only that caller's inputs, and
the findings are unioned with the merged pass, because each caller is a configuration an
operator applies. A call whose own `count` is 0 or `for_each` is empty is skipped, and in a
call-site pass a resource whose `count` or `for_each` creates nothing reports nothing. The
merged pass never drops a finding this way. A nested call that creates nothing under the pinned
caller binds nothing into its child. A pinned caller does not apply the child's own
`terraform.tfvars`, which Terraform loads for the root module only. The repository root, when
something calls it, gets one more pass at its own defaults and variable files, because a module
repository's root is also applied directly. A file or `.tf.json` resource whose own `count`
or `for_each` creates nothing under the pinned caller reports nothing in that pass. Every module
below the pinned one takes its inputs only from callers inside that pass, so a module that is
also reached directly from another root is still evaluated as part of the pinned caller's
configuration, and a module the pinned caller does not instantiate is not scanned in its pass.

A rule list that callers or variable files fill with different ports, such as `ingress = var.r`,
gives a finding for each protocol, port and address family they open. The first one keeps the
identity of the line, and one that only another configuration opens is named by what it opens, for
example `ingress IPv4 tcp port 3389`. Configurations that open the same ports share a finding,
wherever the rule stands in the list, and so do all callers of a rule written as a block. The rule is
reported where the module uses it. An open rule on the input of the call is reported there only if no
rule list of the module that takes the input reports the same protocol, ports and address family, for
example because an entry of the list could not be evaluated. It is not reported at all if a module of the repository
declares the input and never reads it. If a file of the module could not be read or parsed, the
finding stays.

Callers that bind identical inputs share one pass. The passes are bounded by work rather than
by number: each costs the size of the subtree it re-resolves, and the workspace may spend 32
module evaluations per module it holds, at least 256. Three environments calling 25 modules
each fit comfortably. Passes run cheapest first, and every site past the bound is named in the
coverage note. A pass skips the line rules for any file whose normalized text matches the
merged pass; `for_each` instances are evaluated in every pass regardless, because an instance
can read a caller's input that the normalized text leaves unresolved.

A variable's resolved value is converted to its declared `type` before anything reads it, so a
`set(string)` written as a list default is a set, and `toset` and `tomap` are available. A value
that does not convert is left as written. `optional()` attribute defaults are not applied.

A resource or data block whose `for_each` resolves to a known map or set is also evaluated per
instance: the block is lowered with `each.key` and `each.value` bound to that instance, so an
attribute such as `cidr_ipv4 = try(each.value.cidr_ipv4, null)` reads the entry's value with
the resource's own type and direction, and an entry the resource never reads produces
nothing. `each` is bound only there; anywhere else it stays unknown, including inside `try`.
The report marks findings from instance evaluation without printing the instance key.
Instances that share the same rule and source line can share a finding. The evaluator reads
up to 256 instances per block and runs up to 4096 instance evaluations across all workspace
passes. A block past either limit keeps its merged reading and produces a coverage gap.
A `module` block's own `for_each` is not evaluated per instance.

`aws_ebs_encryption_by_default` is recorded per configuration, a root module together with
the local modules it instantiates. A directory's `terraform-ebs-unencrypted` and
`terraform-instance-volume-unencrypted` findings are dropped only when every root that may
instantiate it certainly enables the setting, and only when that holds under the base
resolution and under every variable-file scenario. "Certainly" means the resource and every
module call on the path to it are known to create an instance, and `enabled` is true or unset
(the provider default). An explicit `false`, an unresolved value, or a `count` or `for_each`
that is unknown or empty enables nothing, and a shared module also called from a root without
the setting keeps its findings.

Functions are a fixed, pure allowlist (`concat`, `slice`, `merge`, `jsonencode`,
`lookup`, and the other value transformations). None reads a file, a provider, the
network, or the Terraform state, so evaluating a target's configuration can have no effect
outside the scan.

`length` counts Unicode grapheme clusters in strings and elements or attributes in
collections. Real argument-type errors remain catchable by `try`, while an unknown
input propagates uncertainty rather than selecting its fallback.

`format`, `formatlist` and `indent` are absent: their width and count parameters let a
one-line configuration ask for an arbitrarily large string.
The admission walk also rejects calls outside the allowlist before `try` can mistake
a missing-function diagnostic for a configuration error and select a concrete fallback.

Every remaining function is wrapped so the projected size of its result is checked from the
arguments BEFORE it runs. The check has to come first: a predicate on the finished value
arrives after the allocation it exists to prevent, and wrapping the call in `length()` hides
the intermediate entirely. `join` is bounded by `separator x (n-1) + items`, because the
separator repeats between every pair; `split` and `jsonencode` carry their own expansion
factors; everything else cannot exceed the sum of its inputs. `join` is variadic, so the
projection spans every list it is given, not the first: two lists multiply the separator
across their combined element count exactly as one longer list would.

A refused call returns an UNKNOWN value rather than an error. The distinction decides what
`try(expr, fallback)` does with it. An error is a configuration failure, and Terraform
answers one with the fallback; a refusal is the scanner declining to do work, and answering
that with the fallback would print the scanner's own limit as a confident verdict about the
target. The unknown propagates instead, and the attribute is reported as unresolved.

Three further bounds apply. A single resolved variable, module input or local is capped at
64 KiB and is not stored above that. One expression may read at most 64 variable or local
references, so a template cannot chain an unbounded number of budget-sized operands.

A `for` expression and a template `for` directive are refused before evaluation. Their cost
is not a function of the arguments: the body runs once per element of a collection that is
itself computed, so nesting two of them squares the work and the per-call projection above
sees only the innermost call's small arguments. Terraform configurations that build values
this way are left unresolved and reported, which costs coverage on a construct that
appears in a minority of attributes and removes the only path from source text to unbounded
work.

Admission runs at one boundary that every evaluation passes through: resource and module
attributes, variable defaults, variable files, and policy documents, in native syntax and in
JSON. A `.tf.json` attribute needs its own inspection, because it carries no syntax tree:
the JSON library parses each string as a native template at evaluation time, so the kind of
the wrapper says nothing about what running it will do. Arrays and objects are walked to
their leaves, including an interpolated object key, and each leaf string is read back
verbatim and parsed as the template it is about to become. An expression whose shape this
walk does not recognise is refused rather than admitted.

A `.tf.json` attribute that does not resolve is rendered with its name and an unresolved
marker rather than omitted. Omitting it would state something different from what the
scanner knows: a rule that asks whether `encrypted` is set would read the gap as an
operator who left encryption at the default, which is a finding about the target rather
than about an expression nobody evaluated.

## Terraform: what stays unknown

Everything else is unknown: a `data` source other than `aws_iam_policy_document`, another
resource's attribute, `count`/`path`, an undeclared variable, a module whose source
is not a local directory, and, in the merged pass, a variable a parent binds differently at
two call sites (each of those sites is evaluated in its own pass, above), and `each` outside
a resolved `for_each` instance.

An unknown attribute keeps its source text, so a rule can match only what was literally
written. Unknown values are never guessed, so evaluation can turn a missed finding into a
reported one and can never invent one from a value Terraform would not produce.

Each unresolved attribute is reported on the scan report as `file:line: attribute`, including
attributes unresolved only in a manually selected variable-file scenario. Identical entries
across the base configuration and scenarios are reported once. Treat those lines as not
evaluated, not as evaluated and clean.

A file that does not parse is scanned as plain text with the literal rules, exactly as
before HCL parsing was introduced. A syntax error degrades detection; it never removes it.

## AWS policy documents

A policy document is read as statements, never as lines. Each statement is assessed with
its `Effect`, `Principal`, `Action`, `Resource` and `Condition` together, and with the
kind of policy the carrying attribute establishes:

| Kind | Example attribute | What `Principal` means |
| --- | --- | --- |
| Identity | `aws_iam_policy.policy` | absent; a `Principal` element is not valid |
| Resource | `aws_s3_bucket_policy.policy`, `aws_kms_key.policy` | who may reach the resource |
| Trust | `aws_iam_role.assume_role_policy` | who may assume the role |
| VPC endpoint | `aws_vpc_endpoint.policy` | a boundary on traffic through the endpoint |
| Service control | `aws_organizations_policy.content` | a boundary, never a grant |

`jsonencode({...})`, a heredoc JSON document, and a referenced
`data "aws_iam_policy_document"` are all read. A document that composes others through
`source_policy_documents` or `override_policy_documents` is left unresolved and keeps its
literal detection: the provider merges those with its own precedence, so reading only the
direct statements would publish a partial document as the resolved one. Such a document is
bound as UNKNOWN rather than left undefined, so a `try` around it stays uncertain instead
of falling back to a value the provider would never produce, and only a document this
scanner actually rendered suppresses its own literal findings. A document a referencing resource carries
is assessed once, at the resource; a document no recognised resource consumes keeps its
literal line rules, because it attaches to nothing this scanner can establish.

The statement model supplies JSON for policy analysis. Provider-derived `id`
values and introspection of the full provider object remain UNKNOWN. An explicit
`version` alone, even `version = "2012-10-17"`, leaves the document UNKNOWN and
retains literal inspection. The same applies to `count`, `for_each`, dynamic
blocks, `policy_id`, and malformed string-list attributes.

### Decisions

- A `Deny` statement never produces an exposure finding. A statement with no `Effect` is
  malformed; it is read as the `Allow` its author meant, because reading it as `Deny`
  would hide a grant the corrected document would make.
- `NotAction`, `NotResource` and `NotPrincipal` invert the element's meaning. No claim is
  made about such a statement.
- `Principal = "*"` is assessed against the conditions beside it. A positive match on a
  caller-scoping key (`aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:PrincipalArn`,
  `aws:SourceAccount`, `aws:SourceArn`, and the rest of that family) restricts the
  statement, and no public-access claim is made. A condition on an unrelated key, or a
  negated operator, restricts nothing and the finding stands.
- A `Principal` ARN that merely contains a wildcard
  (`arn:aws:iam::123456789012:role/app-*`) names a scoped set of roles. It is not every
  principal and is not reported as one.
- A condition whose value this scan cannot establish leaves the statement UNKNOWN. The
  finding is reported at medium with the reason stated, never dropped as safe and never
  claimed as public.
- An `...IfExists` operator, and a `ForAllValues:` set test, both evaluate true when the
  key is absent from the request, so a caller that does not carry the key is allowed and
  the condition narrows nobody. It counts as a restriction only alongside a `Null` check
  whose every alternative requires that key to be present: a `true` alternative beside the
  `false` one permits the absent state again.
- Condition values are alternatives, ORed together. For a pattern operator such as
  `StringLike` or `ArnLike`, one `"*"` alternative matches everything, so the specific
  values beside it establish no restriction. That is a known ineffective restriction, not
  an unresolved one, so the statement reports at its full severity.
- A VPC endpoint policy is an additional boundary, not an independent grant. An
  unconstrained one is reported at medium, and the description says it does not by itself
  grant access to the target service.
- `sts:AssumeRoleWithWebIdentity` and `sts:AssumeRoleWithSAML` callers carry no
  `aws:PrincipalOrgID`, so a principal-org restriction is never recommended for them.
  Those statements are assessed on their destination scope instead: an explicit role ARN,
  `aws:ResourceOrgID`, or `aws:ResourceAccount`.
- `Resource = "*"` is not a finding when EVERY action in the statement is an exact,
  case-insensitive match for `ec2:DescribeInstances` or `ec2:DescribeImages`. Those two
  actions have no resource types in the
  [EC2 Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html),
  so the wildcard is the only form AWS accepts and scoping it is impossible. The match is
  exact: `ec2:Describe*` is a pattern, not one of those actions, and still reports. One
  non-exempt action beside an exempt one reports, and an empty, null, malformed or
  unresolved action list reports, because absence is not an exemption. The exemption covers
  the resource finding only; a wildcard principal on the same statement still reports.
- A JSON `Statement` may be a single object as well as an array, because AWS accepts both.
  A singleton is assessed only when its effect is `Deny`, or when it is an `Allow` carrying
  no inverted element. Anything else, an unrecognised effect or a `NotAction`,
  `NotResource` or `NotPrincipal`, is left to the literal line rules, which is the same
  posture the inverted-element decision above takes for arrays.

### Severity mapping

| Finding | Severity | When |
| --- | --- | --- |
| `terraform-wildcard-principal` | high | resource or trust policy, wildcard principal, no condition that narrows the caller |
| `terraform-wildcard-principal` | medium | endpoint policy, federation statement, network-only condition, or an unresolved condition value |
| `terraform-iam-wildcard-resource` | high | identity or resource policy, `Resource = "*"`, no condition that narrows it |
| `terraform-iam-wildcard-resource` | medium | endpoint policy, federation destination, or an unresolved condition value |
| `terraform-iam-wildcard` | medium | `Action = "*"` in an allowing statement |

A trust policy's `Resource` element is not used by AWS and is not assessed.

## Kubernetes, Helm and Kustomize

A Kubernetes resource is the resource it declares, in whichever syntax declared it. A
manifest authored as JSON is parsed and assessed exactly as its YAML equivalent is, and
produces the same findings. A JSON document is classified at its ROOT: an ARM deployment
template carries `apiVersion` and `kind` inside its resources, and claiming it as a
Kubernetes manifest on that basis sent it to a parser that scanned nothing.

The items of a `List`, of a typed list such as `DeploymentList` and of a list nested in either are
checked as if each had its own document. A finding points at the item's own line, and its description
names the item. An item of a typed list that carries no `kind` takes it from the list. An item the
scanner cannot read, for example an item of a plain `List` without a `kind`, is not evaluated. The scan
then reports an unassessed input that names the file.
The same applies to lists nested more than 16 levels deep and to a list whose YAML aliases expand
past the parser's limit.

A container field whose value has the wrong type, such as a placeholder that was never filled in, costs
only that field. The other fields and the other containers are still checked, and a rule that needs the
field gives no answer for that container. The scan names the field in a warning, and coverage stays
complete. The same holds for a whole `ephemeralContainers` list. Elsewhere, such a value in a field that
the rules read, for example `hostNetwork` or `runAsUser` in the pod's own `securityContext`, or such a
field given twice, leaves the whole object unread. A workload, role or binding of Kubernetes itself that
is not read for this reason is reported as an unassessed input. Another kind is skipped without a notice
when it is a document of its own. A wrong value in a field that no rule reads, such as `replicas`, changes
nothing.

YAML aliases let a small Kubernetes manifest repeat a large part of itself many times. The work on
objects that use aliases is therefore limited in proportion to the size of the file. The limit is far
above what ordinary manifests need. An object that passes it gives no findings, and the scan reports an
unassessed input that names the file. The other objects of the file are still checked. An object
without aliases has no such limit. The same applies to the output of a Kustomize overlay or a Helm chart.

App, init and ephemeral containers are all read. The liveness and readiness probe rules skip a
container that Kubernetes does not let declare one: an ephemeral container, and an init container
without `restartPolicy: Always`. An init container with that setting is a sidecar and is checked.

Helm charts and Kustomize overlays carry their security-relevant values in templates and
patches, so they have to be rendered before the Kubernetes rules can read them. Rendering
executes untrusted input, so it is off unless a sandbox runner is configured (the API) or
an explicit trusted-local exec is enabled (the CLI).

A finding on a rendered overlay points at the line that set the value, in the manifest or in the
patch. A patch target is read as Kustomize reads it: group, version, kind, name and namespace are
patterns over the whole value, and the label and annotation selectors must also match. A target
that names one kind and one name is followed to that resource. Any other target is followed only
when it can reach exactly one resource. It is not followed when it can reach several, when a remote,
generated or unreadable resource could match too, or when it selects on a name, namespace, label or
annotation that an earlier layer may have changed to a value the scanner does not know. A finding stays
on the resource declaration when such a patch may reach that resource and is the last one to set the
field. It also stays there when a patch that reaches the resource was not read, and when two resources
may have exchanged their names. A transformer that is not one of the built-in ones for labels, annotations,
images, replicas, names, namespaces, patches or replacements may change anything, so findings behind it
stay on the declaration. The patches of a component are read in the same way and also reach the resources
of the overlay that includes it.

An input left unrendered is reported, never returned as a clean result:

| Situation | What is reported |
| --- | --- |
| Helm rendering disabled, binary absent, the renderer could not start, or the render failed | an unrendered chart, with the reason |
| Kustomize rendering disabled, binary absent, the renderer could not start, the render failed, or the render budget was reached | an unassessed input, with the reason |
| A Kubernetes `List` holds an item that could not be read | an unassessed input that names the file |
| A Kubernetes workload, role or binding could not be read | an unassessed input that names the file |
| The aliases of a Kubernetes object take more work to read than the file size allows | an unassessed input that names the file |

Each makes the `iac` engine's coverage partial, so `--require-complete` rejects the run.
The manifests behind an unrendered input are still scanned raw, so this is a coverage gap
and never a lost scan: a base manifest's findings stand, and only the patches or values
that were never applied are missing. A Helm library chart declares no resources of its
own and is not counted as a gap.

Unresolved Terraform attributes and unread Kubernetes container fields are different. They sit inside the published evaluation
contract above, so they are reported as a warning that names them rather than as a
coverage gap.

## Network rules

An exposure finding requires an allowing rule. The decision is read from
`rule_action` (AWS network ACL), `access` (Azure network security rule), `action` (GCP
firewall policy), and the `allow`/`deny` sub-block of `google_compute_firewall`. A rule
that denies `0.0.0.0/0` restricts access and produces no finding.

Direction is read from the `ingress`/`egress` sub-block, from a `type`/`direction`
attribute, from `aws_network_acl_rule`'s boolean `egress`, or from the CIDR attribute's
own name. Egress exposure is reported at medium, ingress at high.

## S3 and EBS policy

`aws_s3_bucket_versioning`, and the other hardening resources the provider split out of
`aws_s3_bucket`, are bound to the bucket they name, by reference
(`aws_s3_bucket.b.id`) or by literal bucket name. An Enabled versioning resource
suppresses the no-versioning finding for that bucket only. When the reference does not
resolve, nothing is suppressed unless the module holds exactly one bucket: suppressing
across unrelated buckets is how a genuinely unversioned bucket disappears.

EBS encryption is reported at two severities on purpose:

- `encrypted = false` is high. The value is proven, and the volume is unencrypted.
- an omitted `encrypted` is medium. EBS encryption-by-default is a per-region account
  setting that infrastructure code cannot observe, so the volume is unencrypted unless
  that setting is on. The finding states the assumption rather than claiming the stronger
  fact.

A minimal `aws_s3_bucket` deliberately does not emit a missing-encryption or
missing-public-access-block finding. Since April 2023 new buckets have S3 Block Public
Access enabled and ACLs disabled by default, and since January 2023 all new objects are
encrypted with SSE-S3 by default, so those findings would describe a configuration AWS no
longer produces. What remains reportable is a configuration that explicitly weakens a
default: `terraform-public-access-block-disabled` for a public-access block set to
`false`, and `terraform-public-bucket-acl` for a public ACL. Bucket-level findings that
survive on their own evidence (logging, versioning) are unchanged.

These are IaC observations. They describe the configuration in the repository, not the
state of a cloud account: a resource may have drifted, may not be applied, or may be
overridden elsewhere.
