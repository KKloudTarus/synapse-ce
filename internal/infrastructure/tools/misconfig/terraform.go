package misconfig

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Terraform (HCL) misconfiguration checks. Rather than a full HCL
// evaluator, this tracks the enclosing `resource "TYPE" "NAME"` block
// by brace depth and matches high-confidence insecure literal values or
// missing secure settings.
//
// Dynamic values from variables, locals, data sources, modules, and
// expressions are not evaluated, keeping false positives low.
var (
	tfResourceOpen = regexp.MustCompile(`^\s*resource\s+"([^"]+)"\s+"([^"]*)"\s*\{`)
	tfModuleOpen   = regexp.MustCompile(`^\s*module\s+"([^"]+)"\s*\{`)
	tfPublicACL    = regexp.MustCompile(`(?i)\bacl\s*=\s*"(public-read|public-read-write|authenticated-read)"`)
	tfEncFalse     = regexp.MustCompile(`(?i)\b(encrypted|storage_encrypted|encryption)\s*=\s*false\b`)
	tfPublicRDS    = regexp.MustCompile(`(?i)\bpublicly_accessible\s*=\s*true\b`)
	tfPabDisabled  = regexp.MustCompile(`(?i)\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b`)
	tfOpenCIDR     = regexp.MustCompile(`"0\.0\.0\.0/0"|"::/0"`)
	// tfCIDRAttrAssign matches an assignment to an attribute a provider actually reads to decide which
	// source or destination ranges a network rule ALLOWS. The open literal only means "open to the
	// internet" when it is the value of one of these; mentioning 0.0.0.0/0 anywhere else is usually the
	// opposite of a finding, e.g. `condition = !contains(var.allowed_cidrs, "0.0.0.0/0")` in a variable
	// validation, or an error_message naming the range it refuses.
	//
	// Anchoring at the start of the trimmed line is what keeps `destination_cidr_block = "0.0.0.0/0"` out:
	// that is an ordinary default route on aws_route, not an open firewall rule.
	tfCIDRAttrAssign = regexp.MustCompile(`(?i)^(cidr_blocks|cidr_block|ipv6_cidr_blocks|ipv6_cidr_block|cidr_ipv4|cidr_ipv6|source_ranges|destination_ranges|source_address_prefixes|source_address_prefix|destination_address_prefixes|destination_address_prefix|remote_ip_prefix)\s*=`)
	// tfDirectionAttr is a direction declared as an ATTRIBUTE rather than by a sub-block name.
	// aws_security_group_rule and the for_each map entries built for it say type = "egress", and Azure's
	// network security rule says direction = "Outbound". Without reading it, an allow-all egress rule
	// written that way was reported as an open INGRESS rule, at high severity instead of medium.
	tfDirectionAttr = regexp.MustCompile(`(?i)^(?:type|direction)\s*=\s*"(egress|ingress|outbound|inbound)"`)
	// tfEgressBool is aws_network_acl_rule's direction, declared as a bool rather than a string.
	tfEgressBool = regexp.MustCompile(`(?i)^egress\s*=\s*(true|false)\b`)
	// tfRuleAction is the allow/deny decision a network rule carries: rule_action on an AWS network ACL,
	// access on an Azure network security rule, action on a GCP firewall policy rule. A rule that DENIES a
	// range is the opposite of exposing it, so the open-CIDR predicates read this before reporting.
	tfRuleAction = regexp.MustCompile(`(?i)^(?:rule_action|access|action)\s*=\s*"(allow|deny)"`)
	// tfFirewallDecision is google_compute_firewall's allow/deny sub-block, which carries the same decision
	// as a block name rather than an attribute.
	tfFirewallDecision = regexp.MustCompile(`^(allow|deny)\s*\{`)
	// tfBucketAttr reads the bucket an S3 hardening resource protects.
	tfBucketAttr    = regexp.MustCompile(`^bucket\s*=\s*(.+)$`)
	tfBucketRefName = regexp.MustCompile(`^aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket|arn)$`)
	tfQuotedValue   = regexp.MustCompile(`^"([^"]*)"$`)
	tfSubBlockOpen  = regexp.MustCompile(`^(?:dynamic\s+"(ingress|egress|security_rule)"|(ingress|egress|security_rule)\b)`)
	// The wildcard forms a policy can be written in: JSON string, JSON array, the HCL object syntax
	// jsonencode takes, and the aws_iam_policy_document attribute. A line-level match is the fallback for a
	// document terraform_policy.go could not evaluate, so it has to recognise every supported spelling.
	tfIAMWildcard = regexp.MustCompile(`(?i)("Action"\s*:\s*"\*"|"Action"\s*:\s*\[\s*"\*"\s*\]|\bAction\s*=\s*"\*"|\bAction\s*=\s*\[\s*"\*"\s*\]|actions\s*=\s*\[\s*"\*"\s*\])`)
	tfSecretAttr  = regexp.MustCompile(`(?i)\b(password|secret|secret_key|access_key|private_key|api_key|token)\s*=\s*"([^"]+)"`)

	// authz — public access / over-broad grants (some case-sensitive to separate IAM "Principal" from
	// the lower-case `principal` attribute on aws_lambda_permission).
	tfResourceWildcard = regexp.MustCompile(`("Resource"\s*:\s*"\*"|"Resource"\s*:\s*\[\s*"\*"\s*\]|\bResource\s*=\s*"\*"|\bResource\s*=\s*\[\s*"\*"\s*\]|\bresources\s*=\s*\[\s*"\*"\s*\])`)
	// The object form requires the WHOLE value to be the wildcard. An ARN that merely contains one
	// (arn:aws:iam::123456789012:role/app-*) names a scoped set of roles, not every principal.
	tfWildcardPrincipal = regexp.MustCompile(`("Principal"\s*:\s*"?\*|\bPrincipal\s*=\s*"\*"|\bPrincipal"?\s*[:=]\s*\{[^}]*"\*"|\bidentifiers\s*=\s*\[\s*"\*"\s*\])`)
	tfLambdaPublic      = regexp.MustCompile(`\bprincipal\s*=\s*"\*"`)
	tfApiNoAuth         = regexp.MustCompile(`\bauthorization\s*=\s*"NONE"`)
	tfAzureContainerPub = regexp.MustCompile(`\bcontainer_access_type\s*=\s*"(blob|container)"`)
	tfAzurePublicNet    = regexp.MustCompile(`\bpublic_network_access_enabled\s*=\s*true\b`)
	tfGcpPublicMember   = regexp.MustCompile(`"(allUsers|allAuthenticatedUsers)"`)
	tfEksPublic         = regexp.MustCompile(`\bendpoint_public_access\s*=\s*true\b`)
	tfAzureNsgOpen      = regexp.MustCompile(`\bsource_address_prefix\s*=\s*"(\*|0\.0\.0\.0/0)"`)
	tfAzureNsgOpenTo    = regexp.MustCompile(`\bdestination_address_prefix\s*=\s*"(\*|0\.0\.0\.0/0)"`)
	tfAdminPolicy       = regexp.MustCompile(`AdministratorAccess`)

	// crypto — in-transit / at-rest weaknesses expressed as explicit insecure values.
	tfCloudfrontHTTP  = regexp.MustCompile(`\bviewer_protocol_policy\s*=\s*"allow-all"`)
	tfAzureHTTPSFalse = regexp.MustCompile(`\b(enable_https_traffic_only|https_traffic_only_enabled)\s*=\s*false\b`)
	tfAzureMinTLS     = regexp.MustCompile(`\bmin_tls_version\s*=\s*"TLS1_[01]"`)

	// hotspot / bugs — explicit weak values.
	tfRdsNoBackup    = regexp.MustCompile(`\bbackup_retention_period\s*=\s*0\b`)
	tfRdsSingleAz    = regexp.MustCompile(`\bmulti_az\s*=\s*false\b`)
	tfInstancePublic = regexp.MustCompile(`\bassociate_public_ip_address\s*=\s*true\b`)

	// maint — provisioners, drift suppression, module sourcing.
	tfLocalExec    = regexp.MustCompile(`\bprovisioner\s+"local-exec"`)
	tfRemoteExec   = regexp.MustCompile(`\bprovisioner\s+"remote-exec"`)
	tfIgnoreAll    = regexp.MustCompile(`\bignore_changes\s*=\s*all\b`)
	tfModuleSource = regexp.MustCompile(`\bsource\s*=\s*"([^"]+)"`)
	tfModuleRef    = regexp.MustCompile(`\bversion\s*=`)
	// tfRegistryModule matches a Terraform-registry source shape (NAMESPACE/NAME/PROVIDER, optionally
	// with a //submodule), which is the only source kind that takes a version constraint.
	tfRegistryModule = regexp.MustCompile(`^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+/[0-9A-Za-z._-]+(//.+)?$`)
)

// tfBucketFacts binds S3 hardening resources to the bucket they protect. Terraform provider v4+ moved
// versioning out of aws_s3_bucket into its own aws_s3_bucket_versioning resource, so a bucket that omits an
// inline versioning block is not necessarily unversioned. The association is per bucket: an Enabled
// versioning resource that names one bucket says nothing about the other buckets in the same module.
type tfBucketFacts struct {
	// pending maps "file|line" of a bucket-origin no-versioning finding to that bucket's key.
	pending map[string]string
	// aliases maps a literal bucket name to the bucket's key, so a versioning resource that names the bucket
	// by its literal name rather than by reference still resolves.
	aliases map[string]string
	// covered holds the keys an Enabled versioning resource protects, and names the literal bucket names it
	// protects when the reference resolved to a name rather than to a resource.
	covered map[string]bool
	// unbound counts Enabled versioning resources whose bucket reference did not resolve.
	unbound int
	// buckets is every bucket key seen, in declaration order.
	buckets []string
}

func (f *tfBucketFacts) init() {
	if f.pending == nil {
		f.pending, f.aliases, f.covered = map[string]string{}, map[string]string{}, map[string]bool{}
	}
}

// noteBucket records one aws_s3_bucket and the no-versioning finding it produced, if any.
func (f *tfBucketFacts) noteBucket(name, body string, findings []ports.MisconfigRawFinding) {
	f.init()
	key := "aws_s3_bucket." + name
	f.buckets = append(f.buckets, key)
	if lit, ok := tfAttributeLiteral(body, tfBucketAttr); ok {
		if m := tfQuotedValue.FindStringSubmatch(lit); m != nil {
			f.aliases[m[1]] = key
		}
	}
	for _, fi := range findings {
		if fi.RuleID == "terraform-s3-no-versioning" {
			f.pending[fmt.Sprintf("%s|%d", fi.File, fi.Line)] = key
		}
	}
}

// noteVersioning records one Enabled aws_s3_bucket_versioning resource and the bucket it names.
func (f *tfBucketFacts) noteVersioning(body string) {
	f.init()
	lit, ok := tfAttributeLiteral(body, tfBucketAttr)
	if !ok {
		f.unbound++
		return
	}
	if m := tfBucketRefName.FindStringSubmatch(lit); m != nil {
		f.covered["aws_s3_bucket."+m[1]] = true
		return
	}
	if m := tfQuotedValue.FindStringSubmatch(lit); m != nil {
		f.covered["name:"+m[1]] = true
		return
	}
	f.unbound++
}

// apply drops the no-versioning finding of each bucket an Enabled versioning resource actually protects.
// A versioning resource whose bucket reference did not resolve suppresses nothing unless the module holds a
// single bucket, because suppressing across unrelated buckets is how a real unversioned bucket disappears.
func (f *tfBucketFacts) apply(in []ports.MisconfigRawFinding) []ports.MisconfigRawFinding {
	f.init()
	if len(f.covered) == 0 && f.unbound == 0 {
		return in
	}
	soleBucket := ""
	if f.unbound > 0 && len(f.buckets) == 1 {
		soleBucket = f.buckets[0]
	}
	out := in[:0]
	for _, fi := range in {
		key, isBucketOrigin := f.pending[fmt.Sprintf("%s|%d", fi.File, fi.Line)]
		if isBucketOrigin && fi.RuleID == "terraform-s3-no-versioning" {
			if f.covered[key] || key == soleBucket {
				continue
			}
			for lit, bucket := range f.aliases {
				if bucket == key && f.covered["name:"+lit] {
					key = ""
					break
				}
			}
			if key == "" {
				continue
			}
		}
		out = append(out, fi)
	}
	return out
}

// tfDropStructurallyAssessed removes the line-level policy rules inside a document that was already read as
// statements. Outside such a span the line rules still run, so a policy this scan could not evaluate keeps
// its literal detection rather than disappearing.
func tfDropStructurallyAssessed(in []ports.MisconfigRawFinding, spans tfPolicySpans, rel string, line int) []ports.MisconfigRawFinding {
	if spans == nil {
		return in
	}
	out := in[:0]
	for _, f := range in {
		switch f.RuleID {
		case "terraform-iam-wildcard", "terraform-iam-wildcard-resource", "terraform-wildcard-principal":
			if spans.covers(rel, line, f.RuleID) {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

// tfAttributeLiteral returns the right-hand side of the first line of body matching re.
func tfAttributeLiteral(body string, re *regexp.Regexp) (string, bool) {
	for _, line := range strings.Split(body, "\n") {
		if m := re.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			return strings.TrimSpace(m[1]), true
		}
	}
	return "", false
}

// scanTerraform runs the owned Terraform checks over one .tf file on its own. The file is parsed and its
// own variable defaults and locals are resolved before the rules run; nothing outside the file is read.
func scanTerraform(ctx context.Context, rel string, data []byte) ([]ports.MisconfigRawFinding, error) {
	ws, err := buildTFWorkspace(ctx, []tfInputFile{{rel: rel, data: data}}, nil)
	if err != nil {
		return nil, err
	}
	out, _, _, err := ws.scanWorkspace(ctx)
	return out, err
}

// scanTerraformText runs the owned Terraform checks over one file's NORMALIZED source: the text produced by
// lowerTFSource, in which every attribute whose value could be evaluated carries that value instead of its
// source spelling, with the original line numbering intact. A file that did not parse is passed through
// unchanged, so a syntax error degrades to literal matching rather than to no scan at all. record, when not nil,
// receives what the open-network findings open.
func scanTerraformText(rel, text string, parsed bool, facts *tfBucketFacts, policySpans tfPolicySpans, record *tfOpenRecord) []ports.MisconfigRawFinding {
	fromJSON := strings.HasSuffix(strings.ToLower(rel), ".tf.json")
	source := strings.Split(text, "\n")
	lines, places := tfUnfoldRuleLists(source, parsed)
	var out []ports.MisconfigRawFinding

	type frame struct {
		typ, name string
		depth     int
		start     int
		body      strings.Builder
	}
	var stack []*frame
	depth := 0
	if facts == nil {
		facts = &tfBucketFacts{}
	}
	facts.init()
	// subBlock tracks the innermost ingress/egress/security_rule sub-block so an open CIDR can be attributed to the
	// right direction; subOpenDepth is the brace depth at which it opened, used to clear it on close.
	subBlock := ""
	subOpenDepth := 0
	// openCIDRAttr carries the CIDR attribute whose value list is still open across lines, so a literal on
	// a continuation line is still attributed to the attribute that assigns it:
	//
	//	cidr_blocks = [
	//	  "0.0.0.0/0",
	//	]
	openCIDRAttr := ""
	// braceStack holds the line index where each currently-open brace block started, so the innermost
	// block a line sits in can be walked when a rule needs the block's own attributes.
	var braceStack []int
	// openOnLine holds the "rule|line" of each open-network finding from a line that holds several pieces.
	openOnLine := map[string]bool{}

	for i, raw := range lines {
		place := places[i]
		line := stripHCLComment(raw)
		trimmed := strings.TrimSpace(line)
		if m := tfResourceOpen.FindStringSubmatch(trimmed); m != nil {
			stack = append(stack, &frame{typ: m[1], name: m[2], depth: depth, start: place.line})
		}
		if m := tfModuleOpen.FindStringSubmatch(trimmed); m != nil {
			stack = append(stack, &frame{typ: "module:" + m[1], name: m[1], depth: depth, start: place.line})
		}
		braces := tfBraceMask(line)
		// The brace is expected on the same line as ingress/egress (the near-universal HCL style); a
		// brace on the following line would miss attribution, acceptable for this depth heuristic.
		if m := tfSubBlockOpen.FindStringSubmatch(trimmed); m != nil && strings.Contains(braces, "{") {
			name := m[1]
			if name == "" {
				name = m[2]
			}
			subBlock, subOpenDepth = name, depth
		}
		if place.list != "" {
			subBlock, subOpenDepth = place.list, depth // each object of the list is a rule of its own
		}
		curType, curName := "", ""
		if len(stack) > 0 {
			curType, curName = stack[len(stack)-1].typ, stack[len(stack)-1].name
			if place.first { // the block rules count the lines of the body, so it keeps the lines of the file
				stack[len(stack)-1].body.WriteString(strings.TrimSpace(stripHCLComment(source[place.line-1])))
				stack[len(stack)-1].body.WriteByte('\n')
			}
		}
		cidrMatch := tfCIDRAttrAssign.FindStringSubmatch(trimmed)
		cidrAttr := openCIDRAttr
		if cidrMatch != nil {
			cidrAttr = strings.ToLower(cidrMatch[1])
		}
		// The enclosing block's direction attribute is only read when an open CIDR is actually on the line,
		// so the block walk costs nothing on the overwhelming majority of lines.
		blockDir, blockAction := "", ""
		var net *tfNetAttribution
		if len(braceStack) > 0 && ((cidrAttr != "" && tfOpenCIDR.MatchString(trimmed)) || tfAzureNsgOpen.MatchString(trimmed) || tfAzureNsgOpenTo.MatchString(trimmed)) {
			// A rule opened on the matched line itself (a folded or one-line block) is not the block the walk
			// would read, so never read the enclosing block's direction, action, or ports/protocol for it.
			if !strings.Contains(braces, "{") {
				open := braceStack[len(braceStack)-1]
				blockDir = tfBlockDirection(lines, open)
				blockAction = tfBlockAction(lines, open)
				net = tfNetworkAttribution(lines, open, places[open].line, trimmed, curType, curName, subBlock)
			} else if subBlock != "" {
				net = tfNetOneLineAttribution(place.line, trimmed, curType, curName, subBlock)
			}
		}
		found := tfDropStructurallyAssessed(tfLineRules(rel, place.line, trimmed, curType, subBlock, cidrAttr, blockDir, blockAction, net), policySpans, rel, place.line)
		if net != nil && place.list != "" {
			for j := range found {
				// Several rules can share this line. The first keeps the plain identity of the line, and each
				// later one names its object and field, so it is not dropped as a repeat.
				key := fmt.Sprintf("%s|%d", found[j].RuleID, place.line)
				if openOnLine[key] {
					found[j].ListItem = fmt.Sprintf("%s #%d %s", place.list, place.object, cidrAttr)
				}
				openOnLine[key] = true
				if opened := net.specs[0].opened(); opened != "" && record != nil {
					record.lists[tfRowKey(found[j])] = tfListPort{resource: curType + "." + curName, list: place.list, families: tfNetFamilies(trimmed), opened: opened}
				}
			}
		}
		if net != nil && fromJSON && record != nil && subBlock != "" && !strings.HasPrefix(curType, "module:") {
			// A JSON list is rendered as blocks on lines of their own.
			if opened := net.specs[0].opened(); opened != "" {
				for _, f := range found {
					record.lists[tfRowKey(f)] = tfListPort{resource: curType + "." + curName, list: subBlock, families: tfNetFamilies(trimmed), opened: opened}
				}
			}
		}
		if record != nil {
			for _, f := range found {
				record.note(f, trimmed, net)
			}
		}
		out = append(out, found...)
		// Braces apply in line order, so a "}, {" line closes one list object and records the next one.
		for _, c := range braces {
			switch {
			case c == '{':
				braceStack = append(braceStack, i)
			case c == '}' && len(braceStack) > 0:
				braceStack = braceStack[:len(braceStack)-1]
			}
		}
		switch {
		case cidrMatch != nil && strings.Count(trimmed, "[") > strings.Count(trimmed, "]"):
			openCIDRAttr = cidrAttr // the list continues on the following lines
		case cidrMatch != nil, openCIDRAttr != "" && strings.Contains(trimmed, "]"):
			openCIDRAttr = ""
		}

		depth += strings.Count(braces, "{") - strings.Count(braces, "}")
		if depth < 0 {
			depth = 0
		}
		if subBlock != "" && depth <= subOpenDepth {
			subBlock = "" // the ingress/egress sub-block closed
		}
		for len(stack) > 0 && depth <= stack[len(stack)-1].depth {
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if strings.HasPrefix(f.typ, "module:") {
				out = append(out, tfModuleRules(rel, f.start, f.body.String())...)
			} else {
				blockFindings := tfBlockRules(rel, f.typ, f.start, f.body.String()) // block-level missing-setting rules
				switch f.typ {
				case "aws_s3_bucket":
					facts.noteBucket(f.name, f.body.String(), blockFindings)
				case "aws_s3_bucket_versioning":
					if strings.Contains(f.body.String(), `"Enabled"`) {
						facts.noteVersioning(f.body.String())
					}
				}
				out = append(out, blockFindings...)
			}
		}
	}
	return out
}

// tfBlockRules applies whole-block "recommended secure setting is missing" rules to a resource block –
// the posture comprehensive scanners (tfsec/Trivy) use for cloud hardening. A rule fires when a resource
// of a given type does not contain the attribute that enables the secure behavior.
func tfBlockRules(rel, resType string, line int, body string) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	has := func(attr string) bool { return strings.Contains(body, attr) }
	add := func(rule, title string, sev shared.Severity, desc string) {
		out = append(out, ports.MisconfigRawFinding{
			File: rel, Line: line, RuleID: rule, Title: title, Severity: sev, Resource: "Terraform " + clip(resType), Description: desc,
		})
	}
	switch resType {
	case "aws_db_instance":
		value, present := tfDirectAttribute(
			body,
			"deletion_protection",
		)

		if !present || value == "false" {
			add(
				"terraform-rds-deletion-protection-disabled",
				"RDS deletion protection is not enabled",
				shared.SeverityLow,
				"The RDS DB instance does not enable deletion protection, so it can be deleted without first removing an explicit protection control. Set deletion_protection = true to reduce the risk of accidental or unauthorized deletion.",
			)
		}
		if !has("storage_encrypted") {
			add("terraform-rds-no-encryption", "RDS storage not encrypted at rest", shared.SeverityHigh,
				"The RDS DB instance sets no storage_encrypted = true, so the underlying storage and backups are unencrypted at rest. Set storage_encrypted = true (and kms_key_id for a customer-managed key).")
		}
		if !has("iam_database_authentication_enabled") {
			add("terraform-rds-iam-auth-disabled", "RDS IAM database authentication disabled", shared.SeverityLow,
				"The RDS DB instance does not enable IAM database authentication, so access relies solely on static database passwords. Set iam_database_authentication_enabled = true to use short-lived IAM credentials.")
		}
	case "aws_ecr_repository":
		if !has("image_tag_mutability") || strings.Contains(body, `image_tag_mutability = "MUTABLE"`) {
			add("terraform-ecr-mutable-tags", "ECR image tags are mutable", shared.SeverityLow,
				"The ECR repository does not set image_tag_mutability = \"IMMUTABLE\", so a pushed tag can be overwritten, breaking image provenance. Set it to IMMUTABLE.")
		}
		if !has("encryption_configuration") {
			add("terraform-ecr-no-cmk", "ECR repository not encrypted with a customer-managed key", shared.SeverityLow,
				"The ECR repository sets no encryption_configuration, so images use the default AWS-managed key. Configure a customer-managed KMS key for stronger key control.")
		}
		if !has("image_scanning_configuration") {
			add("terraform-ecr-no-scan", "ECR image scanning not enabled", shared.SeverityLow,
				"The ECR repository declares no image_scanning_configuration, so pushed images are not scanned for known vulnerabilities. Add image_scanning_configuration { scan_on_push = true }.")
		}
	case "aws_cloudwatch_log_group":
		if !has("kms_key_id") {
			add("terraform-cloudwatch-unencrypted", "CloudWatch log group not encrypted with KMS", shared.SeverityLow,
				"The log group sets no kms_key_id, so logs are not encrypted with a customer-managed key. Set kms_key_id to a KMS key ARN.")
		}
		if !has("retention_in_days") {
			add("terraform-cloudwatch-no-retention", "CloudWatch log group has no retention", shared.SeverityLow,
				"The log group sets no retention_in_days, so logs are kept forever, growing cost and audit surface indefinitely. Set retention_in_days to a bounded value.")
		}
	case "aws_dynamodb_table":
		if !has("server_side_encryption") {
			add("terraform-dynamodb-unencrypted", "DynamoDB table not encrypted with a CMK", shared.SeverityMedium,
				"The table declares no server_side_encryption block, so it uses the default AWS-owned key. Add server_side_encryption { enabled = true, kms_key_arn = ... }.")
		}
		if !has("point_in_time_recovery") {
			add("terraform-dynamodb-no-pitr", "DynamoDB point-in-time recovery disabled", shared.SeverityLow,
				"The table enables no point_in_time_recovery, so there is no continuous backup to restore from. Add point_in_time_recovery { enabled = true }.")
		}
	case "aws_sns_topic":
		if !has("kms_master_key_id") {
			add("terraform-sns-unencrypted", "SNS topic not encrypted", shared.SeverityMedium,
				"The SNS topic sets no kms_master_key_id, so messages are not encrypted at rest. Set kms_master_key_id to a KMS key.")
		}
	case "aws_kms_key":
		if !has("enable_key_rotation") {
			add("terraform-kms-no-rotation", "KMS key rotation not enabled", shared.SeverityLow,
				"The KMS key sets no enable_key_rotation = true, so the key material is never rotated automatically, lengthening the window in which a compromised key stays valid. Set enable_key_rotation = true.")
		}
	case "aws_ebs_volume":
		// A missing `encrypted` leaves the volume unencrypted at rest (the AWS default). An explicit
		// `encrypted = false` is already caught by the line-level terraform-encryption-disabled rule, so
		// only the absent-attribute case is handled here to avoid a duplicate finding.
		if !has("encrypted") {
			add("terraform-ebs-unencrypted", "EBS volume not encrypted at rest", shared.SeverityMedium,
				"The aws_ebs_volume sets no encrypted = true, so the volume is unencrypted at rest. Set encrypted = true (and kms_key_id for a customer-managed key).")
		}
	case "aws_s3_bucket":
		if !has("logging") {
			add("terraform-s3-no-logging", "S3 bucket access logging disabled", shared.SeverityLow,
				"The bucket configures no access logging, so object access is not audited. Enable server access logging (a logging block or an aws_s3_bucket_logging resource).")
		}
		if !has("versioning") {
			add("terraform-s3-no-versioning", "S3 bucket versioning not enabled", shared.SeverityLow,
				"The bucket enables no versioning, so an overwritten or deleted object cannot be recovered, weakening resilience against accidental loss and ransomware. Add a versioning block (or an aws_s3_bucket_versioning resource) with status = \"Enabled\".")
		}
	case "aws_efs_file_system":
		if !has("encrypted") {
			add("terraform-efs-unencrypted", "EFS file system not encrypted at rest", shared.SeverityMedium,
				"The aws_efs_file_system sets no encrypted = true, so the file system is unencrypted at rest. Set encrypted = true (and kms_key_id for a customer-managed key).")
		}
	case "aws_sqs_queue":
		if !has("kms_master_key_id") && !has("sqs_managed_sse_enabled") {
			add("terraform-sqs-unencrypted", "SQS queue not encrypted at rest", shared.SeverityLow,
				"The SQS queue enables no server-side encryption (neither kms_master_key_id nor sqs_managed_sse_enabled), so messages are not encrypted at rest. Enable SSE.")
		}
		if !has("redrive_policy") {
			add("terraform-sqs-no-dlq", "SQS queue has no dead-letter queue", shared.SeverityLow,
				"The SQS queue sets no redrive_policy, so messages that repeatedly fail processing are lost rather than moved to a dead-letter queue. Configure a redrive_policy pointing at a DLQ.")
		}
	case "aws_elasticache_replication_group":
		if !has("at_rest_encryption_enabled") {
			add("terraform-elasticache-unencrypted", "ElastiCache not encrypted at rest", shared.SeverityMedium,
				"The ElastiCache replication group sets no at_rest_encryption_enabled = true, so cached data is unencrypted at rest. Set at_rest_encryption_enabled = true.")
		}
	case "aws_redshift_cluster":
		if !has("encrypted") {
			add("terraform-redshift-unencrypted", "Redshift cluster not encrypted at rest", shared.SeverityHigh,
				"The Redshift cluster sets no encrypted = true, so the warehouse data is unencrypted at rest. Set encrypted = true (and a kms_key_id for a customer-managed key).")
		}
	case "aws_kinesis_stream":
		if !has("encryption_type") {
			add("terraform-kinesis-unencrypted", "Kinesis stream not encrypted at rest", shared.SeverityMedium,
				"The Kinesis stream sets no encryption_type, so records are not encrypted at rest with a KMS key. Set encryption_type = \"KMS\" and a kms_key_id.")
		}
	case "aws_cloudtrail":
		if !has("enable_log_file_validation") {
			add("terraform-cloudtrail-no-log-validation", "CloudTrail log file validation disabled", shared.SeverityLow,
				"The trail sets no enable_log_file_validation = true, so tampering with delivered log files cannot be detected. Set enable_log_file_validation = true.")
		}
		if !has("is_multi_region_trail") {
			add("terraform-cloudtrail-not-multi-region", "CloudTrail is not multi-region", shared.SeverityLow,
				"The trail sets no is_multi_region_trail = true, so activity in other regions is not captured, leaving audit gaps. Set is_multi_region_trail = true.")
		}
	case "aws_lb", "aws_alb":
		if !has("access_logs") {
			add("terraform-lb-no-access-logs", "Load balancer access logging disabled", shared.SeverityLow,
				"The load balancer declares no access_logs block, so request-level access is not recorded for audit or incident response. Add an access_logs block writing to an S3 bucket.")
		}
	case "aws_api_gateway_stage":
		if !has("access_log_settings") {
			add("terraform-apigw-no-logging", "API Gateway stage access logging disabled", shared.SeverityLow,
				"The API Gateway stage declares no access_log_settings, so requests are not logged for audit or troubleshooting. Add access_log_settings with a destination_arn and format.")
		}
	case "aws_eks_cluster":
		if !has("enabled_cluster_log_types") {
			add("terraform-eks-no-logging", "EKS control-plane logging disabled", shared.SeverityLow,
				"The EKS cluster sets no enabled_cluster_log_types, so control-plane logs (api, audit, authenticator, ...) are not exported to CloudWatch. Enable the relevant log types.")
		}
		out = append(out, tfEKSDefaultPublicEndpoint(rel, line, body)...)
		out = append(out, tfEKSLoggingRules(rel, line, body)...)
		out = append(out, tfEKSPublicCIDRRules(rel, line, body)...)
	case "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule":
		if !tfHasDescription(body) {
			out = append(out, tfSGRuleNoDescription(rel, line, resType, "The "+resType+" sets no description"))
		}
	case "aws_lambda_function":
		if !has("dead_letter_config") {
			add("terraform-lambda-no-dlq", "Lambda function has no dead-letter queue", shared.SeverityLow,
				"The Lambda function sets no dead_letter_config, so asynchronous invocations that exhaust retries are dropped silently. Configure a dead_letter_config target (SQS or SNS).")
		}
	case "aws_autoscaling_group":
		if !has("health_check_type") {
			add("terraform-asg-no-health-check", "Auto Scaling group has no health check type", shared.SeverityLow,
				"The Auto Scaling group sets no health_check_type, so it defaults to EC2 status checks and will not replace instances whose application has failed but whose VM is still running. Set health_check_type = \"ELB\" where a load balancer is attached.")
		}
	case "aws_cloudfront_distribution":
		if !has("default_root_object") {
			add("terraform-cloudfront-no-default-root", "CloudFront has no default root object", shared.SeverityLow,
				"The CloudFront distribution sets no default_root_object, so a request to the root path can list or expose unintended content. Set default_root_object (for example \"index.html\").")
		}
	case "google_compute_instance":
		if has("access_config") {
			add("terraform-gcp-compute-public-ip", "Compute instance has a public IP", shared.SeverityMedium,
				"The Compute Engine instance declares an access_config block, which assigns an external (public) IP, widening its network exposure. Remove access_config and reach the instance through a bastion, IAP, or Cloud NAT.")
		}
	case "aws_security_group":
		if !has("description") {
			add("terraform-sg-no-description", "Security group has no description", shared.SeverityInfo,
				"The security group sets no description, making its intent unclear and audits harder. Add a description explaining what the group is for.")
		}
		for _, kind := range []string{"ingress", "egress"} {
			for _, sb := range tfBodySubBlocks(body, kind) {
				if sb.dynamic && !tfDynamicForEachResolved(sb.text) {
					continue // an unresolved collection may generate no rule at all
				}
				if !strings.Contains(sb.text, "description") {
					out = append(out, tfSGRuleNoDescription(rel, line+sb.offset, resType, "An inline "+kind+" rule of the security group sets no description"))
				}
			}
		}
	case "aws_default_vpc", "aws_default_security_group", "aws_default_subnet", "aws_default_route_table":
		add("terraform-default-resource-managed", "Default AWS resource managed by Terraform", shared.SeverityLow,
			"Terraform manages a default AWS resource ("+clip(resType)+"), which adopts a pre-existing, shared default rather than creating a purpose-built resource. Create explicit resources instead of adopting account defaults.")
	case "aws_s3_bucket_versioning":
		// The modern split resource. Anything other than an Enabled status (Suspended, Disabled, or an
		// unset status) leaves versioning off.
		if !strings.Contains(body, `"Enabled"`) {
			add("terraform-s3-no-versioning", "S3 bucket versioning not enabled", shared.SeverityLow,
				"The aws_s3_bucket_versioning resource does not set status = \"Enabled\" (it is Suspended, Disabled, or unset), so object versions are not retained. Set versioning_configuration { status = \"Enabled\" }.")
		}
	case "aws_instance", "aws_launch_template":
		if tfIMDSv1Reachable(body) {
			add("terraform-imdsv2-not-required", "IMDSv2 not enforced", shared.SeverityMedium,
				"The instance does not require IMDSv2 (metadata_options { http_tokens = \"required\" }), leaving the metadata service reachable via the SSRF-prone IMDSv1. Require IMDSv2.")
		}
		if resType == "aws_instance" {
			out = append(out, tfInstanceBlockDeviceRules(rel, line, body)...)
		}
	}
	return out
}

// tfLineRules applies the per-line attribute checks, scoping by the enclosing resource type (and, for an
// open CIDR, the ingress/egress sub-block) where it matters.
// tfBlockDirection returns the direction the block opened on line start declares, or "" when it declares
// none. It walks only that block: the scan stops at the brace that closes it, so a neighbouring rule's
// direction can never be read by mistake.
func tfBlockDirection(lines []string, start int) string {
	depth := 1
	for i := start + 1; i < len(lines) && depth > 0; i++ {
		prevDepth := depth
		var line string
		line, depth = tfBlockStep(tfStripLineComments(lines[i]), depth)
		if prevDepth != 1 {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if m := tfDirectionAttr.FindStringSubmatch(trimmed); m != nil {
			switch strings.ToLower(m[1]) {
			case "egress", "outbound":
				return "egress"
			case "ingress", "inbound":
				return "ingress"
			}
		}
		if m := tfEgressBool.FindStringSubmatch(trimmed); m != nil {
			if strings.EqualFold(m[1], "true") {
				return "egress"
			}
			return "ingress"
		}
	}
	return "" // the block closed without declaring a direction
}

// tfBlockStep applies line's braces, in order, to the depth of a walk that starts at 1 inside a block. It
// returns the new depth and the text before the brace that closes the block, so the next list object
// opened on the same "}, {" line is never read as part of this one.
func tfBlockStep(line string, depth int) (string, int) {
	for j, c := range tfBraceMask(line) {
		switch c {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return line[:j], 0
			}
		}
	}
	return line, depth
}

// tfBraceMask returns line with quoted text and /* */ comments blanked to spaces, so only structural
// braces remain and every index still points at the same byte of line. A "}, {" inside a description
// or a comment then cannot end one block and start another.
// shortcut: a /* */ comment spanning lines is not tracked, matching stripHCLComment; carry comment state
// across lines if such comments ever hold unbalanced braces in practice.
func tfBraceMask(line string) string {
	b := []byte(line)
	inQ, inC := false, false
	for i := 0; i < len(b); i++ {
		switch {
		case inC:
			closing := b[i] == '*' && i+1 < len(b) && b[i+1] == '/'
			b[i] = ' '
			if closing {
				b[i+1] = ' '
				inC = false
				i++
			}
		case tfQuoteAt(line, i):
			inQ = !inQ
		case inQ:
			b[i] = ' '
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			inC = true
			b[i], b[i+1] = ' ', ' '
			i++
		}
	}
	return string(b)
}

// tfBlockAction returns the allow/deny decision the block opened on line start declares, or "" when it
// declares none. A network rule that DENIES a range restricts access rather than granting it, so an
// exposure finding must not be produced from its CIDR. The walk stops at the brace that closes the block,
// so a neighbouring rule's decision can never be read by mistake.
func tfBlockAction(lines []string, start int) string {
	depth := 1
	for i := start + 1; i < len(lines) && depth > 0; i++ {
		prevDepth := depth
		var line string
		line, depth = tfBlockStep(tfStripLineComments(lines[i]), depth)
		if prevDepth != 1 {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if m := tfRuleAction.FindStringSubmatch(trimmed); m != nil {
			return strings.ToLower(m[1])
		}
		if m := tfFirewallDecision.FindStringSubmatch(trimmed); m != nil {
			return strings.ToLower(m[1])
		}
	}
	return "" // the block closed without declaring a decision
}

// tfAzureOpen says whether the text opens an Azure rule to any source or, for an outbound rule, to any destination.
// A rule without a readable direction counts as inbound. Rules written as objects on one line carry their own
// direction and decision.
func tfAzureOpen(text, dir, action string) (in, out bool) {
	from, to := tfAzureNsgOpen.MatchString(text), tfAzureNsgOpenTo.MatchString(text)
	if !from && !to {
		return false, false
	}
	objects := tfInlineObjects(text)
	if len(objects) == 0 {
		return from && dir != "egress" && action != "deny", to && dir == "egress" && action != "deny"
	}
	for _, fields := range objects {
		if side, egress := tfInlineAzureSide(fields); side != "" {
			in, out = in || !egress, out || egress
		}
	}
	return in, out
}

// tfInlineAzureSide returns the field that opens a rule written as an object on one line, or "".
func tfInlineAzureSide(fields []string) (side string, egress bool) {
	block := append([]string{""}, fields...) // the walks start after the line that opens the block
	open := tfAzureNsgOpen
	if egress = tfBlockDirection(block, 0) == "egress"; egress {
		open = tfAzureNsgOpenTo
	}
	if i := slices.IndexFunc(fields, open.MatchString); i >= 0 && tfBlockAction(block, 0) != "deny" {
		return fields[i], egress
	}
	return "", egress
}

// tfInlineObjects returns the fields of each object that opens on the line, without those of the objects inside it.
func tfInlineObjects(text string) [][]string {
	type object struct {
		begin  int
		lists  int // the brackets open in the current field, whose commas do not end it
		fields []string
	}
	var open []object
	var out [][]string
	mask := tfBraceMask(text)
	cut := func(end int) {
		o := &open[len(open)-1]
		if o.begin < end {
			field := tfRuleObjectKey.ReplaceAllString(strings.TrimSpace(text[o.begin:end]), "$1 = ")
			o.fields = append(o.fields, field)
		}
		o.begin, o.lists = end+1, 0
	}
	for j := 0; j < len(mask); j++ {
		if mask[j] == '{' {
			open = append(open, object{begin: j + 1})
			continue
		}
		if len(open) == 0 {
			continue
		}
		switch mask[j] {
		case '[', '(':
			open[len(open)-1].lists++
			continue
		case ']', ')':
			open[len(open)-1].lists--
			continue
		case ',':
			if open[len(open)-1].lists > 0 {
				continue
			}
		case '}':
		default:
			continue
		}
		cut(j)
		if mask[j] == '}' {
			out = append(out, open[len(open)-1].fields)
			if open = open[:len(open)-1]; len(open) > 0 {
				open[len(open)-1].begin = j + 1
			}
		}
	}
	for len(open) > 0 { // the line ends inside these objects
		cut(len(text))
		out = append(out, open[len(open)-1].fields)
		if open = open[:len(open)-1]; len(open) > 0 {
			open[len(open)-1].begin = len(text)
		}
	}
	return out
}

func tfLineRules(rel string, line int, text, resType, subBlock, cidrAttr, blockDir, blockAction string, net *tfNetAttribution) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	add := func(rule, title string, sev shared.Severity, desc string) {
		res := "Terraform"
		if resType != "" {
			res = "Terraform " + clip(resType)
		}
		out = append(out, ports.MisconfigRawFinding{
			File: rel, Line: line, RuleID: rule, Title: title, Severity: sev, Resource: res, Description: desc,
		})
	}
	// addNet is add for an open-network finding: it names the rule's own resource and appends the
	// protocol, ports, address family and supported service read from that rule block alone.
	addNet := func(rule, title string, sev shared.Severity, desc string) {
		add(rule, title, sev, desc)
		if net == nil {
			return
		}
		f := &out[len(out)-1]
		f.Resource = "Terraform " + clip(net.resource)
		f.Description += net.summary()
	}
	lower := strings.ToLower(resType)

	if tfPublicACL.MatchString(text) && (strings.Contains(lower, "s3") || strings.Contains(lower, "bucket") || resType == "") {
		add("terraform-public-bucket-acl", "Object storage granted a public ACL", shared.SeverityHigh,
			"A storage-bucket ACL is set to a public value (public-read / public-read-write / authenticated-read), exposing the bucket contents. Use a private ACL and grant access via IAM or a bucket policy.")
	}
	if tfEncFalse.MatchString(text) {
		add("terraform-encryption-disabled", "Encryption explicitly disabled", shared.SeverityHigh,
			"An encryption attribute is set to false, so data is stored unencrypted at rest. Enable encryption (and, where supported, a customer-managed key).")
	}
	if tfPublicRDS.MatchString(text) {
		add("terraform-db-publicly-accessible", "Database is publicly accessible", shared.SeverityHigh,
			"publicly_accessible = true puts the database on a public endpoint reachable from the internet. Set it to false and reach the database through a private subnet / VPC.")
	}
	if tfPabDisabled.MatchString(text) {
		add("terraform-public-access-block-disabled", "Public-access block disabled", shared.SeverityMedium,
			"An S3 public-access-block guard is set to false, weakening the account/bucket protection against accidental public exposure. Keep all four block settings true.")
	}
	// cidrAttr is the gate: the literal has to be the value assigned to an allowing range attribute.
	// The attribute name is stronger evidence than the resource type ever was, so it replaces the old
	// security_group/firewall/ingress type check, which also missed Azure's azurerm_network_security_rule.
	// A rule with two sides is open to the internet by its source if it is inbound and by its destination if it is
	// outbound. The other side names the hosts the rule protects.
	ownSide := blockDir == "egress" && strings.HasPrefix(cidrAttr, "source_") || blockDir == "ingress" && strings.HasPrefix(cidrAttr, "destination_")
	azureIn, azureOut := tfAzureOpen(text, blockDir, blockAction)
	if cidrAttr != "" && tfOpenCIDR.MatchString(text) && blockAction != "deny" && !ownSide {
		// Direction comes from the sub-block, the block's own type/direction attribute, the resource type,
		// or the CIDR attribute itself: GCP's destination_ranges and Azure's destination_address_prefix are
		// egress by name. An explicit attribute wins over the resource type, because that is the shape
		// aws_security_group_rule uses and the type name says nothing about direction there.
		if blockDir == "ingress" {
			addNet("terraform-open-cidr", "Network rule open to the whole internet", shared.SeverityHigh,
				"A security-group / firewall rule allows 0.0.0.0/0 (or ::/0), exposing the port to the entire internet. Restrict the CIDR to the specific ranges that need access.")
		} else if blockDir == "egress" || subBlock == "egress" || strings.Contains(lower, "egress") || strings.HasPrefix(cidrAttr, "destination") {
			addNet("terraform-open-egress", "Security group egress open to the whole internet", shared.SeverityMedium,
				"An egress rule allows 0.0.0.0/0 (or ::/0), letting the workload reach any host on the internet and easing data exfiltration if it is compromised. Restrict egress to the destinations it actually needs.")
		} else {
			addNet("terraform-open-cidr", "Network rule open to the whole internet", shared.SeverityHigh,
				"A security-group / firewall rule allows 0.0.0.0/0 (or ::/0), exposing the port to the entire internet. Restrict the CIDR to the specific ranges that need access.")
		}
	} else if azureOut {
		addNet("terraform-open-egress", "Security group egress open to the whole internet", shared.SeverityMedium,
			"An outbound Azure network security rule sets destination_address_prefix to \"*\" or 0.0.0.0/0, letting the workload reach any host on the internet and easing data exfiltration if it is compromised. Restrict egress to the destinations it actually needs.")
	}
	if tfIAMWildcard.MatchString(text) {
		add("terraform-iam-wildcard", "IAM policy grants a wildcard action", shared.SeverityMedium,
			"An IAM policy statement uses a wildcard action (\"*\"), granting far more than the workload needs. Scope the policy to the specific actions required.")
	}
	if m := tfSecretAttr.FindStringSubmatch(text); m != nil {
		v := strings.TrimSpace(m[2])
		if v != "" && !strings.Contains(v, "${") && !strings.HasPrefix(v, "var.") && !strings.HasPrefix(v, "data.") {
			add("terraform-plaintext-secret", "Secret hardcoded in Terraform", shared.SeverityHigh,
				"A secret-named attribute is assigned a literal value in the Terraform source, so the credential is committed to version control. Reference a variable, a secret manager, or a data source instead.")
		}
	}

	// authz — over-broad grants / public exposure expressed as explicit values.
	if tfResourceWildcard.MatchString(text) {
		add("terraform-iam-wildcard-resource", "IAM policy grants a wildcard resource", shared.SeverityHigh,
			"An IAM policy statement targets every resource (\"*\"), so the granted actions apply account-wide rather than to specific ARNs. Scope Resource to the specific ARNs the workload needs.")
	}
	if tfWildcardPrincipal.MatchString(text) {
		add("terraform-wildcard-principal", "Policy grants access to any principal", shared.SeverityHigh,
			"A resource policy grants access to any principal (\"*\"), effectively making the resource public. Scope the principal to specific accounts, roles, or services, and add conditions.")
	}
	if resType == "aws_lambda_permission" && tfLambdaPublic.MatchString(text) {
		add("terraform-lambda-public", "Lambda permission open to any principal", shared.SeverityHigh,
			"The aws_lambda_permission sets principal = \"*\", allowing any principal to invoke the function. Restrict principal to the specific service or account, and set source_arn/source_account.")
	}
	if tfApiNoAuth.MatchString(text) {
		add("terraform-api-gateway-no-auth", "API Gateway method has no authorization", shared.SeverityMedium,
			"An API Gateway method sets authorization = \"NONE\", so the endpoint is callable without authentication. Use an authorizer (IAM, Cognito, or a Lambda authorizer) unless the route is intentionally public.")
	}
	if tfAzureContainerPub.MatchString(text) {
		add("terraform-azure-storage-public-container", "Storage container allows public access", shared.SeverityHigh,
			"An Azure storage container sets container_access_type to blob or container, exposing its contents anonymously over the internet. Use \"private\" and grant access via SAS tokens or Azure AD.")
	}
	if tfAzurePublicNet.MatchString(text) {
		add("terraform-azure-public-network-access", "Public network access enabled", shared.SeverityMedium,
			"An Azure resource sets public_network_access_enabled = true, exposing its endpoint to the public internet. Set it to false and reach the resource through a private endpoint or service endpoint.")
	}
	if tfGcpPublicMember.MatchString(text) {
		add("terraform-gcp-public-iam-member", "IAM binding grants access to all users", shared.SeverityHigh,
			"A GCP IAM binding grants a role to allUsers or allAuthenticatedUsers, making the resource public. Grant the role to specific principals (users, groups, or service accounts) instead.")
	}
	if tfEksPublic.MatchString(text) {
		add("terraform-eks-public-endpoint", "EKS API endpoint publicly accessible", shared.SeverityMedium,
			"The EKS cluster sets endpoint_public_access = true, so the Kubernetes API server is reachable from the internet. Disable public access, or restrict it with public_access_cidrs and enable private access.")
	}
	if azureIn {
		addNet("terraform-azure-nsg-open", "Network security rule open to the whole internet", shared.SeverityHigh,
			"An Azure network security rule sets source_address_prefix to \"*\" or 0.0.0.0/0, exposing the port to the entire internet. Restrict the source to the specific address ranges that need access.")
	}
	if tfAdminPolicy.MatchString(text) && (strings.Contains(text, "policy_arn") || strings.Contains(text, "managed_policy_arns")) {
		add("terraform-iam-admin-policy", "Full administrator policy attached", shared.SeverityHigh,
			"A principal is granted the AdministratorAccess managed policy, which permits every action on every resource, violating least privilege. Attach a policy scoped to the actions the principal actually needs.")
	}

	// crypto — in-transit / at-rest weaknesses expressed as explicit values.
	if tfCloudfrontHTTP.MatchString(text) {
		add("terraform-cloudfront-allow-http", "CloudFront allows plaintext HTTP", shared.SeverityMedium,
			"A CloudFront cache behavior sets viewer_protocol_policy = \"allow-all\", so viewers can connect over plaintext HTTP, exposing traffic to interception. Use \"redirect-to-https\" or \"https-only\".")
	}
	if tfAzureHTTPSFalse.MatchString(text) {
		add("terraform-azure-storage-no-https", "Storage account allows plaintext HTTP", shared.SeverityMedium,
			"An Azure storage account disables HTTPS-only traffic (enable_https_traffic_only / https_traffic_only_enabled = false), so data can be transferred over plaintext HTTP. Require HTTPS-only traffic.")
	}
	if tfAzureMinTLS.MatchString(text) {
		add("terraform-azure-storage-min-tls", "Storage account allows an outdated TLS version", shared.SeverityMedium,
			"An Azure storage account sets min_tls_version to TLS1_0 or TLS1_1, both deprecated and vulnerable. Set min_tls_version = \"TLS1_2\" (or later).")
	}

	// hotspot / bugs — explicit weak values.
	if tfRdsNoBackup.MatchString(text) {
		add("terraform-rds-no-backup", "Database automated backups disabled", shared.SeverityMedium,
			"backup_retention_period = 0 disables automated RDS backups, so there is no point-in-time recovery after data loss. Set a non-zero retention period (for example 7).")
	}
	if tfRdsSingleAz.MatchString(text) {
		add("terraform-rds-no-multi-az", "RDS instance is single-AZ", shared.SeverityLow,
			"multi_az = false leaves the RDS instance in a single availability zone, so a zone outage takes the database down with no automatic failover. Set multi_az = true for production databases.")
	}
	if tfInstancePublic.MatchString(text) {
		add("terraform-instance-public-ip", "Instance assigned a public IP", shared.SeverityMedium,
			"associate_public_ip_address = true gives the instance a public IP, exposing it directly to the internet. Place it in a private subnet and reach it through a load balancer, bastion, or NAT.")
	}

	// maint — provisioners and drift suppression.
	if tfLocalExec.MatchString(text) {
		add("terraform-local-exec-provisioner", "local-exec provisioner used", shared.SeverityLow,
			"A local-exec provisioner runs an imperative command on the machine applying Terraform, which is non-idempotent, unversioned, and outside Terraform's dependency graph. Prefer a native resource or a data source; use provisioners only as a last resort.")
	}
	if tfRemoteExec.MatchString(text) {
		add("terraform-remote-exec-provisioner", "remote-exec provisioner used", shared.SeverityLow,
			"A remote-exec provisioner runs imperative commands over SSH/WinRM on the created resource, which is non-idempotent and outside Terraform's model. Bake configuration into the image or use a configuration-management tool instead.")
	}
	if tfIgnoreAll.MatchString(text) {
		add("terraform-lifecycle-ignore-all", "lifecycle ignores all changes", shared.SeverityLow,
			"A lifecycle block sets ignore_changes = all, so Terraform stops reconciling the resource entirely and silently hides configuration drift. Ignore only the specific attributes that are managed elsewhere.")
	}
	return out
}

// tfModuleRules applies module-block hygiene rules: a module sourced from a registry should pin a
// version, and a module sourced from a git URL should pin a ref.
func tfModuleRules(rel string, line int, body string) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	m := tfModuleSource.FindStringSubmatch(body)
	if m == nil {
		return out
	}
	src := m[1]
	add := func(rule, title string, sev shared.Severity, desc string) {
		out = append(out, ports.MisconfigRawFinding{
			File: rel, Line: line, RuleID: rule, Title: title, Severity: sev, Resource: "Terraform module", Description: desc,
		})
	}
	isLocal := strings.HasPrefix(src, "./") || strings.HasPrefix(src, "../")
	isGit := strings.Contains(src, "git::") || strings.HasPrefix(src, "git@") || strings.Contains(src, "github.com/") || strings.Contains(src, "bitbucket.org/") || strings.HasSuffix(src, ".git") || strings.Contains(src, ".git//")
	// A remote archive / VCS-other source (http(s), s3::, gcs::, hg::). version is not valid for these,
	// so nothing is pinned here. Checked after isGit so git::https URLs still go through the git branch.
	isRemote := strings.Contains(src, "://") || strings.HasPrefix(src, "s3::") || strings.HasPrefix(src, "gcs::") || strings.HasPrefix(src, "hg::")
	switch {
	case isLocal:
		// A local path module is versioned with the repository itself; nothing to pin.
	case isGit:
		if !strings.Contains(src, "?ref=") {
			add("terraform-module-unpinned-git", "Git-sourced module is not pinned to a ref", shared.SeverityLow,
				"The module is sourced from a git URL with no ?ref= revision, so a future apply can pull a different commit and change infrastructure unexpectedly. Pin the source to a tag or commit with ?ref=.")
		}
	case isRemote:
		// A remote archive source (http/s3/gcs/hg); version is not applicable, nothing to pin.
	case tfRegistryModule.MatchString(src):
		// A registry source (NAMESPACE/NAME/PROVIDER). It should pin a version constraint.
		if !tfModuleRef.MatchString(body) {
			add("terraform-module-no-version", "Registry module has no version constraint", shared.SeverityLow,
				"The module is sourced from a registry but sets no version, so a future apply can resolve a different, untested module release. Add a version constraint (for example version = \"~> 5.0\").")
		}
	}
	return out
}

// tfQuoteAt reports whether s[i] is a quote that opens or closes a string. A quote after an odd number of
// backslashes is part of the string; after an even number, as in "C:\\", it ends the string.
func tfQuoteAt(s string, i int) bool {
	if s[i] != '"' {
		return false
	}
	from := i
	for from > 0 && s[from-1] == '\\' {
		from--
	}
	return (i-from)%2 == 0
}

// stripHCLComment removes a trailing line comment (# or //) that starts outside a quoted string, so
// braces/values inside comments do not affect depth tracking or rule matching.
func stripHCLComment(line string) string {
	inQ := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if tfQuoteAt(line, i) {
			inQ = !inQ
			continue
		}
		if inQ {
			continue
		}
		if c == '#' || (c == '/' && i+1 < len(line) && line[i+1] == '/') {
			return line[:i]
		}
	}
	return line
}

func tfDirectAttribute(
	body string,
	attr string,
) (string, bool) {
	body = stripHCLBlockComments(body)
	depth := 0

	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)

		if depth == 1 {
			key, value, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(key) == attr {
				return strings.TrimSpace(value), true
			}
		}

		depth += strings.Count(line, "{")
		depth -= strings.Count(line, "}")

		if depth < 0 {
			depth = 0
		}
	}

	return "", false
}

// stripHCLBlockComments removes /* ... */ block comments from the given string,
// except when inside a quoted string. It preserves newline characters to maintain
// line counting and structure.
func stripHCLBlockComments(body string) string {
	var out strings.Builder
	out.Grow(len(body))
	inQ := false
	inC := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !inC && tfQuoteAt(body, i) {
			inQ = !inQ
			out.WriteByte(c)
			continue
		}
		if !inQ && !inC && c == '/' && i+1 < len(body) && body[i+1] == '*' {
			inC = true
			i++ // skip '*'
			continue
		}
		if inC {
			if c == '*' && i+1 < len(body) && body[i+1] == '/' {
				inC = false
				i++ // skip '/'
			} else if c == '\n' {
				out.WriteByte('\n')
			}
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}

var (
	tfHTTPTokens   = regexp.MustCompile(`^http_tokens\s*=\s*(.+)$`)
	tfHTTPEndpoint = regexp.MustCompile(`^http_endpoint\s*=\s*(.+)$`)
)

// tfIMDSv1Reachable reports whether an instance or launch template leaves IMDSv1 reachable. No
// metadata_options block leaves the provider default, which accepts IMDSv1. Inside the block, a
// disabled endpoint turns the metadata service off, and http_tokens = "required" enforces IMDSv2. A
// setting that did not resolve to a literal is not judged.
func tfIMDSv1Reachable(body string) bool {
	blocks := tfBodySubBlocks(body, "metadata_options")
	if len(blocks) == 0 {
		return true
	}
	for _, b := range blocks {
		endpoint, tokens := "", ""
		for _, l := range tfBlockLines(b.text) {
			if m := tfHTTPEndpoint.FindStringSubmatch(l); m != nil {
				endpoint = strings.TrimSpace(m[1])
			}
			if m := tfHTTPTokens.FindStringSubmatch(l); m != nil {
				tokens = strings.TrimSpace(m[1])
			}
		}
		switch {
		case endpoint == `"disabled"`:
			continue
		case endpoint != "" && !tfQuotedValue.MatchString(endpoint):
			continue // the endpoint did not resolve
		case tokens == `"required"`:
			continue
		case tokens != "" && !tfQuotedValue.MatchString(tokens):
			continue // the token requirement did not resolve
		}
		return true
	}
	return false
}
