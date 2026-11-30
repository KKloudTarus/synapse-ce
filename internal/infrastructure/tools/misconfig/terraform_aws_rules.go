package misconfig

import (
	"regexp"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Structural AWS block rules. Each reads the normalized body of one resource through the helpers in
// terraform_blocks.go, so it judges the resource's own attributes and sub-blocks and nothing nested deeper.

var (
	tfQuotedListValue = regexp.MustCompile(`^\[\s*(?:"[^"]*"\s*,?\s*)*\]$`)
	tfQuotedString    = regexp.MustCompile(`"([^"]*)"`)
)

// tfStringList parses a resolved list of string literals. A value that is not entirely literal (a
// reference, a function call, a splat) is not a list this scanner can judge, so ok is false.
func tfStringList(value string) ([]string, bool) {
	value = strings.TrimSpace(value)
	if !tfQuotedListValue.MatchString(value) {
		return nil, false
	}
	var out []string
	for _, m := range tfQuotedString.FindAllStringSubmatch(value, -1) {
		out = append(out, m[1])
	}
	return out, true
}

// tfEKSLogTypes is every control-plane log type EKS can export.
var tfEKSLogTypes = []string{"api", "audit", "authenticator", "controllerManager", "scheduler"}

// tfEKSLoggingRules judges enabled_cluster_log_types once it resolved to a literal list. An empty list
// exports nothing, which is the no-logging finding; a list that omits types reports which ones. A value
// that did not resolve (a reference, a function call) is not judged.
func tfEKSLoggingRules(rel string, line int, body string) []ports.MisconfigRawFinding {
	a, ok := tfBodyAttr(body, "enabled_cluster_log_types")
	if !ok {
		return nil
	}
	types, ok := tfStringList(a.value)
	if !ok {
		return nil
	}
	at := line + a.offset
	if len(types) == 0 {
		return []ports.MisconfigRawFinding{{
			File: rel, Line: at, RuleID: "terraform-eks-no-logging", Title: "EKS control-plane logging disabled", Severity: shared.SeverityLow, Resource: "Terraform aws_eks_cluster",
			Description: "The EKS cluster sets enabled_cluster_log_types to an empty list, so no control-plane log (api, audit, authenticator, ...) is exported to CloudWatch. Enable the relevant log types.",
		}}
	}
	enabled := map[string]bool{}
	for _, t := range types {
		enabled[t] = true
	}
	var missing []string
	for _, t := range tfEKSLogTypes {
		if !enabled[t] {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []ports.MisconfigRawFinding{{
		File: rel, Line: at, RuleID: "terraform-eks-partial-logging", Title: "EKS control-plane logging omits log types", Severity: shared.SeverityLow, Resource: "Terraform aws_eks_cluster",
		Description: "The EKS cluster's enabled_cluster_log_types does not include " + strings.Join(missing, ", ") + ", so that part of control-plane activity is not exported to CloudWatch and cannot be audited or investigated. Add the missing types to enabled_cluster_log_types.",
	}}
}

// tfEKSPublicCIDRRules reports a public API endpoint whose allow-list is the whole internet. The endpoint
// is public when endpoint_public_access is true or absent (the provider default is true); a value that
// did not resolve is not judged. An absent public_access_cidrs is the AWS default of 0.0.0.0/0; a list
// that did not resolve is not judged.
func tfEKSPublicCIDRRules(rel string, line int, body string) []ports.MisconfigRawFinding {
	const title = "EKS public API endpoint open to the whole internet"
	var out []ports.MisconfigRawFinding
	for _, sb := range tfBodySubBlocks(body, "vpc_config") {
		text, base := sb.text, line+sb.offset
		if sb.dynamic {
			content := tfBodySubBlocks(sb.text, "content")
			if len(content) != 1 {
				continue
			}
			text, base = content[0].text, base+content[0].offset
		}
		pub, ok := tfBodyAttr(text, "endpoint_public_access")
		if ok && pub.value != "true" {
			continue
		}
		at := base // the vpc_config line when endpoint_public_access is left at its default
		if ok {
			at = base + pub.offset
		}
		cidrs, has := tfBodyAttr(text, "public_access_cidrs")
		if !has {
			out = append(out, ports.MisconfigRawFinding{
				File: rel, Line: at, RuleID: "terraform-eks-public-cidr-open", Title: title, Severity: shared.SeverityHigh, Resource: "Terraform aws_eks_cluster",
				Description: "The EKS cluster enables its public API endpoint and sets no public_access_cidrs, which AWS defaults to 0.0.0.0/0, so the Kubernetes API server accepts connections from any address. Set public_access_cidrs to the ranges that need the API, or disable public access.",
			})
			continue
		}
		list, ok := tfStringList(cidrs.value)
		if !ok {
			continue
		}
		for _, c := range list {
			if c == "0.0.0.0/0" || c == "::/0" {
				out = append(out, ports.MisconfigRawFinding{
					File: rel, Line: base + cidrs.offset, RuleID: "terraform-eks-public-cidr-open", Title: title, Severity: shared.SeverityHigh, Resource: "Terraform aws_eks_cluster",
					Description: "The EKS cluster enables its public API endpoint and allows " + c + " in public_access_cidrs, so the Kubernetes API server accepts connections from any address. Set public_access_cidrs to the ranges that need the API, or disable public access.",
				})
				break
			}
		}
	}
	return out
}

// tfHasDescription reports whether a resource sets its own description to a value other than an empty
// string or null. A description that did not resolve still counts as set.
func tfHasDescription(body string) bool {
	a, ok := tfBodyAttr(body, "description")
	return ok && a.value != `""` && a.value != "null"
}

func tfSGRuleNoDescription(rel string, line int, resType, lead string) ports.MisconfigRawFinding {
	return ports.MisconfigRawFinding{
		File: rel, Line: line, RuleID: "terraform-sg-rule-no-description", Title: "Security group rule has no description", Severity: shared.SeverityInfo, Resource: "Terraform " + clip(resType),
		Description: lead + ", so the traffic it admits has no stated purpose for review or audit. Add a description saying what the rule allows and why.",
	}
}

// tfInstanceBlockDeviceRules reports an aws_instance whose root or EBS block device is not encrypted. A
// device without encrypted is stored unencrypted unless account-level EBS default encryption is on, which
// the configuration does not show. An explicit encrypted = false is the line-level encryption-disabled
// finding, and an instance built from a launch template takes its devices from the template, so neither
// is reported here.
func tfInstanceBlockDeviceRules(rel string, line int, body string) []ports.MisconfigRawFinding {
	if len(tfBodySubBlocks(body, "launch_template")) > 0 {
		return nil
	}
	roots := tfBodySubBlocks(body, "root_block_device")
	var unencrypted []string
	if len(roots) == 0 {
		unencrypted = append(unencrypted, "the root volume (no root_block_device block)")
	}
	for _, r := range roots {
		judged, unenc := tfDeviceUnencrypted(r)
		if !judged {
			return nil // an unresolved dynamic root device may or may not replace the default one
		}
		if unenc {
			unencrypted = append(unencrypted, "the root volume")
		}
	}
	for _, e := range tfBodySubBlocks(body, "ebs_block_device") {
		if judged, unenc := tfDeviceUnencrypted(e); judged && unenc {
			unencrypted = append(unencrypted, "an ebs_block_device volume")
			break
		}
	}
	if len(unencrypted) == 0 {
		return nil
	}
	return []ports.MisconfigRawFinding{{
		File: rel, Line: line, RuleID: "terraform-instance-volume-unencrypted", Title: "EC2 instance volume not encrypted at rest", Severity: shared.SeverityMedium, Resource: "Terraform aws_instance",
		Description: "The aws_instance does not set encrypted = true on " + strings.Join(unencrypted, " and ") + ", so the volume is stored unencrypted unless account-level EBS default encryption is enabled. Set encrypted = true in root_block_device and every ebs_block_device (and kms_key_id for a customer-managed key).",
	}}
}

var (
	tfEncryptedAttr  = regexp.MustCompile(`^encrypted\s*=\s*(.+)$`)
	tfSnapshotIDAttr = regexp.MustCompile(`^snapshot_id\s*=`)
)

// tfDeviceUnencrypted judges one block device. A dynamic device over a collection that did not resolve is
// not judged. A device restored from snapshot_id takes the snapshot's encryption, so it is not reported.
// encrypted = null is the same as leaving it out.
func tfDeviceUnencrypted(sb tfSubBlock) (judged, unencrypted bool) {
	if sb.dynamic && !tfDynamicForEachResolved(sb.text) {
		return false, false
	}
	value, set := "", false
	for _, l := range tfBlockLines(sb.text) {
		if tfSnapshotIDAttr.MatchString(l) {
			return true, false
		}
		if m := tfEncryptedAttr.FindStringSubmatch(l); m != nil {
			value, set = strings.TrimSpace(m[1]), true
		}
	}
	return true, !set || value == "null"
}

// tfDynamicForEachResolved reports whether a dynamic block's for_each resolved to a literal collection,
// so the number of blocks it generates is known.
func tfDynamicForEachResolved(text string) bool {
	a, ok := tfBodyAttr(text, "for_each")
	if !ok {
		return false
	}
	v := strings.TrimSpace(a.value)
	if !strings.HasPrefix(v, "[") && !strings.HasPrefix(v, "{") {
		return false
	}
	for _, ref := range []string{"var.", "local.", "each.", "module.", "data.", "count.", "(", "?"} {
		if strings.Contains(v, ref) {
			return false
		}
	}
	return true
}
