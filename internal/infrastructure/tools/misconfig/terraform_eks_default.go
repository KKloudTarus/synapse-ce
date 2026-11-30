package misconfig

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// tfEKSDefaultPublicEndpoint reports a vpc_config that leaves endpoint_public_access unset. The provider
// default is true, so the API server is public exactly as if it were written; the line rule covers the
// explicit form. A dynamic vpc_config is not judged.
func tfEKSDefaultPublicEndpoint(rel string, line int, body string) []ports.MisconfigRawFinding {
	var out []ports.MisconfigRawFinding
	for _, sb := range tfBodySubBlocks(body, "vpc_config") {
		if sb.dynamic {
			continue
		}
		if _, set := tfBodyAttr(sb.text, "endpoint_public_access"); set {
			continue
		}
		out = append(out, ports.MisconfigRawFinding{
			File: rel, Line: line + sb.offset, RuleID: "terraform-eks-public-endpoint", Title: "EKS API endpoint publicly accessible", Severity: shared.SeverityMedium, Resource: "Terraform aws_eks_cluster",
			Description: "The EKS cluster's vpc_config does not set endpoint_public_access, which defaults to true, so the Kubernetes API server is reachable from the internet. Set endpoint_public_access = false, or restrict it with public_access_cidrs and enable private access.",
		})
	}
	return out
}
