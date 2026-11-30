package misconfig

import "testing"

// Second-review cases for the four new rules.
func TestTerraformNewRulesReviewCases(t *testing.T) {
	cluster := func(vpc string) map[string]string {
		return map[string]string{"main.tf": "resource \"aws_eks_cluster\" \"c\" {\n  name = \"app\"\n" + vpc + "}\n"}
	}
	instance := func(devices string) map[string]string {
		return map[string]string{"main.tf": "resource \"aws_instance\" \"i\" {\n  ami = \"ami-1\"\n" + devices + "}\n"}
	}
	runTFFilesCases(t, []tfFilesCase{
		{name: "public endpoint left at the default with no allow-list", rule: "terraform-eks-public-cidr-open", files: cluster("  vpc_config {\n    subnet_ids = [\"subnet-1\"]\n  }\n"), want: []string{"main.tf:3"}},
		{name: "public endpoint left at the default with a restricted allow-list", rule: "terraform-eks-public-cidr-open", files: cluster("  vpc_config {\n    public_access_cidrs = [\"203.0.113.0/24\"]\n  }\n")},
		{name: "one-line vpc_config", rule: "terraform-eks-public-cidr-open", files: cluster("  vpc_config { endpoint_public_access = true }\n"), want: []string{"main.tf:3"}},
		{name: "one-line vpc_config disabling public access", rule: "terraform-eks-public-cidr-open", files: cluster("  vpc_config { endpoint_public_access = false }\n")},
		{name: "root device restored from a snapshot", rule: "terraform-instance-volume-unencrypted", files: instance("  root_block_device {\n    snapshot_id = \"snap-1\"\n  }\n")},
		{name: "ebs device restored from a snapshot", rule: "terraform-instance-volume-unencrypted", files: instance("  root_block_device {\n    encrypted = true\n  }\n  ebs_block_device {\n    device_name = \"/dev/sdf\"\n    snapshot_id = \"snap-1\"\n  }\n")},
		{name: "encrypted null is absent", rule: "terraform-instance-volume-unencrypted", files: instance("  root_block_device {\n    encrypted = null\n  }\n"), want: []string{"main.tf:1"}},
		{name: "one-line encrypted root device", rule: "terraform-instance-volume-unencrypted", files: instance("  root_block_device { encrypted = true }\n")},
		{name: "default EBS encryption covers the instance", rule: "terraform-instance-volume-unencrypted", files: map[string]string{"main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = true\n}\nresource \"aws_instance\" \"web\" {\n  ami = \"ami-123\"\n}\n"}},
		{name: "dynamic ingress over an unresolved collection", rule: "terraform-sg-rule-no-description", files: map[string]string{"main.tf": `variable "rules" {}
resource "aws_security_group" "sg" {
  description = "x"
  dynamic "ingress" {
    for_each = var.rules
    content {
      from_port = ingress.value.from
    }
  }
}
`}},
	})
}
