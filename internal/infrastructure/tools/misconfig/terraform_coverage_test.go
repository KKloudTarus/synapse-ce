package misconfig

import "testing"

func TestTerraformEKSPartialLogging(t *testing.T) {
	all := `["api", "audit", "authenticator", "controllerManager", "scheduler"]`
	runTFRuleCases(t, "terraform-eks-partial-logging", []tfRuleCase{
		{name: "literal list missing two types", files: map[string]string{"main.tf": `resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = ["api", "audit", "authenticator"]
}
`}, want: []string{"main.tf:3"}},
		{name: "every type enabled", files: map[string]string{"main.tf": `resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = ` + all + `
}
`}},
		{name: "multi-line literal list", files: map[string]string{"main.tf": `resource "aws_eks_cluster" "c" {
  name = "app"
  enabled_cluster_log_types = [
    "api",
    "audit",
  ]
}
`}, want: []string{"main.tf:3"}},
		{name: "variable default resolves", files: map[string]string{"main.tf": `variable "types" {
  default = ["audit"]
}
resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = var.types
}
`}, want: []string{"main.tf:6"}},
		{name: "unresolved variable is not judged", files: map[string]string{"main.tf": `variable "types" {}
resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = var.types
}
`}},
		{name: "module caller enables every type", files: map[string]string{
			"main.tf": `module "eks" {
  source = "./modules/eks"
  types  = ` + all + `
}
`,
			"modules/eks/main.tf": `variable "types" {
  default = ["api"]
}
resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = var.types
}
`}},
		{name: "one of two module callers keeps the partial default", files: map[string]string{
			"main.tf": `module "full" {
  source = "./modules/eks"
  types  = ` + all + `
}
module "default" {
  source = "./modules/eks"
}
`,
			"modules/eks/main.tf": `variable "types" {
  default = ["api"]
}
resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = var.types
}
`}, want: []string{"modules/eks/main.tf:6"}},
	})
}

func TestTerraformEKSEmptyLogTypesIsNoLogging(t *testing.T) {
	got := linesFor(scan(t, map[string]string{"main.tf": `resource "aws_eks_cluster" "c" {
  name                      = "app"
  enabled_cluster_log_types = []
}
`}), "terraform-eks-no-logging")
	if !equalLines(got, []string{"main.tf:3"}) {
		t.Fatalf("an empty log-type list exports nothing, got %v", got)
	}
}

func TestTerraformEKSPublicCIDROpen(t *testing.T) {
	cluster := func(vpc string) map[string]string {
		return map[string]string{"main.tf": "resource \"aws_eks_cluster\" \"c\" {\n  name = \"app\"\n  vpc_config {\n" + vpc + "  }\n}\n"}
	}
	runTFRuleCases(t, "terraform-eks-public-cidr-open", []tfRuleCase{
		{name: "explicit open range", files: cluster("    endpoint_public_access = true\n    public_access_cidrs    = [\"0.0.0.0/0\"]\n"), want: []string{"main.tf:5"}},
		{name: "ipv6 open range", files: cluster("    endpoint_public_access = true\n    public_access_cidrs    = [\"10.0.0.0/8\", \"::/0\"]\n"), want: []string{"main.tf:5"}},
		{name: "allow-list left at the AWS default", files: cluster("    endpoint_public_access = true\n"), want: []string{"main.tf:4"}},
		{name: "restricted allow-list", files: cluster("    endpoint_public_access = true\n    public_access_cidrs    = [\"203.0.113.0/24\"]\n")},
		{name: "public access disabled", files: cluster("    endpoint_public_access = false\n    public_access_cidrs    = [\"0.0.0.0/0\"]\n")},
		{name: "public access unresolved", files: map[string]string{"main.tf": `variable "public" {}
resource "aws_eks_cluster" "c" {
  name = "app"
  vpc_config {
    endpoint_public_access = var.public
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}
`}},
		{name: "allow-list unresolved", files: map[string]string{"main.tf": `variable "cidrs" {}
resource "aws_eks_cluster" "c" {
  name = "app"
  vpc_config {
    endpoint_public_access = true
    public_access_cidrs    = var.cidrs
  }
}
`}},
		{name: "dynamic vpc_config", files: map[string]string{"main.tf": `resource "aws_eks_cluster" "c" {
  name = "app"
  dynamic "vpc_config" {
    for_each = [1]
    content {
      endpoint_public_access = true
      public_access_cidrs    = ["0.0.0.0/0"]
    }
  }
}
`}, want: []string{"main.tf:7"}},
		{name: "public endpoint set by one module caller with the open default", files: map[string]string{
			"main.tf": `module "public" {
  source = "./modules/eks"
  public = true
}
module "private" {
  source = "./modules/eks"
}
`,
			"modules/eks/main.tf": `variable "public" {
  default = false
}
variable "cidrs" {
  default = ["0.0.0.0/0"]
}
resource "aws_eks_cluster" "c" {
  name = "app"
  vpc_config {
    endpoint_public_access = var.public
    public_access_cidrs    = var.cidrs
  }
}
`}, want: []string{"modules/eks/main.tf:11"}},
		{name: "public caller restricts the allow-list", files: map[string]string{
			"main.tf": `module "public" {
  source = "./modules/eks"
  public = true
  cidrs  = ["203.0.113.0/24"]
}
module "private" {
  source = "./modules/eks"
}
`,
			"modules/eks/main.tf": `variable "public" {
  default = false
}
variable "cidrs" {
  default = ["0.0.0.0/0"]
}
resource "aws_eks_cluster" "c" {
  name = "app"
  vpc_config {
    endpoint_public_access = var.public
    public_access_cidrs    = var.cidrs
  }
}
`}},
	})
}

func TestTerraformSGRuleNoDescription(t *testing.T) {
	runTFRuleCases(t, "terraform-sg-rule-no-description", []tfRuleCase{
		{name: "vpc ingress rule without description", files: map[string]string{"main.tf": `resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "tcp"
}
`}, want: []string{"main.tf:1"}},
		{name: "vpc egress rule with description", files: map[string]string{"main.tf": `resource "aws_vpc_security_group_egress_rule" "r" {
  security_group_id = aws_security_group.app.id
  description       = "Responses to the VPC"
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "-1"
}
`}},
		{name: "for_each map carries descriptions the resource never passes", files: map[string]string{"main.tf": `resource "aws_vpc_security_group_ingress_rule" "r" {
  for_each = {
    ssh = {
      description = "SSH from the bastion"
      cidr_ipv4   = "10.0.0.5/32"
    }
  }
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = each.value.cidr_ipv4
  ip_protocol       = "tcp"
}
`}, want: []string{"main.tf:1"}},
		{name: "for_each map description passed through", files: map[string]string{"main.tf": `resource "aws_vpc_security_group_ingress_rule" "r" {
  for_each = {
    ssh = {
      description = "SSH from the bastion"
      cidr_ipv4   = "10.0.0.5/32"
    }
  }
  security_group_id = aws_security_group.app.id
  description       = each.value.description
  cidr_ipv4         = each.value.cidr_ipv4
  ip_protocol       = "tcp"
}
`}},
		{name: "classic rule with empty description", files: map[string]string{"main.tf": `resource "aws_security_group_rule" "r" {
  type              = "ingress"
  security_group_id = aws_security_group.app.id
  description       = ""
  cidr_blocks       = ["10.0.0.0/16"]
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
}
`}, want: []string{"main.tf:1"}},
		{name: "inline egress without description", files: map[string]string{"main.tf": `resource "aws_security_group" "sg" {
  description = "App tier"
  ingress {
    description = "HTTPS from the VPC"
    cidr_blocks = ["10.0.0.0/16"]
  }
  egress {
    cidr_blocks = ["10.0.0.0/16"]
  }
}
`}, want: []string{"main.tf:7"}},
		{name: "dynamic inline ingress with description in content", files: map[string]string{"main.tf": `resource "aws_security_group" "sg" {
  description = "App tier"
  dynamic "ingress" {
    for_each = [443]
    content {
      description = "HTTPS"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["10.0.0.0/16"]
    }
  }
}
`}},
		{name: "dynamic inline ingress without description", files: map[string]string{"main.tf": `resource "aws_security_group" "sg" {
  description = "App tier"
  dynamic "ingress" {
    for_each = [443]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["10.0.0.0/16"]
    }
  }
}
`}, want: []string{"main.tf:3"}},
	})
}

func TestTerraformInstanceVolumeUnencrypted(t *testing.T) {
	runTFRuleCases(t, "terraform-instance-volume-unencrypted", []tfRuleCase{
		{name: "no root_block_device", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami           = "ami-123"
  instance_type = "t3.micro"
}
`}, want: []string{"main.tf:1"}},
		{name: "root device encrypted", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami           = "ami-123"
  instance_type = "t3.micro"
  root_block_device {
    encrypted = true
  }
}
`}},
		{name: "root device without encrypted", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami = "ami-123"
  root_block_device {
    volume_size = 20
  }
}
`}, want: []string{"main.tf:1"}},
		{name: "extra ebs device without encrypted", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami = "ami-123"
  root_block_device {
    encrypted = true
  }
  ebs_block_device {
    device_name = "/dev/sdf"
  }
}
`}, want: []string{"main.tf:1"}},
		{name: "encryption from a variable is not judged", files: map[string]string{"main.tf": `variable "enc" {}
resource "aws_instance" "i" {
  ami = "ami-123"
  root_block_device {
    encrypted = var.enc
  }
}
`}},
		{name: "launch template supplies the devices", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  launch_template {
    id = aws_launch_template.lt.id
  }
}
`}},
		{name: "explicit false is the encryption-disabled finding only", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami = "ami-123"
  root_block_device {
    encrypted = false
  }
}
`}},
	})
}

// A dynamic block over a known empty collection generates no block, so it neither lacks a description
// nor declares an unencrypted device. A collection that did not resolve is not judged.
func TestTerraformDynamicBlocksOverEmptyCollections(t *testing.T) {
	tests := []struct {
		name  string
		rule  string
		files map[string]string
		want  []string
	}{
		{name: "dynamic ingress over an empty default", rule: "terraform-sg-rule-no-description", files: map[string]string{"main.tf": `variable "rules" {
  default = []
}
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
		{name: "dynamic ebs device over an empty default", rule: "terraform-instance-volume-unencrypted", files: map[string]string{"main.tf": `variable "ebs" {
  default = []
}
resource "aws_instance" "i" {
  ami = "ami-1"
  root_block_device {
    encrypted = true
  }
  dynamic "ebs_block_device" {
    for_each = var.ebs
    content {
      device_name = ebs_block_device.value.name
    }
  }
}
`}},
		{name: "dynamic ebs device over an unresolved collection is not judged", rule: "terraform-instance-volume-unencrypted", files: map[string]string{"main.tf": `variable "ebs" {}
resource "aws_instance" "i" {
  ami = "ami-1"
  root_block_device {
    encrypted = true
  }
  dynamic "ebs_block_device" {
    for_each = var.ebs
    content {
      device_name = ebs_block_device.value.name
    }
  }
}
`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := linesFor(scan(t, tt.files), tt.rule)
			if !equalLines(got, tt.want) {
				t.Fatalf("%s at %v, want %v", tt.rule, got, tt.want)
			}
		})
	}
}
