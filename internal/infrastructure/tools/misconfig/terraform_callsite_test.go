package misconfig

import (
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// linesFor returns the sorted file:line locations of rule in findings.
func linesFor(findings []ports.MisconfigRawFinding, rule string) []string {
	var out []string
	for _, f := range findings {
		if f.RuleID == rule {
			out = append(out, f.File+":"+itoa(f.Line))
		}
	}
	sort.Strings(out)
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func equalLines(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type tfRuleCase struct {
	name  string
	files map[string]string
	want  []string // file:line of every expected finding of the rule; empty means none
}

func runTFRuleCases(t *testing.T, rule string, cases []tfRuleCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := linesFor(scan(t, tc.files), rule)
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if !equalLines(got, want) {
				t.Fatalf("%s at %v, want %v", rule, got, want)
			}
		})
	}
}

// Review regressions for the call-site passes and the structural block helpers.
func TestTerraformCallSiteReviewCases(t *testing.T) {
	tests := []struct {
		name  string
		rule  string
		files map[string]string
		want  []string
	}{
		{name: "one-line metadata_options requiring tokens", rule: "terraform-imdsv2-not-required", files: map[string]string{"main.tf": `resource "aws_instance" "x" {
  ami = "ami-1"
  metadata_options { http_tokens = "required" }
}
`}},
		{name: "one-line dynamic content requiring tokens", rule: "terraform-imdsv2-not-required", files: map[string]string{"main.tf": `resource "aws_launch_template" "x" {
  dynamic "metadata_options" {
    for_each = [1]
    content { http_tokens = "required" }
  }
}
`}},
		{name: "one-line metadata_options with optional tokens", rule: "terraform-imdsv2-not-required", files: map[string]string{"main.tf": `resource "aws_instance" "x" {
  ami = "ami-1"
  metadata_options { http_tokens = "optional" }
}
`}, want: []string{"main.tf:1"}},
		{name: "nested call with count 0 configures nothing", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"main.tf": `module "a" {
  source   = "./b"
  enable_c = false
  c_public = true
}
module "z" {
  source   = "./b"
  enable_c = true
  c_public = false
}
`,
			"b/main.tf": `variable "enable_c" {}
variable "c_public" {}
module "c" {
  source = "../c"
  count  = var.enable_c ? 1 : 0
  public = var.c_public
}
`,
			"c/main.tf": `variable "public" {
  default = false
}
resource "aws_db_instance" "db" {
  storage_encrypted   = true
  publicly_accessible = var.public
}
`}},
		{name: "child tfvars do not apply to a pinned caller", rule: "terraform-encryption-disabled", files: map[string]string{
			"main.tf": `module "first" {
  source = "./modules/vol"
  enc    = true
}
module "second" {
  source = "./modules/vol"
}
`,
			"modules/vol/main.tf": `variable "enc" {
  default = true
}
resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  encrypted         = var.enc
}
`,
			"modules/vol/terraform.tfvars": "enc = false\n"}},
		{name: "root defaults still report when every example overrides them", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"main.tf": `variable "public" {
  default = true
}
resource "aws_db_instance" "db" {
  storage_encrypted   = true
  publicly_accessible = var.public
}
`,
			"examples/complete/main.tf": `module "x" {
  source = "../.."
  public = false
}
`}, want: []string{"main.tf:6"}},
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

const callSiteBudgetReason = "the Terraform module call-site budget was reached, so those callers' configurations were not evaluated: "

func volumeModuleCalls(n int, input func(i int) string) map[string]string {
	files := map[string]string{"modules/vol/main.tf": `variable "enc" {
  default = true
}
variable "name" {
  default = "v"
}
resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  encrypted         = var.enc
  tags              = { Name = var.name }
}
`}
	root := ""
	for i := 0; i < n; i++ {
		root += "module \"m" + itoa(i+1) + "\" {\n  source = \"./modules/vol\"\n  " + input(i) + "\n}\n"
	}
	files["main.tf"] = root
	return files
}

func budgetReported(reasons []string) bool {
	for _, r := range reasons {
		if strings.HasPrefix(r, callSiteBudgetReason) {
			return true
		}
	}
	return false
}

// The call-site budget is a coverage gap on the report, never a silent truncation.
func TestTerraformCallSiteBudgetIsReported(t *testing.T) {
	files := volumeModuleCalls(tfMinCallSiteWork+3, func(i int) string { return `name = "m` + itoa(i) + `"` })
	_, _, unassessed, reasons := scanReportFull(t, files)
	if unassessed < 3 || !budgetReported(reasons) {
		t.Fatalf("unassessed = %d, reasons = %v; want the call-site budget reported for at least 3 sites", unassessed, reasons)
	}
}

// Callers that bind identical inputs share one pass, so many environments calling the same modules stay
// within the budget, and a caller whose binding is unsafe is still evaluated.
func TestTerraformIdenticalCallSitesShareOnePass(t *testing.T) {
	files := volumeModuleCalls(tfMinCallSiteWork*2, func(i int) string {
		if i == tfMinCallSiteWork*2-1 {
			return "enc = false"
		}
		return `name = "` + []string{"dev", "stage", "prod"}[i%3] + `"`
	})
	findings, _, _, reasons := scanReportFull(t, files)
	if budgetReported(reasons) {
		t.Fatalf("identical callers must share a pass, got %v", reasons)
	}
	found := false
	for _, id := range findings {
		if id == "terraform-encryption-disabled" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the unsafe caller must still be evaluated, got %v", findings)
	}
}

// Seventy-five environment-by-module calls that differ only in a name stay one configuration each, and
// the scan stays complete.
func TestTerraformEnvironmentMatrixStaysComplete(t *testing.T) {
	files := map[string]string{}
	for m := 1; m <= 25; m++ {
		files["modules/m"+itoa(m)+"/main.tf"] = `variable "env" {
  type = string
}
resource "aws_db_instance" "this" {
  identifier          = "x-${var.env}"
  publicly_accessible = false
  storage_encrypted   = true
}
`
	}
	for _, env := range []string{"dev", "stage", "prod"} {
		root := ""
		for m := 1; m <= 25; m++ {
			root += "module \"m" + itoa(m) + "\" {\n  source = \"../../modules/m" + itoa(m) + "\"\n  env    = \"" + env + "\"\n}\n"
		}
		files["envs/"+env+"/main.tf"] = root
	}
	_, _, _, reasons := scanReportFull(t, files)
	if budgetReported(reasons) {
		t.Fatalf("75 small call sites must fit the budget, got %v", reasons)
	}
}

func TestTerraformIMDSv2Judgement(t *testing.T) {
	runTFRuleCases(t, "terraform-imdsv2-not-required", []tfRuleCase{
		{name: "no metadata_options", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  ami = "ami-123"
}
`}, want: []string{"main.tf:1"}},
		{name: "tokens optional", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  metadata_options {
    http_tokens = "optional"
  }
}
`}, want: []string{"main.tf:1"}},
		{name: "endpoint enabled without tokens", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  metadata_options {
    http_endpoint = "enabled"
  }
}
`}, want: []string{"main.tf:1"}},
		{name: "tokens required", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  metadata_options {
    http_tokens = "required"
  }
}
`}},
		{name: "metadata service disabled", files: map[string]string{"main.tf": `resource "aws_instance" "i" {
  metadata_options {
    http_endpoint = "disabled"
  }
}
`}},
		{name: "dynamic block reads an iterator", files: map[string]string{"main.tf": `variable "metadata_options" {
  default = { http_tokens = "required" }
}
resource "aws_launch_template" "lt" {
  dynamic "metadata_options" {
    for_each = [var.metadata_options]
    content {
      http_tokens = metadata_options.value.http_tokens
    }
  }
}
`}},
		{name: "variable resolves to optional", files: map[string]string{"main.tf": `variable "tokens" {
  default = "optional"
}
resource "aws_launch_template" "lt" {
  metadata_options {
    http_tokens = var.tokens
  }
}
`}, want: []string{"main.tf:4"}},
	})
}

// Each for_each instance is judged as the attributes the resource builds from its entry, with the
// resource's own direction. An entry the resource never reads produces nothing.
func TestTerraformForEachInstances(t *testing.T) {
	type want struct{ egress, open []string }
	tests := []struct {
		name string
		tf   string
		want want
	}{
		{name: "direction read per instance", tf: `resource "aws_security_group_rule" "mixed" {
  for_each = {
    app = {
      type        = "ingress"
      cidr_blocks = ["10.0.0.0/8"]
    }
    out = {
      type        = "egress"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  type              = each.value.type
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = each.value.cidr_blocks
  security_group_id = "sg-1"
  description       = each.key
}
`, want: want{egress: []string{"main.tf:16"}}},
		{name: "entry the resource never reads", tf: `resource "aws_security_group_rule" "unused" {
  for_each = {
    a = {
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]
  security_group_id = "sg-1"
  description       = "x"
}
`},
		{name: "direction from the resource attribute", tf: `resource "aws_security_group_rule" "egress_by_attr" {
  for_each = {
    a = {
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = each.value.cidr_blocks
  security_group_id = "sg-1"
  description       = "x"
}
`, want: want{egress: []string{"main.tf:11"}}},
		{name: "one open ingress and one open egress instance", tf: `resource "aws_security_group_rule" "order" {
  for_each = {
    out = {
      cidr_blocks = ["0.0.0.0/0"]
      type        = "egress"
    }
    in = {
      cidr_blocks = ["0.0.0.0/0"]
      type        = "ingress"
    }
  }
  type              = each.value.type
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = each.value.cidr_blocks
  security_group_id = "sg-1"
  description       = each.key
}
`, want: want{egress: []string{"main.tf:16"}, open: []string{"main.tf:16"}}},
		{name: "each outside an instance never takes a try fallback", tf: `variable "rules" {}
variable "open" {
  default = ["0.0.0.0/0"]
}
resource "aws_security_group_rule" "r" {
  for_each          = var.rules
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = try(each.value.cidr_blocks, var.open)
  security_group_id = "sg-1"
  description       = "x"
}
`},
		{name: "unresolved for_each is not expanded", tf: `variable "rules" {}
resource "aws_security_group_rule" "r" {
  for_each          = var.rules
  type              = "ingress"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = each.value.cidr_blocks
  security_group_id = "sg-1"
  description       = "x"
}
`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scan(t, map[string]string{"main.tf": tt.tf})
			if lines := linesFor(got, "terraform-open-egress"); !equalLines(lines, tt.want.egress) {
				t.Fatalf("open egress at %v, want %v", lines, tt.want.egress)
			}
			if lines := linesFor(got, "terraform-open-cidr"); !equalLines(lines, tt.want.open) {
				t.Fatalf("open cidr at %v, want %v", lines, tt.want.open)
			}
		})
	}
}

// The for_each map of a vpc security group rule resource is read through the resource's attributes.
func TestTerraformForEachMapEntriesReachTheResource(t *testing.T) {
	files := map[string]string{"main.tf": `resource "aws_vpc_security_group_egress_rule" "e" {
  for_each = {
    all = {
      description = "Allow all egress"
      cidr_ipv4   = "0.0.0.0/0"
      ip_protocol = "all"
    }
  }
  security_group_id = aws_security_group.app.id
  description       = each.value.description
  cidr_ipv4         = try(each.value.cidr_ipv4, null)
  ip_protocol       = try(each.value.ip_protocol, null)
}
resource "aws_vpc_security_group_ingress_rule" "i" {
  for_each = {
    vpc = {
      description = "From the VPC"
      cidr_ipv4   = "10.0.0.0/16"
    }
  }
  security_group_id = aws_security_group.app.id
  description       = each.value.description
  cidr_ipv4         = each.value.cidr_ipv4
  ip_protocol       = "tcp"
}
`}
	got := scan(t, files)
	if lines := linesFor(got, "terraform-open-egress"); !equalLines(lines, []string{"main.tf:11"}) {
		t.Fatalf("open egress at %v, want [main.tf:11]", lines)
	}
	if lines := linesFor(got, "terraform-open-cidr"); len(lines) != 0 {
		t.Fatalf("a scoped ingress entry must not report, got %v", lines)
	}
}

// A call-site pass drops findings on a resource the pinned caller does not create, and keeps the ones on
// resources it does.
func TestTerraformCallSitePassHonoursResourceCount(t *testing.T) {
	files := map[string]string{
		"main.tf": `module "off" {
  source = "./modules/vol"
  create = false
  enc    = false
}
module "on" {
  source = "./modules/vol"
  create = true
  enc    = true
}
`,
		"modules/vol/main.tf": `variable "create" {
  default = true
}
variable "enc" {
  default = true
}
resource "aws_ebs_volume" "v" {
  count             = var.create ? 1 : 0
  availability_zone = "us-east-1a"
  encrypted         = var.enc
}
`,
	}
	if lines := linesFor(scan(t, files), "terraform-encryption-disabled"); len(lines) != 0 {
		t.Fatalf("the only unsafe caller creates no volume, got %v", lines)
	}
}
