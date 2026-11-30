package misconfig

import (
	"strings"
	"testing"
)

const innerDB = `variable "public" {
  type = bool
}
resource "aws_db_instance" "this" {
  identifier          = "x"
  publicly_accessible = var.public
  storage_encrypted   = true
}
`

const outerModule = `variable "public" {
  type = bool
}
module "inner" {
  source = "../inner"
  public = var.public
}
`

const forEachDB = `variable "dbs" {
  default = {
    one = { public = true }
  }
}
variable "allow" {
  type = bool
}
resource "aws_db_instance" "d" {
  for_each            = var.dbs
  identifier          = each.key
  publicly_accessible = each.value.public && var.allow
  storage_encrypted   = true
}
`

func dbCaller(source, input string) string {
	return "module \"m\" {\n  source = \"" + source + "\"\n  " + input + "\n}\n"
}

// Third-review regressions: default EBS encryption is per configuration and per scenario, a descendant
// of a pinned module is evaluated under the pinned caller, and for_each instances are evaluated in every
// call-site pass.
func TestTerraformReview3Cases(t *testing.T) {
	vol := "resource \"aws_ebs_volume\" \"v\" {\n  availability_zone = \"us-east-1a\"\n  size              = 10\n}\n"
	enable := "resource \"aws_ebs_encryption_by_default\" \"this\" {\n  enabled = true\n}\n"
	runTFFilesCases(t, []tfFilesCase{
		{name: "shared module called from a root without the default", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"envs/a/main.tf":      enable + dbCaller("../../modules/vol", ""),
			"envs/b/main.tf":      dbCaller("../../modules/vol", ""),
			"modules/vol/main.tf": vol,
		}, want: []string{"modules/vol/main.tf:1"}},
		{name: "shared module called only from roots with the default", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"envs/a/main.tf":      enable + dbCaller("../../modules/vol", ""),
			"envs/b/main.tf":      enable + dbCaller("../../modules/vol", ""),
			"modules/vol/main.tf": vol,
		}},
		{name: "unresolved for_each on the default resource", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"main.tf": "variable \"regions\" {\n  type = list(string)\n}\nresource \"aws_ebs_encryption_by_default\" \"this\" {\n  for_each = toset(var.regions)\n  enabled  = true\n}\n" + vol,
		}, want: []string{"main.tf:8"}},
		{name: "default enabled only in a variable-file scenario", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"main.tf":     "variable \"on\" {\n  type    = bool\n  default = false\n}\nresource \"aws_ebs_encryption_by_default\" \"this\" {\n  enabled = var.on\n}\n" + vol,
			"prod.tfvars": "on = true\n",
		}, want: []string{"main.tf:8"}},
		{name: "default disabled only in a variable-file scenario", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"main.tf":    "variable \"on\" {\n  type    = bool\n  default = true\n}\nresource \"aws_ebs_encryption_by_default\" \"this\" {\n  enabled = var.on\n}\n" + vol,
			"dev.tfvars": "on = false\n",
		}, want: []string{"main.tf:8"}},
		{name: "default enabled in every configuration", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"main.tf":     "variable \"on\" {\n  type    = bool\n  default = true\n}\nresource \"aws_ebs_encryption_by_default\" \"this\" {\n  enabled = var.on\n}\n" + vol,
			"prod.tfvars": "on = true\n",
		}},
		{name: "baseline module call with count 0", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"envs/b/main.tf":           "module \"baseline\" {\n  source = \"../../modules/baseline\"\n  count  = 0\n}\n" + vol,
			"modules/baseline/main.tf": enable,
		}, want: []string{"envs/b/main.tf:5"}},
		{name: "module reached directly and through a pinned caller", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"envs/a/main.tf":        dbCaller("../../modules/outer", "public = true"),
			"envs/b/main.tf":        dbCaller("../../modules/outer", "public = false"),
			"envs/c/main.tf":        dbCaller("../../modules/inner", "public = false"),
			"modules/outer/main.tf": outerModule,
			"modules/inner/main.tf": innerDB,
		}, want: []string{"modules/inner/main.tf:6"}},
		{name: "descendant the pinned caller does not instantiate keeps no defaults", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"envs/a/main.tf":        dbCaller("../../modules/outer", "enable = false"),
			"envs/b/main.tf":        dbCaller("../../modules/outer", "enable = true"),
			"modules/outer/main.tf": "variable \"enable\" {\n  type = bool\n}\nmodule \"inner\" {\n  source = \"../inner\"\n  count  = var.enable ? 1 : 0\n  public = false\n}\n",
			"modules/inner/main.tf": "variable \"public\" {\n  default = true\n}\nresource \"aws_db_instance\" \"this\" {\n  identifier          = \"x\"\n  publicly_accessible = var.public\n  storage_encrypted   = true\n}\n",
		}},
		{name: "every path binds false", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"envs/a/main.tf":        dbCaller("../../modules/outer", "public = false"),
			"envs/b/main.tf":        dbCaller("../../modules/outer", "public = false"),
			"envs/c/main.tf":        dbCaller("../../modules/inner", "public = false"),
			"modules/outer/main.tf": outerModule,
			"modules/inner/main.tf": innerDB,
		}},
		{name: "instance mixing each and a conflicting caller variable", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"envs/a/main.tf":     dbCaller("../../modules/db", "allow = true"),
			"envs/b/main.tf":     dbCaller("../../modules/db", "allow = false"),
			"modules/db/main.tf": forEachDB,
		}, want: []string{"modules/db/main.tf:12"}},
		{name: "instance with every caller disallowing", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"envs/a/main.tf":     dbCaller("../../modules/db", "allow = false"),
			"envs/b/main.tf":     dbCaller("../../modules/db", "allow = false"),
			"modules/db/main.tf": forEachDB,
		}},
		{name: "toset over a list default", rule: "terraform-public-access-block-disabled", files: map[string]string{"main.tf": `variable "names" {
  default = ["a", "b"]
}
resource "aws_s3_bucket_public_access_block" "b" {
  for_each                = toset(var.names)
  bucket                  = each.key
  block_public_acls       = each.key == "a"
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
`}, want: []string{"main.tf:7"}},
		{name: "declared set type over a list default", rule: "terraform-db-publicly-accessible", files: map[string]string{"main.tf": `variable "public_dbs" {
  type    = set(string)
  default = ["a", "b"]
}
resource "aws_db_instance" "d" {
  for_each            = var.public_dbs
  identifier          = each.key
  publicly_accessible = each.key == "b"
  storage_encrypted   = true
}
`}, want: []string{"main.tf:8"}},
		{name: "tomap over an object default", rule: "terraform-db-publicly-accessible", files: map[string]string{"main.tf": `variable "dbs" {
  default = { a = false, b = true }
}
resource "aws_db_instance" "d" {
  for_each            = tomap(var.dbs)
  identifier          = each.key
  publicly_accessible = each.value
  storage_encrypted   = true
}
`}, want: []string{"main.tf:7"}},
	})
}

// An instance finding names the instance it came from.
func TestTerraformInstanceFindingNamesItsKey(t *testing.T) {
	got := scan(t, map[string]string{"main.tf": `variable "a" {
  default = { k1 = "0.0.0.0/0", k2 = "10.0.0.0/8" }
}
resource "aws_security_group_rule" "one" {
  for_each          = var.a
  type              = "ingress"
  security_group_id = "sg-1"
  description       = "d"
  cidr_blocks       = [each.value]
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
}
`})
	for _, f := range got {
		if f.RuleID == "terraform-open-cidr" {
			if !strings.Contains(f.Description, `(for_each instance "k1")`) {
				t.Fatalf("description %q does not name the instance", f.Description)
			}
			return
		}
	}
	t.Fatalf("no open-cidr finding, got %v", keys(ruleIDs(got)))
}

// The budget evaluates the cheapest configurations first and names every caller it skipped, and a
// skipped caller still leaves the coverage note.
func TestTerraformCallSiteBudgetNamesSkippedSites(t *testing.T) {
	files := volumeModuleCalls(tfMinCallSiteWork+2, func(i int) string { return `name = "m` + itoa(i) + `"` })
	// A second, deeper module: each of its passes costs two module evaluations, so it sorts after the
	// single-module passes and is the one the budget refuses.
	files["modules/deep/main.tf"] = "variable \"enc\" {}\nmodule \"vol\" {\n  source = \"../vol\"\n  enc    = var.enc\n}\n"
	files["envs/prod/main.tf"] = "module \"deep\" {\n  source = \"../../modules/deep\"\n  enc    = false\n}\n"
	files["envs/dev/main.tf"] = "module \"deep\" {\n  source = \"../../modules/deep\"\n  enc    = true\n}\n"
	_, _, unassessed, reasons := scanReportFull(t, files)
	if !budgetReported(reasons) || unassessed == 0 {
		t.Fatalf("a skipped caller must leave the note, got %d %v", unassessed, reasons)
	}
	var note string
	for _, r := range reasons {
		if strings.HasPrefix(r, callSiteBudgetReason) {
			note = r
		}
	}
	if !strings.Contains(note, "envs/prod#0 -> modules/deep") || !strings.Contains(note, "envs/dev#0 -> modules/deep") {
		t.Fatalf("the note must name the skipped deep callers, got %q", note)
	}
}
