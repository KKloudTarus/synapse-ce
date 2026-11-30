package misconfig

import "testing"

type tfFilesCase struct {
	name  string
	rule  string
	files map[string]string
	want  []string
}

func runTFFilesCases(t *testing.T, cases []tfFilesCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := linesFor(scan(t, tt.files), tt.rule)
			if !equalLines(got, tt.want) {
				t.Fatalf("%s at %v, want %v", tt.rule, got, tt.want)
			}
		})
	}
}

const ebsVolume = `resource "aws_ebs_volume" "v" {
  availability_zone = "us-east-1a"
  size              = 10
}
`

// Account-level EBS encryption by default covers every volume of the configuration that enables it.
func TestTerraformEBSDefaultEncryption(t *testing.T) {
	runTFFilesCases(t, []tfFilesCase{
		{name: "no default encryption", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": ebsVolume}, want: []string{"main.tf:1"}},
		{name: "enabled true", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = true\n}\n" + ebsVolume}},
		{name: "enabled unset defaults to true", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {}\n" + ebsVolume}},
		{name: "enabled false", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = false\n}\n" + ebsVolume}, want: []string{"main.tf:4"}},
		{name: "enabled unresolved", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": "variable \"on\" {}\nresource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = var.on\n}\n" + ebsVolume}, want: []string{"main.tf:5"}},
		{name: "count 0", rule: "terraform-ebs-unencrypted", files: map[string]string{"main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  count = 0\n}\n" + ebsVolume}, want: []string{"main.tf:4"}},
		{name: "enabled in a module the root calls", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"main.tf":          "module \"baseline\" {\n  source = \"./baseline\"\n}\n" + ebsVolume,
			"baseline/main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = true\n}\n",
		}},
		{name: "another root's setting does not apply", rule: "terraform-ebs-unencrypted", files: map[string]string{
			"account/main.tf": "resource \"aws_ebs_encryption_by_default\" \"e\" {\n  enabled = true\n}\n",
			"app/main.tf":     ebsVolume,
		}, want: []string{"app/main.tf:1"}},
	})
}

// endpoint_public_access defaults to true, so a vpc_config that leaves it out is public.
func TestTerraformEKSDefaultPublicEndpoint(t *testing.T) {
	cluster := func(vpc string) map[string]string {
		return map[string]string{"main.tf": "resource \"aws_eks_cluster\" \"c\" {\n  name = \"app\"\n" + vpc + "}\n"}
	}
	runTFFilesCases(t, []tfFilesCase{
		{name: "left at the default", rule: "terraform-eks-public-endpoint", files: cluster("  vpc_config {\n    subnet_ids = [\"subnet-1\"]\n  }\n"), want: []string{"main.tf:3"}},
		{name: "explicit true", rule: "terraform-eks-public-endpoint", files: cluster("  vpc_config {\n    endpoint_public_access = true\n  }\n"), want: []string{"main.tf:4"}},
		{name: "explicit false", rule: "terraform-eks-public-endpoint", files: cluster("  vpc_config {\n    endpoint_public_access = false\n  }\n")},
		{name: "one-line block setting false", rule: "terraform-eks-public-endpoint", files: cluster("  vpc_config { endpoint_public_access = false }\n")},
		{name: "unresolved", rule: "terraform-eks-public-endpoint", files: map[string]string{"main.tf": "variable \"p\" {}\nresource \"aws_eks_cluster\" \"c\" {\n  name = \"app\"\n  vpc_config {\n    endpoint_public_access = var.p\n  }\n}\n"}},
	})
}

// A .tf.json resource whose count is 0 under a pinned caller reports nothing in that caller's pass.
func TestTerraformJSONResourceCountInCallSitePass(t *testing.T) {
	db := `{
  "resource": {
    "aws_db_instance": {
      "json": {
        "count": "${var.create ? 1 : 0}",
        "storage_encrypted": true,
        "publicly_accessible": "${var.public}"
      }
    }
  }
}
`
	vars := "variable \"create\" {\n  default = true\n}\nvariable \"public\" {\n  default = false\n}\n"
	runTFFilesCases(t, []tfFilesCase{
		{name: "only the public caller creates nothing", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"modules/db/main.tf":       vars,
			"modules/db/extra.tf.json": db,
			"envs/a/main.tf":           "module \"db\" {\n  source = \"../../modules/db\"\n  create = false\n  public = true\n}\n",
			"envs/b/main.tf":           "module \"db\" {\n  source = \"../../modules/db\"\n  create = true\n  public = false\n}\n",
		}},
		{name: "the public caller creates it", rule: "terraform-db-publicly-accessible", files: map[string]string{
			"modules/db/main.tf":       vars,
			"modules/db/extra.tf.json": db,
			"envs/a/main.tf":           "module \"db\" {\n  source = \"../../modules/db\"\n  create = true\n  public = true\n}\n",
			"envs/b/main.tf":           "module \"db\" {\n  source = \"../../modules/db\"\n  create = true\n  public = false\n}\n",
		}, want: []string{"modules/db/extra.tf.json:7"}},
	})
}
