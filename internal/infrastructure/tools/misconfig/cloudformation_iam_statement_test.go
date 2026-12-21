package misconfig

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"gopkg.in/yaml.v3"
)

// TestCloudFormationIAMWildcardStatementForms pins that an IAM policy's Statement is read in both forms
// the IAM grammar allows: a list of statements and a single statement object. The single-object form
// used to be skipped, so a wildcard Allow written that way passed a --fail-on medium gate unflagged.
func TestCloudFormationIAMWildcardStatementForms(t *testing.T) {
	statement := func(effect string, action, resource any) map[string]any {
		return map[string]any{"Effect": effect, "Action": action, "Resource": resource}
	}
	policy := func(statementValue any) map[string]any {
		return map[string]any{"Version": "2012-10-17", "Statement": statementValue}
	}
	resources := []struct {
		name  string
		typ   string
		props func(doc map[string]any) map[string]any
	}{
		{"policy", "AWS::IAM::Policy", func(doc map[string]any) map[string]any {
			return map[string]any{"PolicyName": "p", "Roles": []any{"app-role"}, "PolicyDocument": doc}
		}},
		{"managed policy", "AWS::IAM::ManagedPolicy", func(doc map[string]any) map[string]any {
			return map[string]any{"PolicyDocument": doc}
		}},
		{"role inline policy", "AWS::IAM::Role", func(doc map[string]any) map[string]any {
			return map[string]any{"Policies": []any{map[string]any{"PolicyName": "inline", "PolicyDocument": doc}}}
		}},
	}
	statements := []struct {
		name string
		st   map[string]any
		want int
	}{
		{"allow full wildcard", statement("Allow", "*", "*"), 1},
		{"allow service wildcard", statement("Allow", "s3:*", "arn:aws:s3:::bucket/*"), 1},
		{"allow wildcard resource", statement("Allow", "s3:GetObject", "*"), 1},
		{"deny full wildcard", statement("Deny", "*", "*"), 0},
		{"allow scoped", statement("Allow", "s3:GetObject", "arn:aws:s3:::bucket/key"), 0},
	}
	forms := []struct {
		name string
		wrap func(st map[string]any) any
	}{
		{"array", func(st map[string]any) any { return []any{st} }},
		{"single object", func(st map[string]any) any { return st }},
	}
	encodings := []struct {
		file   string
		encode func(v any) ([]byte, error)
	}{
		{"template.yaml", yaml.Marshal},
		{"template.json", func(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }},
	}
	for _, res := range resources {
		for _, sc := range statements {
			for _, form := range forms {
				for _, enc := range encodings {
					t.Run(strings.Join([]string{res.name, sc.name, form.name, enc.file}, "/"), func(t *testing.T) {
						body, err := enc.encode(map[string]any{
							"AWSTemplateFormatVersion": "2010-09-09",
							"Resources": map[string]any{
								"Subject": map[string]any{"Type": res.typ, "Properties": res.props(policy(form.wrap(sc.st)))},
							},
						})
						if err != nil {
							t.Fatal(err)
						}
						n := 0
						for _, f := range scan(t, map[string]string{enc.file: string(body)}) {
							if f.RuleID != "cloudformation-iam-wildcard" {
								continue
							}
							n++
							if f.Severity != shared.SeverityMedium {
								t.Errorf("severity = %v, want medium", f.Severity)
							}
						}
						if n != sc.want {
							t.Fatalf("cloudformation-iam-wildcard findings = %d, want %d\n%s", n, sc.want, body)
						}
					})
				}
			}
		}
	}

	// A role's trust policy stays excluded in the single-object form too.
	for _, form := range forms {
		t.Run("assume role policy excluded/"+form.name, func(t *testing.T) {
			body, err := yaml.Marshal(map[string]any{"Resources": map[string]any{"R": map[string]any{
				"Type":       "AWS::IAM::Role",
				"Properties": map[string]any{"AssumeRolePolicyDocument": policy(form.wrap(statement("Allow", "*", "*")))},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, bad := ruleIDs(scan(t, map[string]string{"template.yaml": string(body)}))["cloudformation-iam-wildcard"]; bad {
				t.Fatal("AssumeRolePolicyDocument must not be flagged as an IAM wildcard")
			}
		})
	}
}
