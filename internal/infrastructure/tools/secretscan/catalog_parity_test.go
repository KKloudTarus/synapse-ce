package secretscan

import (
	"context"
	"testing"

	domainrule "github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulecatalog"
)

func TestCatalogParity(t *testing.T) {
	cat, err := rulecatalog.Default()
	if err != nil {
		t.Fatalf("Failed to load catalog: %v", err)
	}

	rules, err := cat.List(context.Background())
	if err != nil {
		t.Fatalf("Failed to list catalog: %v", err)
	}

	catalogMap := make(map[string]domainrule.Rule)
	for _, r := range rules {
		catalogMap[string(r.Key)] = r
	}

	expectedCWE := map[string]string{
		"aws-access-key-id":       "CWE-798",
		"github-token":            "CWE-798",
		"gitlab-pat":              "CWE-798",
		"slack-token":             "CWE-798",
		"google-api-key":          "CWE-798",
		"private-key":             "CWE-321",
		"jwt":                     "CWE-798",
		"generic-secret":          "CWE-798",
		"commented-credential":    "CWE-798",
		"generic-high-entropy":    "CWE-798",
		"aws-secret-access-key":   "CWE-798",
		"gcp-service-account-key": "CWE-798",
		"azure-storage-key":       "CWE-798",
		"github-fine-grained-pat": "CWE-798",
		"npm-token":               "CWE-798",
		"pypi-token":              "CWE-798",
		"rubygems-token":          "CWE-798",
		"stripe-secret-key":       "CWE-798",
		"twilio-api-key":          "CWE-798",
		"sendgrid-api-key":        "CWE-798",
		"slack-webhook-url":       "CWE-798",
		"mailgun-api-key":         "CWE-798",
		"mailchimp-api-key":       "CWE-798",
		"openai-api-key":          "CWE-798",
		"anthropic-api-key":       "CWE-798",
		"digitalocean-token":      "CWE-798",
		"shopify-token":           "CWE-798",
		"square-token":            "CWE-798",
		"telegram-bot-token":      "CWE-798",
		"new-relic-key":           "CWE-798",
		"dynatrace-token":         "CWE-798",
		"grafana-token":           "CWE-798",
		"planetscale-token":       "CWE-798",
		"doppler-token":           "CWE-798",
		"postman-api-key":         "CWE-798",
		"huggingface-token":       "CWE-798",
		"sentry-dsn":              "CWE-798",
		"vault-token":             "CWE-798",
		"terraform-cloud-token":   "CWE-798",
		"datadog-api-key":         "CWE-798",
		"db-connection-string":    "CWE-798",
		"putty-private-key":       "CWE-321",
		"age-secret-key":          "CWE-321",
		"databricks-token":        "CWE-798",
		"linear-api-key":          "CWE-798",
		"jfrog-token":             "CWE-798",
		"dockerhub-pat":           "CWE-798",
		"docker-registry-auth":    "CWE-798",
		"stripe-restricted-key":   "CWE-798",

		"gitlab-pipeline-trigger-token": "CWE-798",
		"pulumi-access-token":           "CWE-798",
		"clojars-deploy-token":          "CWE-798",
		"sentry-auth-token":             "CWE-798",
		"readme-api-key":                "CWE-798",
		"figma-token":                   "CWE-798",
		"atlassian-api-token":           "CWE-798",
		"openshift-token":               "CWE-798",
		"duffel-api-token":              "CWE-798",
		"frameio-token":                 "CWE-798",
		"definednetworking-token":       "CWE-798",
		"typeform-token":                "CWE-798",
		"prefect-api-key":               "CWE-798",
		"contentful-token":              "CWE-798",
		"shippo-token":                  "CWE-798",
		"onepassword-service-account":   "CWE-798",
		"gitlab-runner-token":           "CWE-798",
		"easypost-token":                "CWE-798",
		"slack-app-token":               "CWE-798",
		"intra42-client-secret":         "CWE-798",
		"yandex-api-key":                "CWE-798",
		"notion-token":                  "CWE-798",
		"flutterwave-secret-key":        "CWE-798",
		"alibaba-access-key-id":         "CWE-798",
		"adafruit-io-key":               "CWE-798",
		"sourcegraph-access-token":      "CWE-798",
		"replicate-api-token":           "CWE-798",
		"airtable-pat":                  "CWE-798",
		"sonarqube-token":               "CWE-798",
		"dropbox-token":                 "CWE-798",
		"cloudinary-url":                "CWE-798",
		"discord-webhook-url":           "CWE-798",
	}
	for _, id := range parityExpansionRuleIDs() {
		expectedCWE[id] = "CWE-798"
	}
	// The datasource rules are listed by id rather than as map entries: an entry keyed
	// "spring-datasource-password" with a string value reads as a hardcoded password to a generic secret
	// detector run over this file.
	for _, id := range []string{"jdbc-connection-string", "jdbc-oracle-connection-string", "spring-datasource-password"} {
		expectedCWE[id] = "CWE-798"
	}
	builtin := defaultRules()
	seenInBuiltin := make(map[string]bool, len(builtin))

	for _, tc := range builtin {
		if seenInBuiltin[tc.id] {
			t.Errorf("Duplicate secret scanner rule: %s", tc.id)
			continue
		}
		seenInBuiltin[tc.id] = true
		if _, ok := expectedCWE[tc.id]; !ok {
			t.Errorf("Unexpected secret scanner rule: %s", tc.id)
			continue
		}
		catRule, ok := catalogMap[tc.id]
		if !ok {
			t.Errorf("Rule %s missing from catalog", tc.id)
			continue
		}

		if catRule.Name != tc.title {
			t.Errorf("Rule %s Title mismatch: catalog=%q engine=%q", tc.id, catRule.Name, tc.title)
		}
		if catRule.DefaultSeverity != tc.severity {
			t.Errorf("Rule %s Severity mismatch: catalog=%v engine=%v", tc.id, catRule.DefaultSeverity, tc.severity)
		}

		// Contract assertions
		if catRule.Language != "Secrets" {
			t.Errorf("Rule %s Language mismatch: expected Secrets", tc.id)
		}
		if catRule.Type != domainrule.TypeVulnerability {
			t.Errorf("Rule %s Type mismatch: expected Vulnerability", tc.id)
		}
		if len(catRule.Qualities) != 1 || catRule.Qualities[0] != domainrule.QualitySecurity {
			t.Errorf("Rule %s Quality mismatch: expected exactly Security", tc.id)
		}
		if catRule.Detection != domainrule.DetectionPattern {
			t.Errorf("Rule %s Detection mode mismatch: expected Pattern", tc.id)
		}

		// CWE parity
		expected := expectedCWE[tc.id]
		if expected == "" {
			t.Errorf("Rule %s has no mapped expected CWE", tc.id)
			continue
		}

		foundCWE := false
		for _, cwe := range catRule.CWE {
			if cwe == expected {
				foundCWE = true
				break
			}
		}
		if !foundCWE {
			t.Errorf("Rule %s CWE mismatch: expected %s, got %v", tc.id, expected, catRule.CWE)
		}
	}

	for id := range expectedCWE {
		if !seenInBuiltin[id] {
			t.Errorf("Expected secret scanner rule missing: %s", id)
		}
	}

	// Assert no extra secret entries
	for _, r := range rules {
		if r.Language == "Secrets" && !seenInBuiltin[string(r.Key)] {
			t.Errorf("Extra stale Secrets entry in catalog: %s", r.Key)
		}
	}
}
