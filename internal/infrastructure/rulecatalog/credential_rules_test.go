package rulecatalog

import (
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
)

// The configuration scanner reports no weakness, so a credential rule missing from the policy would let a
// reader open the file that holds the credential.
func TestConfigurationRulesForACredentialAreInTheSourcePolicy(t *testing.T) {
	// These rules are about access, and the line they report holds no credential.
	aboutAccess := map[string]bool{"arm-managed-identity-missing": true, "kubernetes-rbac-read-all-secrets": true}
	checked := 0
	for _, item := range misconfigRules() {
		if !slices.ContainsFunc(item.CWE, sourcepolicy.CredentialCWE) || aboutAccess[string(item.Key)] {
			continue
		}
		checked++
		if !sourcepolicy.CredentialConfigurationRule(string(item.Key)) {
			t.Errorf("%s has a credential weakness %v but is not in the source policy", item.Key, item.CWE)
		}
	}
	if checked == 0 {
		t.Fatal("no credential rule found, so this test checks nothing")
	}
}
