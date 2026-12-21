package rulecatalog

import (
	"context"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
)

// The OWASP Top 10 2021 lists CWE-306 (Missing Authentication for Critical Function) under
// A07:2021 Identification and Authentication Failures, and under no other category
// (https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/). A rule whose only
// weakness is CWE-306 must therefore carry exactly that tag, or its findings land in the wrong
// bucket of every OWASP rollup and export that reads the rule's own tags.
func TestCWE306RulesTagOWASPA07(t *testing.T) {
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := c.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[rule.Key]rule.Rule{}
	for _, r := range rules {
		byKey[r.Key] = r
	}

	// The two OpenAPI rules the issue names, checked by key so a rename cannot drop the guard.
	for _, key := range []rule.Key{"openapi-no-global-security", "openapi-operation-security-empty"} {
		t.Run(string(key), func(t *testing.T) {
			r, ok := byKey[key]
			if !ok {
				t.Fatalf("rule %q is missing from the default catalog", key)
			}
			if !slices.Equal(r.CWE, []string{"CWE-306"}) {
				t.Fatalf("rule %q CWE = %v, want [CWE-306]", key, r.CWE)
			}
			if !slices.Equal(r.OWASP, []string{"A07:2021"}) {
				t.Fatalf("rule %q OWASP = %v, want [A07:2021]", key, r.OWASP)
			}
		})
	}

	// Every rule whose sole weakness is CWE-306, so a new rule cannot reintroduce the A01 tag.
	seen := 0
	for _, r := range rules {
		if !slices.Equal(r.CWE, []string{"CWE-306"}) {
			continue
		}
		seen++
		if !slices.Equal(r.OWASP, []string{"A07:2021"}) {
			t.Errorf("rule %q tags CWE-306 as %v, want [A07:2021]", r.Key, r.OWASP)
		}
	}
	if seen == 0 {
		t.Fatal("no CWE-306 rule found in the default catalog")
	}
}
