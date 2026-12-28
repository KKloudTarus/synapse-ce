package ownadvisory

import (
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// A relationship can share its id with a standalone product. Either
// definition can supply the package, so both must be safe to read.
func TestCSAFDirectIdentityBesideRelationship(t *testing.T) {
	for name, helper := range map[string]string{
		"CPE":  `"cpe":"cpe:2.3:a:x:flask:1.0:*:*:*:*:pyth\ud800n:*:*"`,
		"PURL": `"purl":"pkg:npm/left@1.0?qualifier=%ff"`,
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte(`{"product_tree":{
 "full_product_names":[
 {"product_id":"shared","product_identification_helper":{` + helper + `}},
 {"product_id":"good","product_identification_helper":{"purl":"pkg:npm/good@1.0"}}],
 "relationships":[{"category":"default_component_of","product_reference":"good","relates_to_product_reference":"missing","full_product_name":{"product_id":"shared"}}]},
 "vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"known_affected":["shared"]}},
 {"cve":"CVE-2099-0002","product_status":{"known_affected":["good"]}}]}`)
			items, err := ParseCSAF(data)
			if err != nil || len(items) != 2 {
				t.Fatalf("items=%d err=%v", len(items), err)
			}
			if !items[0].HasUnstorablePackage() || items[1].HasUnstorablePackage() || len(items[1].Affected) != 1 {
				t.Errorf("affected=%+v sibling=%+v", items[0].Affected, items[1].Affected)
			}
			if _, err := ParseCSAFSnapshot([][]byte{data}); !errors.Is(err, advisory.ErrUnstorableText) {
				t.Errorf("snapshot: %v", err)
			}
		})
	}
}

func TestSnapshotInvalidCVEReportsLocationOnly(t *testing.T) {
	for _, id := range []string{"private", "token:private", "CVE-2099-1234?token=private", strings.Repeat("private", 2000)} {
		data := []byte(`{"vulnerabilities":[{"cve":"CVE-2099-0001"},{"cve":"` + id + `"}]}`)
		_, err := ParseCSAFSnapshot([][]byte{data})
		if err == nil {
			t.Fatal("invalid CVE accepted")
		}
		if message := err.Error(); !strings.Contains(message, "document 1 vulnerability 2: invalid or missing CVE") || strings.Contains(message, "private") || len(message) > 200 {
			t.Errorf("invalid CVE diagnostic lacks location or exposes provider input (%d bytes)", len(message))
		}
	}
}
