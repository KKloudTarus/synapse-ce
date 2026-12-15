package sca

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

func TestScanStoresCategoryCoverage(t *testing.T) {
	svc := &Service{}
	for _, findings := range [][]finding.Finding{nil, {{CWE: "295"}, {CWE: "CWE-295"}}} {
		result := ScanResult{Findings: findings}
		svc.SetComplianceEnabled(true)
		svc.attachCompliance(&result)
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var saved ScanResult
		if err := json.Unmarshal(raw, &saved); err != nil {
			t.Fatal(err)
		}
		if saved.Compliance == nil || !reflect.DeepEqual(saved.Compliance.Frameworks, compliance.Rollup(findings)) {
			t.Fatalf("stored coverage changed: %+v", saved.Compliance)
		}
	}
}
