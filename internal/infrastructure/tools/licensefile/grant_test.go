package licensefile

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestNoticeGrantRelationships(t *testing.T) {
	for _, tc := range []struct {
		name, body, choice string
		entries            int
		review             bool
	}{
		{"alternative", "SPDX-License-Identifier: Apache-2.0 OR MIT", "Apache-2.0 OR MIT", 2, false},
		{"exception", "SPDX-License-Identifier: GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", 1, false},
		{"scoped", "Files: lib/core.go\nSPDX-License-Identifier: MIT\nFiles: helpers/*\nSPDX-License-Identifier: Apache-2.0", "", 2, true},
		{"ambiguous", "SPDX-License-Identifier: MIT\nSPDX-License-Identifier: Apache-2.0", "", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "vendor/example.org/demo/LICENSE", tc.body+"\n")
			cs := []sbom.Component{{Name: "example.org/demo", Version: "v1.0.0", PURL: "pkg:golang/example.org/demo@v1.0.0"}}
			if n := New().Resolve(context.Background(), dir, cs); n != 1 {
				t.Fatal(n)
			}
			c := cs[0]
			if len(c.LicenseEvidence) != tc.entries || (c.LicenseConfidence == "review") != tc.review {
				t.Fatalf("evidence %+v", c)
			}
			if tc.choice != "" && (len(c.Licenses) != 1 || c.Licenses[0].SPDXID != tc.choice) {
				t.Fatalf("expression %+v", c)
			}
			if tc.choice == "" && len(c.Licenses) != 2 {
				t.Fatalf("independent license IDs %+v", c)
			}
			for _, ev := range c.LicenseEvidence {
				if ev.StartLine <= 0 || ev.EndLine < ev.StartLine || ev.Path != "vendor/example.org/demo/LICENSE" || ev.Expression != tc.choice {
					t.Fatalf("location or expression %+v", ev)
				}
			}
		})
	}
}
