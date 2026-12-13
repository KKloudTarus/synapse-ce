package ownsbom

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestNPMLockedLicenseDeclarations(t *testing.T) {
	for _, version := range []int{2, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			root := t.TempDir()
			manifest := filepath.Join(root, "app", "package-lock.json")
			lock := fmt.Sprintf(`{"lockfileVersion":%d,"packages":{
				"":{"name":"app","license":"Unlicense"},
				"node_modules/a":{"version":"1","license":"MIT"},
				"node_modules/b":{"version":"2","license":"MIT OR Apache-2.0"},
				"node_modules/c":{"version":"3","license":"ISC"},
				"node_modules/d":{"version":"4","license":"BSD-3-Clause"},
				"node_modules/e":{"version":"5","license":"Apache-2.0"},
				"node_modules/c/node_modules/a":{"version":"1","license":"MIT"},
				"node_modules/d/node_modules/a":{"version":"2"},
				"node_modules/other":{"version":"1","license":{"url":"missing type"}}
			}}`, version)
			cs, _, err := NPM{}.Parse(context.Background(), ParseInput{Root: root, Path: manifest, Content: []byte(lock)})
			if err != nil || len(cs) != 7 {
				t.Fatalf("components %+v, %v", cs, err)
			}
			want := map[string]string{"a@1": "MIT", "b@2": "MIT OR Apache-2.0", "c@3": "ISC", "d@4": "BSD-3-Clause", "e@5": "Apache-2.0", "a@2": "", "other@1": ""}
			for _, c := range cs {
				key := c.Name + "@" + c.Version
				value, ok := want[key]
				if !ok {
					t.Fatal(key)
				}
				delete(want, key)
				if value == "" {
					if len(c.Licenses)+len(c.LicenseEvidence) != 0 {
						t.Fatalf("invented %+v", c)
					}
					continue
				}
				if len(c.Licenses) != 1 || c.Licenses[0].RawValue != value || c.LicenseSource != sbom.LicenseSourceManifest || len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Path != "app/package-lock.json" || c.LicenseEvidence[0].Value != value {
					t.Fatalf("lost evidence %+v", c)
				}
			}
			if len(want) != 0 {
				t.Fatal(want)
			}
		})
	}
}
