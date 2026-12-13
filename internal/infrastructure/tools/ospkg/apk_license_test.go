package ospkg

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestAPKLicenseFields(t *testing.T) {
	const db = "P:lib\nV:1-r0\nL:MIT\n\nP:lib\nV:2-r0\nL:ISC OR MIT\n\nP:lib\nV:2-r0\nL:ISC OR MIT\n\nP:missing\nV:1-r0\n"
	for _, rel := range []string{apkDBPath, apkUsrDBPath} {
		root := t.TempDir()
		name := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(db), 0600); err != nil {
			t.Fatal(err)
		}
		res, err := New().Catalog(context.Background(), root)
		if err != nil || len(res.Components) != 3 {
			t.Fatalf("components %+v %v", res.Components, err)
		}
		want := map[string]string{"lib@1-r0": "MIT", "lib@2-r0": "ISC OR MIT", "missing@1-r0": ""}
		for _, c := range res.Components {
			key := c.Name + "@" + c.Version
			value, ok := want[key]
			if !ok {
				t.Fatal(key)
			}
			delete(want, key)
			if value == "" {
				if len(c.Licenses)+len(c.LicenseEvidence) != 0 {
					t.Fatal(c)
				}
			} else if len(c.Licenses) != 1 || c.Licenses[0].RawValue != value || len(c.LicenseEvidence) != 1 || c.LicenseEvidence[0].Source != sbom.LicenseSourceOSMetadata || c.LicenseEvidence[0].Path != rel {
				t.Fatalf("declaration %+v", c)
			}
		}
		if cov := sbom.ComputeLicenseCoverage(res.Components); cov.Unknown != 1 || cov.Detected != 2 {
			t.Fatal(cov)
		}
	}
}
