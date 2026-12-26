package sca

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensefile"
)

// Unrecognized notices of several vendored modules share one reference, which SPDX 2.3 defines once.
func TestSPDXDefinesTheUnrecognizedNoticeReferenceOnce(t *testing.T) {
	dir := t.TempDir()
	doc := &sbom.SBOM{}
	for _, name := range []string{"example.org/team/a", "example.org/team/b"} {
		notice := filepath.Join(dir, "vendor", filepath.FromSlash(name), "internal", "LICENSE")
		if err := os.MkdirAll(filepath.Dir(notice), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(notice, []byte("Example Corp internal terms.\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		doc.Components = append(doc.Components, sbom.Component{
			Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0", Licenses: []sbom.License{{SPDXID: "MIT", Name: "MIT"}},
		})
	}
	licensefile.New().Resolve(t.Context(), dir, doc.Components)
	if _, err := license.New().Scan(t.Context(), doc); err != nil {
		t.Fatal(err)
	}

	raw := exportStoredSPDX(t, ScanResult{SBOM: doc, Target: "app"})
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := spdxSchema(t).Validate(document); err != nil {
		t.Errorf("SPDX 2.3 document is invalid: %v", err)
	}
	var out spdxDoc
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	const want = "MIT AND LicenseRef-unrecognized"
	declared := 0
	for _, p := range out.Packages {
		if p.LicenseDeclared == want {
			declared++
		}
	}
	if infos := out.HasExtractedLicensingInfos; declared != 2 || len(infos) != 1 || infos[0].LicenseID != "LicenseRef-unrecognized" || infos[0].ExtractedText == "" {
		t.Fatalf("%d packages declare %q, definitions %+v, want 2 and one definition", declared, want, infos)
	}
}
