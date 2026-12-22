package bincat

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestGoExecutableProvenance(t *testing.T) {
	const sum = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const dep = "dep\texample.org/shared\tv1.0.0"
	const purl = "pkg:golang/example.org/shared@v1.0.0"
	api := moduleELF(t, "dep\texample.org/old\tv0.9.0\n=>\texample.org/shared\tv1.0.0\t"+sum+"\n")
	worker := moduleELF(t, dep+"\n"+dep+"\n")
	paths := []string{"/bin-worker", "/bin/api"}
	for _, tc := range []struct {
		name   string
		layers map[string]string
	}{
		{"two layers", map[string]string{"bin/api": "sha256:api", "bin-worker": "sha256:worker", "bin/deleted": "sha256:deleted"}},
		{"unknown layers", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "bin"), 0755); err != nil {
				t.Fatal(err)
			}
			for path, data := range map[string][]byte{"bin/api": api, "bin-worker": worker} {
				if err := os.WriteFile(filepath.Join(root, path), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			result := catalogAcceptanceScanWithLayers(t, root, tc.layers)
			// Both binaries record go1.27, so the standard library is one more component on the same two paths.
			lic := slices.IndexFunc(result.ComponentLicenses, func(l sca.ComponentLicenseAudit) bool { return l.PURL == purl })
			if len(result.ComponentLicenses) != 2 || lic < 0 || result.ComponentLicenses[lic].Location != "/bin/api" || !slices.Equal(result.ComponentLicenses[lic].Locations, paths) {
				t.Errorf("license audit paths = %+v, want %q", result.ComponentLicenses, paths)
			}
			doc := result.SBOM
			if doc == nil || len(doc.Components) != 2 {
				t.Fatalf("inventory = %+v", doc)
			}
			index := slices.IndexFunc(doc.Components, func(c sbom.Component) bool { return c.PURL == purl })
			stdlib := slices.IndexFunc(doc.Components, func(c sbom.Component) bool { return c.PURL == "pkg:golang/stdlib@1.27.0" })
			if index < 0 || stdlib < 0 || !slices.Equal(doc.Components[stdlib].Locations, paths) {
				t.Fatalf("inventory = %+v", doc.Components)
			}
			c := doc.Components[index]
			if c.PURL != purl || !slices.Equal(c.Locations, paths) || c.Location != "/bin/api" || c.LayerID != tc.layers["bin/api"] || sbom.HasChecksum(c) {
				t.Errorf("unexpected primary location, paths or package digest: %+v", c)
			}
			want := []map[string]string{
				{"location": paths[0], "executableSHA256": fmt.Sprintf("%x", sha256.Sum256(worker))},
				{"location": paths[1], "executableSHA256": fmt.Sprintf("%x", sha256.Sum256(api)), "moduleH1": sum},
			}
			if tc.layers != nil {
				want[0]["layerDiffID"] = "sha256:worker"
				want[1]["layerDiffID"] = "sha256:api"
			}
			native, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			var stored struct {
				Components []struct{ GoBinaryOccurrences []map[string]string }
			}
			if err = json.Unmarshal(native, &stored); err != nil {
				t.Fatal(err)
			}
			if got := stored.Components[index].GoBinaryOccurrences; !reflect.DeepEqual(got, want) {
				t.Errorf("native occurrences = %v, want %v", got, want)
			}
			var restored sbom.SBOM
			if err = json.Unmarshal(native, &restored); err != nil {
				t.Fatal(err)
			}
			out, err := sca.MarshalCycloneDX(&restored, "image", time.Unix(0, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			var bom struct {
				Components []struct {
					Ref      string `json:"bom-ref"`
					Hashes   []json.RawMessage
					Evidence struct {
						Occurrences []struct{ Location string }
						Identity    json.RawMessage
					}
					Properties []struct{ Name, Value string }
				}
			}
			if err = json.Unmarshal(out, &bom); err != nil {
				t.Fatal(err)
			}
			if len(bom.Components) != 2 {
				t.Fatalf("exported %d components", len(bom.Components))
			}
			exported := slices.IndexFunc(bom.Components, func(c struct {
				Ref      string `json:"bom-ref"`
				Hashes   []json.RawMessage
				Evidence struct {
					Occurrences []struct{ Location string }
					Identity    json.RawMessage
				}
				Properties []struct{ Name, Value string }
			}) bool {
				return c.Ref == purl
			})
			if exported < 0 {
				t.Fatalf("module %s not exported", purl)
			}
			cc := bom.Components[exported]
			if cc.Ref != purl || len(cc.Hashes) != 0 || cc.Evidence.Identity != nil {
				t.Errorf("unexpected reference, module hash or inferred manifest evidence: %+v", cc)
			}
			var locations []string
			for _, item := range cc.Evidence.Occurrences {
				locations = append(locations, item.Location)
			}
			var got []map[string]string
			for _, prop := range cc.Properties {
				if prop.Name == "synapse:go:binary" {
					var item map[string]string
					if err = json.Unmarshal([]byte(prop.Value), &item); err != nil {
						t.Fatal(err)
					}
					got = append(got, item)
				}
			}
			if !slices.Equal(locations, paths) || !reflect.DeepEqual(got, want) || bytes.Contains(out, []byte("synapse-ws-")) {
				t.Errorf("exported locations = %q, provenance = %v, want %v", locations, got, want)
			}
		})
	}
}
