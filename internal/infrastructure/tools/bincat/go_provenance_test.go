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
			if len(result.ComponentLicenses) != 1 || result.ComponentLicenses[0].Location != "/bin/api" || !slices.Equal(result.ComponentLicenses[0].Locations, paths) {
				t.Errorf("license audit paths = %+v, want %q", result.ComponentLicenses, paths)
			}
			doc := result.SBOM
			if doc == nil || len(doc.Components) != 1 {
				t.Fatalf("inventory = %+v", doc)
			}
			c := doc.Components[0]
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
			if got := stored.Components[0].GoBinaryOccurrences; !reflect.DeepEqual(got, want) {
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
			if len(bom.Components) != 1 {
				t.Fatalf("exported %d components", len(bom.Components))
			}
			cc := bom.Components[0]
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
