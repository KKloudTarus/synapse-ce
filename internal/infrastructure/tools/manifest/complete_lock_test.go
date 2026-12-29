package manifest

import (
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestEnrichReadsCompleteLockChecksums(t *testing.T) {
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, lock := range digestLockfiles() {
		if lock.manager != "mix" && lock.manager != "bun" && lock.manager != "uv" {
			continue
		}
		check := func(t *testing.T, want []sbom.Checksum, services ...map[string]string) {
			t.Helper()
			root := writeServiceFiles(t, services...)
			owned, err := reg.Generate(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			other := &sbom.SBOM{Source: "syft", Components: []sbom.Component{{Name: lock.name, Version: versionOf(lock.purl), PURL: lock.purl}}}
			for _, doc := range []*sbom.SBOM{owned, other} {
				New().Enrich(t.Context(), root, doc)
				if got := componentByName(t, doc, lock.name).Checksums; !reflect.DeepEqual(got, want) {
					t.Errorf("%s got %v, want %v", doc.Source, got, want)
				}
			}
		}
		a, b := lock.digests[0], lock.digests[1]
		t.Run(lock.manager+"/utf16", func(t *testing.T) {
			name := lock.manager + ".lock"
			encoded := lock.files(b)
			// The fixture is ASCII. Write the lock as UTF-16LE with a BOM.
			data := []byte{0xff, 0xfe}
			for _, ch := range []byte(encoded[name]) {
				data = append(data, ch, 0)
			}
			encoded[name] = string(data)
			check(t, []sbom.Checksum{lock.checksum(b)}, encoded)
			check(t, nil, encoded, lock.files(a))
		})
		if lock.manager == "mix" {
			t.Run("mix/conflict beyond prefix", func(t *testing.T) {
				files := lock.files(a)
				row := strings.Replace(strings.Split(lock.files(b)["mix.lock"], "\n")[1], `"jason":`, `"alias":`, 1)
				padding := strings.Repeat("#"+strings.Repeat(" ", 1022)+"\n", maxManifestBytes/1024)
				files["mix.lock"] = strings.Replace(files["mix.lock"], "\n}", "\n"+padding+row+"\n}", 1)
				check(t, nil, files)
			})
		}
	}
}
