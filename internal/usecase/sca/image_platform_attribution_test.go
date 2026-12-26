package sca

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestImageInfoPlatformString(t *testing.T) {
	for _, tc := range []struct {
		name string
		img  *sbom.ImageInfo
		want string
	}{
		{name: "nil"},
		{name: "no os", img: &sbom.ImageInfo{Architecture: "amd64"}},
		{name: "no architecture", img: &sbom.ImageInfo{OS: "linux"}},
		{name: "os and architecture", img: &sbom.ImageInfo{OS: "linux", Architecture: "amd64"}, want: "linux/amd64"},
		{name: "variant", img: &sbom.ImageInfo{OS: "linux", Architecture: "arm64", Variant: "v8"}, want: "linux/arm64/v8"},
		{name: "padded fields", img: &sbom.ImageInfo{OS: " linux ", Architecture: " amd64 ", Variant: " v8 "}, want: "linux/amd64/v8"},
		{name: "whitespace os", img: &sbom.ImageInfo{OS: "   ", Architecture: "amd64"}},
		{name: "whitespace architecture", img: &sbom.ImageInfo{OS: "linux", Architecture: "   "}},
		{name: "whitespace variant", img: &sbom.ImageInfo{OS: "linux", Architecture: "arm64", Variant: "   "}, want: "linux/arm64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.img.PlatformString(); got != tc.want {
				t.Fatalf("PlatformString = %q, want %q", got, tc.want)
			}
		})
	}
}

func imageAttributionFixture() *sbom.ImageInfo {
	return &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           "linux",
		Architecture: "arm64",
		Variant:      "v8",
		Digest:       "sha256:" + strings.Repeat("b", 64),
		IndexDigest:  "sha256:" + strings.Repeat("9", 64),
	}
}

func metadataProperties(t *testing.T, c *cdxOutComponent) map[string]string {
	t.Helper()
	props := map[string]string{}
	for _, p := range c.Properties {
		props[p.Name] = p.Value
	}
	return props
}

func TestCycloneDXImageAttribution(t *testing.T) {
	created := time.Unix(0, 0).UTC()
	img := imageAttributionFixture()

	out, err := MarshalCycloneDXForImage(cdxFixtureSBOM(), img.Reference, created, img)
	if err != nil {
		t.Fatal(err)
	}
	var doc cdxOutDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component == nil || doc.Metadata.Component.Type != "container" {
		t.Fatalf("metadata.component = %+v, want a container", doc.Metadata.Component)
	}
	wantHash := cdxHash{Alg: "SHA-256", Content: strings.Repeat("b", 64)}
	found := false
	for _, h := range doc.Metadata.Component.Hashes {
		if h == wantHash {
			found = true
		}
	}
	if !found {
		t.Fatalf("metadata.component hashes = %+v, want %+v", doc.Metadata.Component.Hashes, wantHash)
	}
	props := metadataProperties(t, doc.Metadata.Component)
	for name, want := range map[string]string{
		"synapse:image:platform":     "linux/arm64/v8",
		"synapse:image:digest":       img.Digest,
		"synapse:image:index_digest": img.IndexDigest,
	} {
		if props[name] != want {
			t.Fatalf("property %s = %q, want %q (all %+v)", name, props[name], want, props)
		}
	}

	// The document must remain readable by the import parser that the server uses.
	parsed, err := parseCycloneDX(out)
	if err != nil {
		t.Fatalf("image SBOM does not import: %v", err)
	}
	if parsed.TargetRef != img.Reference || len(parsed.Components) != len(cdxFixtureSBOM().Components) {
		t.Fatalf("round trip target %q, components %d", parsed.TargetRef, len(parsed.Components))
	}
}

// The project declares both packages, and one of them also depends on the other. Only the root row says that
// the shared package is direct, so the import must read that row from a container root too.
func TestCycloneDXImageRoundTripKeepsDirectDependencies(t *testing.T) {
	const a, b = "pkg:npm/a@1.0.0", "pkg:npm/b@1.0.1"
	doc := &sbom.SBOM{
		Components: []sbom.Component{{Name: "a", Version: "1.0.0", PURL: a}, {Name: "b", Version: "1.0.1", PURL: b}},
		Dependencies: []sbom.Dependency{
			{Ref: "project", ProjectRoot: true, DependsOn: []string{a, b}},
			{Ref: a, DependsOn: []string{b}},
		},
	}
	for name, img := range map[string]*sbom.ImageInfo{"image": imageAttributionFixture(), "no image": nil} {
		t.Run(name, func(t *testing.T) {
			out, err := MarshalCycloneDXForImage(doc, "registry.example/app:1", time.Unix(0, 0).UTC(), img)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := parseCycloneDX(out)
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{a, b} {
				if !sbom.IsDirect(parsed.Dependencies, map[string]bool{a: true, b: true}, id) {
					t.Errorf("%s is not direct after import: %+v", id, parsed.Dependencies)
				}
			}
		})
	}
}

// Other tools give the image root an identity, and older ones omit its bom-ref and key its dependency row by
// that identity. Either way it must stay the root of its row when the document is exported and imported again.
func TestCycloneDXIdentifiedContainerRootRoundTrips(t *testing.T) {
	const purl, system, pkg = "pkg:oci/debian-app@sha256:aa", "os", "pkg:deb/debian/bash@5.2"
	for name, tc := range map[string]struct{ fields, row, wantPURL, wantVersion string }{
		"package URL and bom-ref": {`"bom-ref":"root","purl":"` + purl + `"`, "root", purl, ""},
		"package URL only":        {`"purl":"` + purl + `"`, purl, purl, ""},
		"version only":            {`"version":"1"`, "debian-app@1", "", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6",
				"metadata":{"component":{"type":"container","name":"debian-app",` + tc.fields + `}},
				"components":[
					{"bom-ref":"` + system + `","type":"operating-system","name":"debian","version":"12"},
					{"bom-ref":"` + pkg + `","type":"library","name":"bash","version":"5.2","purl":"` + pkg + `"}],
				"dependencies":[
					{"ref":"` + tc.row + `","dependsOn":["` + system + `"]},
					{"ref":"` + system + `","dependsOn":["` + pkg + `"]}]}`)
			for _, pass := range []string{"first import", "second import"} {
				parsed, err := parseCycloneDX(data)
				if err != nil {
					t.Fatalf("%s: %v", pass, err)
				}
				ids := map[string]bool{}
				systemID := ""
				for _, c := range parsed.Components {
					ids[c.DependencyID()] = true
					if c.Name == "debian" {
						systemID = c.DependencyID()
					}
				}
				if len(parsed.Components) != 3 {
					t.Fatalf("%s: %d components, want the image, the system and its package", pass, len(parsed.Components))
				}
				if !sbom.IsDirect(parsed.Dependencies, ids, systemID) || sbom.IsDirect(parsed.Dependencies, ids, pkg) {
					t.Fatalf("%s: want the system direct and its package transitive: %+v", pass, parsed.Dependencies)
				}
				if data, err = MarshalCycloneDX(&parsed.SBOM, "debian-app", time.Unix(0, 0).UTC()); err != nil {
					t.Fatalf("%s: %v", pass, err)
				}
				var out cdxOutDoc
				if err := json.Unmarshal(data, &out); err != nil {
					t.Fatal(err)
				}
				root := out.Metadata.Component
				if root.Type != "container" || root.PURL != tc.wantPURL || root.Version != tc.wantVersion {
					t.Fatalf("%s: exported root = %+v", pass, root)
				}
				children := 0
				for _, d := range out.Dependencies {
					if d.Ref == root.BOMRef {
						children = len(d.DependsOn)
					}
				}
				if children != 1 {
					t.Fatalf("%s: the exported root lists %d children, want 1: %+v", pass, children, out.Dependencies)
				}
			}
		})
	}
}

func TestCycloneDXWithoutImageIsUnchanged(t *testing.T) {
	created := time.Unix(0, 0).UTC()
	plain, err := MarshalCycloneDX(cdxFixtureSBOM(), "registry.example/app:1", created)
	if err != nil {
		t.Fatal(err)
	}
	withNilImage, err := MarshalCycloneDXForImage(cdxFixtureSBOM(), "registry.example/app:1", created, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, withNilImage) {
		t.Fatalf("nil image changed the export:\nplain: %s\nnil:   %s", plain, withNilImage)
	}
	var doc cdxOutDoc
	if err := json.Unmarshal(plain, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component.Type != "application" || len(doc.Metadata.Component.Properties) != 0 {
		t.Fatalf("non-image root = %+v", doc.Metadata.Component)
	}
}

func TestCycloneDXImageKeepsDeclaredSubjectType(t *testing.T) {
	doc := &sbom.SBOM{DeclaredSubject: &sbom.Component{Name: "imported-app", DeclaredType: "application"}}
	out, err := MarshalCycloneDXForImage(doc, "target", time.Unix(0, 0).UTC(), imageAttributionFixture())
	if err != nil {
		t.Fatal(err)
	}
	var got cdxOutDoc
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.Metadata.Component.Type != "application" {
		t.Fatalf("declared subject type = %q, want application", got.Metadata.Component.Type)
	}
}

func TestServiceCycloneDXPassesImageAttribution(t *testing.T) {
	ctx := t.Context()
	s := newCycloneDXImportService(t)
	img := imageAttributionFixture()
	data, err := json.Marshal(ScanResult{
		Target:         img.Reference,
		SBOM:           cdxFixtureSBOM(),
		Image:          img,
		VulnDBSnapshot: "test@2026-01-01T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.results.SaveResult(ctx, "e1", data); err != nil {
		t.Fatal(err)
	}
	out, err := s.CycloneDX(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	var doc cdxOutDoc
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component.Type != "container" {
		t.Fatalf("service export type = %q, want container", doc.Metadata.Component.Type)
	}
	props := metadataProperties(t, doc.Metadata.Component)
	if props["synapse:image:platform"] != "linux/arm64/v8" || props["synapse:image:digest"] != img.Digest || props["synapse:image:index_digest"] != img.IndexDigest {
		t.Fatalf("service export properties = %+v", props)
	}
}
