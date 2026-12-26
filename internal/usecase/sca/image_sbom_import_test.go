package sca

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// An image SBOM names its platform, manifest digest and index digest on the root component. The import must
// keep them, so the engagement export names the same image as the uploaded file.
func TestImportedImageSBOMKeepsItsImage(t *testing.T) {
	ctx := t.Context()
	s := newCycloneDXImportService(t)
	img := imageAttributionFixture()
	img.IndexPlatform = "linux/amd64"
	uploaded, err := MarshalCycloneDXForImage(cdxFixtureSBOM(), img.Reference, time.Unix(0, 0).UTC(), img)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportSBOMFile(ctx, "u", "tenant-1", "e1", "image.json", uploaded); err != nil {
		t.Fatal(err)
	}
	exported, err := s.CycloneDX(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	var want, got cdxOutDoc
	if err := json.Unmarshal(uploaded, &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(exported, &got); err != nil {
		t.Fatal(err)
	}
	wantUploaded := []cdxOutProperty{
		{Name: cdxImageDigestProperty, Value: img.Digest},
		{Name: cdxImageIndexDigestProperty, Value: img.IndexDigest},
		{Name: cdxImageIndexPlatformProperty, Value: img.IndexPlatform},
		{Name: cdxImagePlatformProperty, Value: img.PlatformString()},
	}
	wantExported := []cdxOutProperty{
		{Name: cdxImageDigestProperty, Value: img.Digest},
		{Name: "synapse:image:digest:source", Value: "imported SBOM (declared, not verified)"},
		{Name: cdxImageIndexDigestProperty, Value: img.IndexDigest},
		{Name: "synapse:image:index_digest:source", Value: "imported SBOM (declared, not verified)"},
		{Name: cdxImageIndexPlatformProperty, Value: img.IndexPlatform},
		{Name: cdxImagePlatformProperty, Value: img.PlatformString()},
	}
	if !slices.Equal(want.Metadata.Component.Properties, wantUploaded) {
		t.Fatalf("uploaded properties = %+v, want %+v", want.Metadata.Component.Properties, wantUploaded)
	}
	if !slices.Equal(got.Metadata.Component.Properties, wantExported) {
		t.Fatalf("exported properties = %+v, want %+v", got.Metadata.Component.Properties, wantExported)
	}
	// A scan of the imported SBOM parses the stored document again.
	_, doc, ok, err := s.loadImportedSBOM(ctx, "e1", ScanOptions{})
	if err != nil || !ok || doc.DeclaredSubject == nil || doc.DeclaredSubject.DeclaredImage == nil || doc.DeclaredSubject.DeclaredImage.Digest != img.Digest {
		t.Fatalf("stored SBOM lost the image: ok=%v err=%v doc=%+v", ok, err, doc)
	}
}

// The properties come from the client. Anything but a digest is ignored, does not hide a valid property, and
// does not fail the import.
func TestImportedImagePropertiesAreValidated(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for name, tc := range map[string]struct{ properties, want string }{
		"other property": {`[{"name":"team","value":"x"}]`, ""},
		"first value":    {`[{"name":"synapse:image:digest","value":"b"},{"name":"synapse:image:digest","value":"` + digest + `"},{"name":"synapse:image:digest","value":"sha256:` + strings.Repeat("c", 64) + `"}]`, digest},
		"oversized":      {`[{"name":"synapse:image:digest","value":"` + strings.Repeat("a", 257) + `"}]`, ""},
		"other type":     {`[{"name":"synapse:image:digest","value":1}]`, ""},
		"odd entries":    {`[null,7,"x",{"name":1},{"name":"team","value":2},{"name":"synapse:image:digest","value":"` + digest + `"}]`, digest},
		"control char":   {`[{"name":"synapse:image:digest","value":"` + digest + `\n"}]`, ""},
		"credentials":    {`[{"name":"synapse:image:digest","value":"https://user:pass@registry.example"}]`, ""},
		"not a list":     {`{"name":"synapse:image:digest"}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, err := parseCycloneDX([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"app","properties":` +
				tc.properties + `}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if img := parsed.DeclaredSubject.DeclaredImage; img != nil {
				got = img.Digest
			}
			if got != tc.want {
				t.Fatalf("digest = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestImportedImagePlatformIsValidated(t *testing.T) {
	for value, want := range map[string]string{
		"linux/arm64": "linux/arm64", "linux/arm/v7": "linux/arm/v7", "linux/x86_64": "linux/x86_64",
		"linux": "", "a/b/c/d": "", "linux/arm64\n": "", "https://user:pass@registry.example": "",
	} {
		raw, err := json.Marshal([]cdxOutProperty{{Name: cdxImagePlatformProperty, Value: value}})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if img := cdxDeclaredImage(raw); img != nil {
			got = img.Platform
		}
		if got != want {
			t.Errorf("platform %q was read as %q, want %q", value, got, want)
		}
	}
}
