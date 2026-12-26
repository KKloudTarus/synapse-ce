package sca

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestImportedImageDigestIsMarkedDeclaredNotVerified(t *testing.T) {
	const (
		digestHex      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		otherHex       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		indexDigestHex = "9999999999999999999999999999999999999999999999999999999999999999"
		digest         = "sha256:" + digestHex
		indexDigest    = "sha256:" + indexDigestHex
		wantSource     = "imported SBOM (declared, not verified)"
	)

	importAndExport := func(t *testing.T, input []byte) cdxOutDoc {
		t.Helper()
		ctx := t.Context()
		s := newCycloneDXImportService(t)
		if _, err := s.ImportSBOMFile(ctx, "u", "tenant-1", "e1", "image.json", input); err != nil {
			t.Fatalf("import: %v", err)
		}
		exported, err := s.CycloneDX(ctx, "e1")
		if err != nil {
			t.Fatalf("export: %v", err)
		}
		var doc cdxOutDoc
		if err := json.Unmarshal(exported, &doc); err != nil {
			t.Fatalf("decode export: %v", err)
		}
		return doc
	}

	t.Run("digest only", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:digest","value":"` + digest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:digest", Value: digest},
			{Name: "synapse:image:digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("index digest only", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:index_digest","value":"` + indexDigest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:index_digest", Value: indexDigest},
			{Name: "synapse:image:index_digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("contradicting component hash stays separate and digest is marked declared", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","hashes":[{"alg":"SHA-256","content":"` + otherHex + `"}],"properties":[{"name":"synapse:image:digest","value":"` + digest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		wantHashes := []cdxHash{{Alg: "SHA-256", Content: otherHex}}
		if !slices.Equal(doc.Metadata.Component.Hashes, wantHashes) {
			t.Fatalf("hashes = %+v, want %+v", doc.Metadata.Component.Hashes, wantHashes)
		}
		wantProps := []cdxOutProperty{
			{Name: "synapse:image:digest", Value: digest},
			{Name: "synapse:image:digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, wantProps) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, wantProps)
		}
	})

	t.Run("matching component hash still marks imported digest as declared", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","hashes":[{"alg":"SHA-256","content":"` + digestHex + `"}],"properties":[{"name":"synapse:image:digest","value":"` + digest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		props := metadataProperties(t, doc.Metadata.Component)
		if props["synapse:image:digest"] != digest || props["synapse:image:digest:source"] != wantSource {
			t.Fatalf("properties = %+v, want digest and declared source", doc.Metadata.Component.Properties)
		}
	})

	t.Run("platform only has no digest source property", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:platform","value":"linux/arm64"},{"name":"synapse:image:index_platform","value":"linux/amd64"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:index_platform", Value: "linux/amd64"},
			{Name: "synapse:image:platform", Value: "linux/arm64"},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("client spoofed source property is ignored", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:digest","value":"` + digest + `"},{"name":"synapse:image:digest:source","value":"verified by synapse"},{"name":"synapse:image:index_digest","value":"` + indexDigest + `"},{"name":"synapse:image:index_digest:source","value":"verified"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:digest", Value: digest},
			{Name: "synapse:image:digest:source", Value: wantSource},
			{Name: "synapse:image:index_digest", Value: indexDigest},
			{Name: "synapse:image:index_digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("identified container root keeps declared source", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app","version":"1.0","purl":"pkg:oci/app@1.0","properties":[{"name":"synapse:image:digest","value":"` + digest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:digest", Value: digest},
			{Name: "synapse:image:digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("second import and export is idempotent without duplicating source", func(t *testing.T) {
		created := time.Unix(100, 0).UTC()
		img := imageAttributionFixture()
		uploaded, err := MarshalCycloneDXForImage(cdxFixtureSBOM(), img.Reference, created, img)
		if err != nil {
			t.Fatal(err)
		}
		firstParsed, err := parseCycloneDX(uploaded)
		if err != nil {
			t.Fatal(err)
		}
		firstOut, err := MarshalCycloneDX(&firstParsed.SBOM, img.Reference, created)
		if err != nil {
			t.Fatal(err)
		}
		secondParsed, err := parseCycloneDX(firstOut)
		if err != nil {
			t.Fatal(err)
		}
		secondOut, err := MarshalCycloneDX(&secondParsed.SBOM, img.Reference, created)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(firstOut, secondOut) {
			t.Fatalf("second round-trip changed export:\nfirst:\n%s\nsecond:\n%s", firstOut, secondOut)
		}
	})

	t.Run("cyclonedx 1.4 and 1.5 imports also mark declared digest", func(t *testing.T) {
		for _, spec := range []string{"1.4", "1.5"} {
			input := []byte(`{"bomFormat":"CycloneDX","specVersion":"` + spec + `","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:digest","value":"` + digest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
			doc := importAndExport(t, input)
			want := []cdxOutProperty{
				{Name: "synapse:image:digest", Value: digest},
				{Name: "synapse:image:digest:source", Value: wantSource},
			}
			if !slices.Equal(doc.Metadata.Component.Properties, want) {
				t.Fatalf("spec %s properties = %+v, want %+v", spec, doc.Metadata.Component.Properties, want)
			}
		}
	})

	t.Run("invalid digest beside valid index digest marks only index digest", func(t *testing.T) {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"reg/app:1","properties":[{"name":"synapse:image:digest","value":"not-a-digest"},{"name":"synapse:image:index_digest","value":"` + indexDigest + `"}]}},"components":[{"type":"library","name":"a","version":"1","purl":"pkg:npm/a@1"}]}`)
		doc := importAndExport(t, input)
		want := []cdxOutProperty{
			{Name: "synapse:image:index_digest", Value: indexDigest},
			{Name: "synapse:image:index_digest:source", Value: wantSource},
		}
		if !slices.Equal(doc.Metadata.Component.Properties, want) {
			t.Fatalf("properties = %+v, want %+v", doc.Metadata.Component.Properties, want)
		}
	})

	t.Run("synapse-scanned image does not mark computed digests as declared", func(t *testing.T) {
		img := imageAttributionFixture()
		out, err := MarshalCycloneDXForImage(cdxFixtureSBOM(), img.Reference, time.Unix(0, 0).UTC(), img)
		if err != nil {
			t.Fatal(err)
		}
		var doc cdxOutDoc
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		props := metadataProperties(t, doc.Metadata.Component)
		if _, has := props["synapse:image:digest:source"]; has {
			t.Fatalf("scanned image unexpectedly has synapse:image:digest:source: %+v", doc.Metadata.Component.Properties)
		}
		if _, has := props["synapse:image:index_digest:source"]; has {
			t.Fatalf("scanned image unexpectedly has synapse:image:index_digest:source: %+v", doc.Metadata.Component.Properties)
		}
	})
}
