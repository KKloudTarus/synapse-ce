package sarifingest

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedfinding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
)

// sarifIngestFinding is one SCA advisory; an image scan reports it on every platform of the image.
func sarifIngestFindings() []finding.Finding {
	return []finding.Finding{
		{ID: "v1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"},
	}
}

func sarifIngestImage(platform, digest string) *sbom.ImageInfo {
	parts := strings.Split(platform, "/")
	img := &sbom.ImageInfo{Reference: "registry.example/app:1", Digest: digest, IndexDigest: "sha256:" + strings.Repeat("9", 64)}
	if len(parts) > 0 {
		img.OS = parts[0]
	}
	if len(parts) > 1 {
		img.Architecture = parts[1]
	}
	if len(parts) > 2 {
		img.Variant = parts[2]
	}
	return img
}

// TestSARIFIngestKeepsImagePlatformsDistinct ingests the linux/amd64 and linux/arm64/v8 SARIF of
// the same finding into one engagement. The per-platform attribution must keep both (neither
// deduplicates the other, and each carries its own cross-import identity), and re-ingesting one of
// the two documents again must deduplicate by document digest as before.
func TestSARIFIngestKeepsImagePlatformsDistinct(t *testing.T) {
	t.Parallel()
	export := func(platform, digest string) string {
		doc, err := exportuc.MarshalSARIF(sarifIngestFindings(), "v9", exportuc.SARIFOptions{
			Image: sarifIngestImage(platform, digest),
		})
		if err != nil {
			t.Fatalf("export %s: %v", platform, err)
		}
		return string(doc)
	}
	amd64Doc, arm64Doc := export("linux/amd64", "sha256:"+strings.Repeat("a", 64)), export("linux/arm64/v8", "sha256:"+strings.Repeat("b", 64))
	if amd64Doc == arm64Doc {
		t.Fatal("the two platform documents are byte-identical")
	}

	svc, store, _ := newService(t)
	for _, tc := range []struct {
		platform string
		doc      string
	}{{"linux/amd64", amd64Doc}, {"linux/arm64/v8", arm64Doc}} {
		result, err := ingest(t, svc, tc.doc)
		if err != nil || result.Accepted != 1 || result.Deduped != 0 {
			t.Fatalf("ingest %s: result=%+v err=%v", tc.platform, result, err)
		}
	}

	stored, err := store.ListByEngagement(context.Background(), "t1", "eng1")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored %d findings, want the two platforms", len(stored))
	}
	seen := map[string]string{}
	wantSuffixes := map[string]bool{
		" [linux/amd64]":    false,
		" [linux/arm64/v8]": false,
	}
	for _, imported := range stored {
		matched := false
		for suffix := range wantSuffixes {
			if strings.Contains(imported.Message, suffix) {
				if matched {
					t.Errorf("stored message %q carries more than one platform suffix", imported.Message)
				}
				if wantSuffixes[suffix] {
					t.Errorf("stored message %q repeats suffix %q", imported.Message, suffix)
				}
				wantSuffixes[suffix] = true
				matched = true
			}
		}
		if !matched {
			t.Errorf("stored message %q does not name its exact platform", imported.Message)
		}
		if imported.Fingerprint == "" {
			t.Fatal("stored finding lost the export's fingerprint")
		}
		want := sbom.DeclaredImage{Platform: "linux/amd64", Digest: "sha256:" + strings.Repeat("a", 64), IndexDigest: "sha256:" + strings.Repeat("9", 64)}
		if strings.Contains(imported.Message, "arm64") {
			want.Platform, want.Digest = "linux/arm64/v8", "sha256:"+strings.Repeat("b", 64)
		}
		if imported.Image != want {
			t.Errorf("stored image = %+v, want %+v", imported.Image, want)
		}
		identity := imported.BindingExternalIdentity()
		if !strings.HasPrefix(identity, "fingerprint:") {
			t.Fatalf("identity %q is not the fingerprint", identity)
		}
		if other, dup := seen[identity]; dup {
			t.Errorf("%s and %s share the cross-import identity %q", other, imported.Message, identity)
		}
		seen[identity] = imported.Message
	}
	for suffix, found := range wantSuffixes {
		if !found {
			t.Errorf("no stored message carries suffix %q", suffix)
		}
	}

	// Re-ingesting the SAME arm64 document deduplicates by document digest, as before.
	replay, err := ingest(t, svc, arm64Doc)
	if err != nil || replay.Deduped != 1 || replay.Accepted != 0 {
		t.Fatalf("re-ingest of the same document: result=%+v err=%v", replay, err)
	}
	storedAgain, err := store.ListByEngagement(context.Background(), "t1", "eng1")
	if err != nil {
		t.Fatal(err)
	}
	if len(storedAgain) != 2 {
		t.Fatalf("re-ingest duplicated rows: %d stored", len(storedAgain))
	}
}

func TestSARIFIngestCountsTheResultsWithAnInvalidImage(t *testing.T) {
	svc, _, _ := newService(t)
	invalid := func(rule string) string {
		return `{"ruleId":"` + rule + `","level":"error","message":{"text":"m"},"properties":{"synapse.imageDigest":"x","synapse.imagePlatform":7}}`
	}
	result, err := ingest(t, svc, docWith(invalid("r1")+","+invalid("r2")))
	if err != nil || result.Accepted != 2 {
		t.Fatalf("ingest = %+v, %v", result, err)
	}
	if !slices.ContainsFunc(result.Coverage, func(issue importedfinding.CoverageIssue) bool {
		return strings.HasPrefix(issue.Detail, "2 results named")
	}) {
		t.Errorf("coverage = %+v, want two results", result.Coverage)
	}
}

// The properties come from an untrusted document, so an invalid one is left out and the caller is told.
func TestSARIFIngestStoresOnlyAValidImage(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		properties string
		want       sbom.DeclaredImage
		disclosed  bool
	}{
		"none":            {`{}`, sbom.DeclaredImage{}, false},
		"null":            {`{"synapse.imageDigest":null}`, sbom.DeclaredImage{}, false},
		"image and index": {`{"synapse.imagePlatform":"linux/amd64","synapse.imageIndexPlatform":"linux/arm64","synapse.imageDigest":"` + digest + `"}`, sbom.DeclaredImage{Platform: "linux/amd64", IndexPlatform: "linux/arm64", Digest: digest}, false},
		"one is invalid":  {`{"synapse.imagePlatform":"linux/<script>","synapse.imageDigest":"` + digest + `"}`, sbom.DeclaredImage{Digest: digest}, true},
		"not text":        {`{"synapse.imagePlatform":"linux/amd64","synapse.imageDigest":[[1]]}`, sbom.DeclaredImage{Platform: "linux/amd64"}, true},
	} {
		svc, store, _ := newService(t)
		result, err := ingest(t, svc, docWith(`{"ruleId":"r1","level":"error","message":{"text":"m"},"properties":`+tc.properties+`}`))
		if err != nil || result.Accepted != 1 {
			t.Fatalf("%s: ingest = %+v, %v", name, result, err)
		}
		stored, err := store.ListByEngagement(context.Background(), "t1", "eng1")
		if err != nil || len(stored) != 1 || stored[0].Image != tc.want {
			t.Errorf("%s: stored %+v, %v; want image %+v", name, stored, err, tc.want)
		}
		disclosed := false
		for _, issue := range result.Coverage {
			disclosed = disclosed || strings.Contains(issue.Detail, "invalid digest or platform")
		}
		if disclosed != tc.disclosed {
			t.Errorf("%s: coverage = %+v, want the invalid value disclosed: %v", name, result.Coverage, tc.disclosed)
		}
	}
}
