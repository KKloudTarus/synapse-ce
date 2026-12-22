package sarifingest

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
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
	img := &sbom.ImageInfo{Reference: "registry.example/app:1", Digest: digest, IndexDigest: "sha256:" + "99"}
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
	amd64Doc, arm64Doc := export("linux/amd64", "sha256:aa"), export("linux/arm64/v8", "sha256:bb")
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
		" [linux/amd64 @ sha256:aa]":    false,
		" [linux/arm64/v8 @ sha256:bb]": false,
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
			t.Errorf("stored message %q does not name its exact platform and digest", imported.Message)
		}
		if imported.Fingerprint == "" {
			t.Fatal("stored finding lost the export's fingerprint")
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
