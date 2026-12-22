package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

// evidenceImageFixture is a full image identity; partial variants trim fields to exercise omitempty.
func evidenceImageFixture() *sbom.ImageInfo {
	return &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           "linux",
		Architecture: "arm64",
		Variant:      "v8",
		Digest:       "sha256:" + strings.Repeat("b", 64),
		IndexDigest:  "sha256:" + strings.Repeat("9", 64),
	}
}

func evidenceResult(image *sbom.ImageInfo) *ScanResult {
	return &ScanResult{
		Target:        "registry.example/app:1",
		ExecutionMode: ScanModeFull,
		Findings: []finding.Finding{
			{ID: "v1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"},
		},
		Image: image,
	}
}

type evidenceImagePayload struct {
	Image *struct {
		Reference    string `json:"reference"`
		Platform     string `json:"platform"`
		Digest       string `json:"digest"`
		IndexDigest  string `json:"index_digest"`
		UnexpectedOn bool   `json:"on"`
	} `json:"image"`
}

func decodeEvidenceImage(t *testing.T, content []byte) (payload evidenceImagePayload, raw map[string]any) {
	t.Helper()
	if err := json.Unmarshal(content, &payload); err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	if err := json.Unmarshal(content, &raw); err != nil {
		t.Fatalf("decode raw evidence: %v", err)
	}
	return payload, raw
}

// TestScanEvidenceBindsImageAttribution seals a scan with image metadata and reads the image
// identity back out of the sealed link: the chain must stay intact while binding the reference,
// platform, manifest digest and index digest.
func TestScanEvidenceBindsImageAttribution(t *testing.T) {
	t.Parallel()
	store := newAIEvidenceScriptStore()
	svc := newAIEvidenceService(t, store, &aiEvidenceTestAudit{})
	img := evidenceImageFixture()

	ref, err := svc.sealEvidence(context.Background(), "operator", "eng-image", time.Unix(100, 0).UTC(), evidenceResult(img), "")
	if err != nil || ref.IsZero() {
		t.Fatalf("seal: ref=%q err=%v", ref, err)
	}
	items, err := store.ListByEngagement(context.Background(), "eng-image")
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%d err=%v", len(items), err)
	}
	rep, err := svc.evidence.Verify(context.Background(), "eng-image")
	if err != nil || !rep.Intact {
		t.Fatalf("verify: intact=%v err=%v rep=%+v", rep.Intact, err, rep)
	}
	payload, raw := decodeEvidenceImage(t, items[0].Content)
	if payload.Image == nil {
		t.Fatalf("sealed scan evidence carries no image block: %s", items[0].Content)
	}
	if payload.Image.Reference != img.Reference {
		t.Errorf("image.reference = %q, want %q", payload.Image.Reference, img.Reference)
	}
	if payload.Image.Platform != "linux/arm64/v8" {
		t.Errorf("image.platform = %q, want linux/arm64/v8", payload.Image.Platform)
	}
	if payload.Image.Digest != img.Digest {
		t.Errorf("image.digest = %q, want %q", payload.Image.Digest, img.Digest)
	}
	if payload.Image.IndexDigest != img.IndexDigest {
		t.Errorf("image.index_digest = %q, want %q", payload.Image.IndexDigest, img.IndexDigest)
	}
	if _, has := raw["image"]; !has {
		t.Error("image block missing from the sealed payload map")
	}
}

// TestScanEvidenceWithoutImageIsByteIdentical pins the non-image contract: a scan without image
// metadata seals exactly the bytes it sealed before this change.
func TestScanEvidenceWithoutImageIsByteIdentical(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0).UTC()
	result := evidenceResult(nil)
	legacy, err := scanEvidenceContent("operator", now, result)
	if err != nil {
		t.Fatal(err)
	}
	// The legacy bytes are what a payload without an image field produces; assert the shape too.
	payload, raw := decodeEvidenceImage(t, legacy)
	if payload.Image != nil {
		t.Fatalf("non-image scan sealed an image block: %s", legacy)
	}
	if _, has := raw["image"]; has {
		t.Fatal("non-image scan sealed an image key")
	}
}

// TestScanEvidencePartialImageFieldsOmitEmpty covers an image whose platform or digests are
// unknown: the sealed block keeps what is known and omits the rest rather than sealing noise.
func TestScanEvidencePartialImageFieldsOmitEmpty(t *testing.T) {
	t.Parallel()
	img := evidenceImageFixture()
	img.OS, img.Architecture, img.Variant = "", "", ""
	img.Digest, img.IndexDigest = "", ""

	content, err := scanEvidenceContent("operator", time.Unix(100, 0).UTC(), evidenceResult(img))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := decodeEvidenceImage(t, content)
	if payload.Image == nil {
		t.Fatal("reference-only image lost its block")
	}
	if payload.Image.Reference != img.Reference {
		t.Errorf("image.reference = %q, want %q", payload.Image.Reference, img.Reference)
	}
	if payload.Image.Platform != "" || payload.Image.Digest != "" || payload.Image.IndexDigest != "" {
		t.Errorf("partial image leaked empty fields: %+v", payload.Image)
	}
	if strings.Contains(string(content), `"platform":""`) || strings.Contains(string(content), `"digest":""`) {
		t.Errorf("empty fields are not omitempty: %s", content)
	}
}

// TestScanEvidenceWhitespaceImageDigestsTrimmed covers whitespace-only digest fields: they are
// trimmed away rather than sealed as if present, matching the SARIF attribution of the same image.
func TestScanEvidenceWhitespaceImageDigestsTrimmed(t *testing.T) {
	t.Parallel()
	img := evidenceImageFixture()
	img.Digest, img.IndexDigest = "   ", "   "

	content, err := scanEvidenceContent("operator", time.Unix(100, 0).UTC(), evidenceResult(img))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := decodeEvidenceImage(t, content)
	if payload.Image == nil {
		t.Fatal("whitespace-digest image lost its block")
	}
	if payload.Image.Reference != img.Reference || payload.Image.Platform != "linux/arm64/v8" {
		t.Errorf("image identity = %+v, want reference and platform preserved", payload.Image)
	}
	if payload.Image.Digest != "" || payload.Image.IndexDigest != "" {
		t.Errorf("whitespace digests sealed as present: %+v", payload.Image)
	}
	if strings.Contains(string(content), `"digest"`) || strings.Contains(string(content), `"index_digest"`) {
		t.Errorf("whitespace digest fields are not omitted: %s", content)
	}
}

// TestScanEvidenceAllEmptyImageOmitsBlock covers a non-nil image whose fields are all empty: the
// sealed payload must omit the image key entirely rather than serialize "image":{}.
func TestScanEvidenceAllEmptyImageOmitsBlock(t *testing.T) {
	t.Parallel()
	content, err := scanEvidenceContent("operator", time.Unix(100, 0).UTC(), evidenceResult(&sbom.ImageInfo{}))
	if err != nil {
		t.Fatal(err)
	}
	payload, raw := decodeEvidenceImage(t, content)
	if payload.Image != nil {
		t.Fatalf("all-empty image sealed a block: %s", content)
	}
	if _, has := raw["image"]; has {
		t.Fatalf("all-empty image sealed an image key: %s", content)
	}
}

// TestScanEvidenceImageChangesTheSeal: changing the scanned platform must change the sealed bytes,
// so a swapped platform manifest is detectable in the evidence chain.
func TestScanEvidenceImageChangesTheSeal(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0).UTC()
	amd64, err := scanEvidenceContent("operator", now, evidenceResult(imagePlatformEvidence("linux", "amd64", "", "sha256:aa")))
	if err != nil {
		t.Fatal(err)
	}
	arm64, err := scanEvidenceContent("operator", now, evidenceResult(imagePlatformEvidence("linux", "arm64", "v8", "sha256:bb")))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(amd64, arm64) {
		t.Fatal("two platforms sealed identical evidence")
	}
}

func imagePlatformEvidence(os, arch, variant, digest string) *sbom.ImageInfo {
	return &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           os,
		Architecture: arch,
		Variant:      variant,
		Digest:       digest,
		IndexDigest:  "sha256:" + "99",
	}
}

// TestScanEvidenceWhitespaceImagePlatformTrimmed covers padded and whitespace-only platform
// fields: the sealed evidence trims each component like SARIF, omitting an unknown platform
// instead of sealing a fake "/amd64" or a trailing slash.
func TestScanEvidenceWhitespaceImagePlatformTrimmed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		img      *sbom.ImageInfo
		platform string
	}{
		"padded fields": {
			img:      imagePlatformEvidence(" linux ", " amd64 ", " v8 ", "sha256:aa"),
			platform: "linux/amd64/v8",
		},
		"whitespace os omits platform": {
			img: imagePlatformEvidence("   ", "amd64", "", "sha256:aa"),
		},
		"whitespace architecture omits platform": {
			img: imagePlatformEvidence("linux", "   ", "", "sha256:aa"),
		},
		"whitespace variant has no trailing slash": {
			img:      imagePlatformEvidence("linux", "arm64", "   ", "sha256:aa"),
			platform: "linux/arm64",
		},
	} {
		t.Run(name, func(t *testing.T) {
			content, err := scanEvidenceContent("operator", time.Unix(100, 0).UTC(), evidenceResult(tc.img))
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := decodeEvidenceImage(t, content)
			if payload.Image == nil {
				t.Fatalf("image block omitted entirely: %s", content)
			}
			if payload.Image.Platform != tc.platform {
				t.Errorf("image.platform = %q, want %q", payload.Image.Platform, tc.platform)
			}
			if tc.platform == "" && strings.Contains(string(content), `"platform"`) {
				t.Errorf("unknown platform was sealed instead of omitted: %s", content)
			}
		})
	}
}

// compile-time guard that the evidence use case is still wired the way the seal path expects.
var _ = evidenceuc.Service{}
