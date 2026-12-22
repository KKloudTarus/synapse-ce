package export

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// imagePlatformFindings is one SCA advisory, the finding an image scan reports identically on
// every platform of a multi-arch image. The platform alone tells the two exports apart.
func imagePlatformFindings() []finding.Finding {
	return []finding.Finding{
		{ID: "v1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"},
	}
}

const imagePlatformIndexDigest = "sha256:" + "99"

func imagePlatformFixture(os, arch, variant, digest string) *sbom.ImageInfo {
	return &sbom.ImageInfo{
		Reference:    "registry.example/app:1",
		OS:           os,
		Architecture: arch,
		Variant:      variant,
		Digest:       digest,
		IndexDigest:  imagePlatformIndexDigest,
	}
}

func fingerprintOf(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sarifFingerprint(result SARIFResult) string {
	return result.PartialFingerprints[sarifFingerprintKey]
}

// TestSARIFImageAttributionNamesPlatformAndDigest exports the same finding for linux/amd64 and
// linux/arm64/v8 of one multi-arch image (both sharing the index digest). Every export must name
// its platform, manifest digest and index digest on the run and on the result, must suffix the
// message deterministically, must give the two platforms different fingerprints, and must not
// mutate the caller's RunProperties map.
func TestSARIFImageAttributionNamesPlatformAndDigest(t *testing.T) {
	t.Parallel()
	amd64 := imagePlatformFixture("linux", "amd64", "", "sha256:aa")
	arm64 := imagePlatformFixture("linux", "arm64", "v8", "sha256:bb")

	fingerprint := func(img *sbom.ImageInfo) (run SARIFRun, result SARIFResult, props map[string]any) {
		t.Helper()
		runProps := map[string]any{"preExisting": "value"}
		snapshot := map[string]any{}
		for k, v := range runProps {
			snapshot[k] = v
		}
		log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{RunProperties: runProps, Image: img})
		if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 {
			t.Fatalf("unexpected shape: %+v", log.Runs)
		}
		run, result = log.Runs[0], log.Runs[0].Results[0]
		for k, v := range runProps {
			if snapshot[k] != v {
				t.Errorf("caller RunProperties[%q] mutated to %v", k, v)
			}
		}
		if len(runProps) != len(snapshot) {
			t.Errorf("caller RunProperties grew from %d to %d keys", len(snapshot), len(runProps))
		}
		return run, result, runProps
	}

	runAMD, resAMD, _ := fingerprint(amd64)
	runARM, resARM, _ := fingerprint(arm64)

	// Run-level and result-level attribution properties, per platform.
	for name, tc := range map[string]struct {
		run, result SARIFRun
		resultRes   SARIFResult
		platform    string
		digest      string
	}{
		"amd64": {run: runAMD, resultRes: resAMD, platform: "linux/amd64", digest: amd64.Digest},
		"arm64": {run: runARM, resultRes: resARM, platform: "linux/arm64/v8", digest: arm64.Digest},
	} {
		for _, props := range []map[string]any{tc.run.Properties, tc.resultRes.Properties} {
			if got := props["synapse.imagePlatform"]; got != tc.platform {
				t.Errorf("%s: synapse.imagePlatform = %v, want %q", name, got, tc.platform)
			}
			if got := props["synapse.imageDigest"]; got != tc.digest {
				t.Errorf("%s: synapse.imageDigest = %v, want %q", name, got, tc.digest)
			}
			if got := props["synapse.imageIndexDigest"]; got != imagePlatformIndexDigest {
				t.Errorf("%s: synapse.imageIndexDigest = %v, want %q", name, got, imagePlatformIndexDigest)
			}
		}
		if bytes.Contains([]byte(tc.resultRes.Message.Text), []byte(tc.digest)) {
			t.Errorf("%s: message %q names the build-specific digest", name, tc.resultRes.Message.Text)
		}
		wantSuffix := " [" + tc.platform + "]"
		if !bytes.HasSuffix([]byte(tc.resultRes.Message.Text), []byte(wantSuffix)) {
			t.Errorf("%s: message %q does not end with %q", name, tc.resultRes.Message.Text, wantSuffix)
		}
	}

	// The two platforms must not share the identity a consumer deduplicates on, and the value must
	// be deterministic across exports.
	if sarifFingerprint(resAMD) == sarifFingerprint(resARM) {
		t.Errorf("amd64 and arm64 share fingerprint %q", sarifFingerprint(resAMD))
	}
	repeat := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: arm64}).Runs[0].Results[0]
	if sarifFingerprint(repeat) != sarifFingerprint(resARM) {
		t.Errorf("repeat export fingerprint %q, want %q", sarifFingerprint(repeat), sarifFingerprint(resARM))
	}
	// The fingerprint is the scoped hash of the finding's own identity, not an arbitrary value.
	if want := fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1\x00platform:linux/amd64"); sarifFingerprint(resAMD) != want {
		t.Errorf("amd64 fingerprint = %q, want %q", sarifFingerprint(resAMD), want)
	}
}

// TestSARIFImageNilKeepsLegacyBytes pins the non-image contract: without an Image the export is
// byte-identical to the zero-options form and every fingerprint is the plain hash of the dedup key.
func TestSARIFImageNilKeepsLegacyBytes(t *testing.T) {
	t.Parallel()
	legacy, err := MarshalSARIF(imagePlatformFindings(), "v9", SARIFOptions{})
	if err != nil {
		t.Fatal(err)
	}
	withNil, err := MarshalSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: nil})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(legacy, withNil) {
		t.Fatalf("nil image changed the export:\nlegacy: %s\nnil:    %s", legacy, withNil)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Fingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(legacy, &doc); err != nil {
		t.Fatal(err)
	}
	result := doc.Runs[0].Results[0]
	if got := result.Fingerprints[sarifFingerprintKey]; got != fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1") {
		t.Errorf("legacy fingerprint = %q, want sha256(dedup key)", got)
	}
	if bytes.Contains([]byte(result.Message.Text), []byte(" [")) {
		t.Errorf("legacy message %q carries an attribution suffix", result.Message.Text)
	}
}

// TestSARIFImageEmptyDigestScopesByPlatform covers the platform-only edge: an image whose manifest
// digest is unknown still scopes the fingerprint by its platform, omits the digest property, and
// names the platform in the properties and the message.
func TestSARIFImageEmptyDigestScopesByPlatform(t *testing.T) {
	t.Parallel()
	log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: imagePlatformFixture("linux", "amd64", "", "")})
	run, result := log.Runs[0], log.Runs[0].Results[0]
	for name, props := range map[string]map[string]any{"run": run.Properties, "result": result.Properties} {
		if _, has := props["synapse.imageDigest"]; has {
			t.Errorf("%s carries synapse.imageDigest without a digest", name)
		}
		if got := props["synapse.imagePlatform"]; got != "linux/amd64" {
			t.Errorf("%s: synapse.imagePlatform = %v, want linux/amd64", name, got)
		}
	}
	if got := sarifFingerprint(result); got != fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1\x00platform:linux/amd64") {
		t.Errorf("empty-digest fingerprint = %q, want the platform-scoped hash", got)
	}
	if want := " [linux/amd64]"; !bytes.HasSuffix([]byte(result.Message.Text), []byte(want)) {
		t.Errorf("message %q does not end with %q", result.Message.Text, want)
	}
}

// TestSARIFImageWhitespaceDigestKeepsLegacyFingerprint covers whitespace-only manifest and index
// digests: they trim to empty, so the fingerprint stays the bare legacy key, both digest properties
// are omitted, and the message carries only the clean platform suffix.
func TestSARIFImageWhitespaceDigestKeepsLegacyFingerprint(t *testing.T) {
	t.Parallel()
	img := imagePlatformFixture("linux", "amd64", "", "   ")
	img.IndexDigest = "   "
	log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: img})
	run, result := log.Runs[0], log.Runs[0].Results[0]
	for name, props := range map[string]map[string]any{"run": run.Properties, "result": result.Properties} {
		if _, has := props["synapse.imageDigest"]; has {
			t.Errorf("%s carries synapse.imageDigest for a whitespace digest", name)
		}
		if _, has := props["synapse.imageIndexDigest"]; has {
			t.Errorf("%s carries synapse.imageIndexDigest for a whitespace digest", name)
		}
		if got := props["synapse.imagePlatform"]; got != "linux/amd64" {
			t.Errorf("%s: synapse.imagePlatform = %v, want linux/amd64", name, got)
		}
	}
	if got := sarifFingerprint(result); got != fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1\x00platform:linux/amd64") {
		t.Errorf("whitespace-digest fingerprint = %q, want the platform-scoped hash", got)
	}
	if want := "CVE-2026-0001 in openssl@3.0.1 [linux/amd64]"; result.Message.Text != want {
		t.Errorf("message = %q, want %q", result.Message.Text, want)
	}
	if got := fingerprintPreimage("vuln:CVE-2026-0001:openssl:3.0.1", "   "); got != "vuln:CVE-2026-0001:openssl:3.0.1" {
		t.Errorf("direct fingerprintPreimage with whitespace platform = %q, want bare key", got)
	}
}

// TestSARIFImageDigestOnlyOmitsPlatform covers a digest whose platform is unknown: no platform
// property, no message suffix, and the legacy fingerprint (nothing to tell platforms apart by).
func TestSARIFImageDigestOnlyOmitsPlatform(t *testing.T) {
	t.Parallel()
	log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: imagePlatformFixture("", "", "", "sha256:bb")})
	run, result := log.Runs[0], log.Runs[0].Results[0]
	for name, props := range map[string]map[string]any{"run": run.Properties, "result": result.Properties} {
		if _, has := props["synapse.imagePlatform"]; has {
			t.Errorf("%s carries synapse.imagePlatform without OS/architecture", name)
		}
	}
	if want := "CVE-2026-0001 in openssl@3.0.1"; result.Message.Text != want {
		t.Errorf("message = %q, want %q", result.Message.Text, want)
	}
	if want := fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1"); sarifFingerprint(result) != want {
		t.Errorf("digest-only fingerprint = %q, want %q", sarifFingerprint(result), want)
	}
}

// TestSARIFImageEmptyIndexDigestOmitted covers an image whose reference resolved to a
// single-platform manifest: no index-digest property, everything else attributed.
func TestSARIFImageEmptyIndexDigestOmitted(t *testing.T) {
	t.Parallel()
	img := imagePlatformFixture("linux", "amd64", "", "sha256:aa")
	img.IndexDigest = ""
	log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: img})
	run, result := log.Runs[0], log.Runs[0].Results[0]
	for name, props := range map[string]map[string]any{"run": run.Properties, "result": result.Properties} {
		if _, has := props["synapse.imageIndexDigest"]; has {
			t.Errorf("%s carries synapse.imageIndexDigest without an index digest", name)
		}
		if got := props["synapse.imagePlatform"]; got != "linux/amd64" || props["synapse.imageDigest"] != img.Digest {
			t.Errorf("%s: platform/digest properties = %v/%v", name, got, props["synapse.imageDigest"])
		}
	}
	if want := fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1\x00platform:linux/amd64"); sarifFingerprint(result) != want {
		t.Errorf("fingerprint = %q, want %q", sarifFingerprint(result), want)
	}
}

// TestSARIFImageWhitespacePlatformTrimmed covers padded, whitespace-only and variant-only
// platform metadata: each field trims before emptiness is checked, so a fake platform is never
// reported and a padded platform matches the trimmed sealed-evidence form.
func TestSARIFImageWhitespacePlatformTrimmed(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		img      *sbom.ImageInfo
		platform string
		suffix   string
	}{
		"padded fields": {
			img:      imagePlatformFixture(" linux ", " amd64 ", " v8 ", "sha256:aa"),
			platform: "linux/amd64/v8",
			suffix:   " [linux/amd64/v8]",
		},
		"whitespace os omits platform": {
			img: imagePlatformFixture("   ", "amd64", "", "sha256:aa"),
		},
		"whitespace architecture omits platform": {
			img: imagePlatformFixture("linux", "   ", "", "sha256:aa"),
		},
		"whitespace variant has no trailing slash": {
			img:      imagePlatformFixture("linux", "arm64", "   ", "sha256:aa"),
			platform: "linux/arm64",
			suffix:   " [linux/arm64]",
		},
	} {
		t.Run(name, func(t *testing.T) {
			log := buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: tc.img})
			run, result := log.Runs[0], log.Runs[0].Results[0]
			for where, props := range map[string]map[string]any{"run": run.Properties, "result": result.Properties} {
				got, has := props["synapse.imagePlatform"]
				if tc.platform == "" {
					if has {
						t.Errorf("%s carries synapse.imagePlatform = %v, want omitted", where, got)
					}
				} else if got != tc.platform {
					t.Errorf("%s: synapse.imagePlatform = %v, want %q", where, got, tc.platform)
				}
			}
			if want := "CVE-2026-0001 in openssl@3.0.1" + tc.suffix; result.Message.Text != want {
				t.Errorf("message = %q, want %q", result.Message.Text, want)
			}
		})
	}
}

// TestSARIFImageAllEmptyAttributionOmitted covers a non-nil ImageInfo whose attribution fields
// are all empty: the run properties key disappears from the JSON rather than serializing {},
// result properties gain no synapse.image* key, the message has no suffix and the fingerprint
// stays the bare legacy dedup-key hash.
func TestSARIFImageAllEmptyAttributionOmitted(t *testing.T) {
	t.Parallel()
	img := &sbom.ImageInfo{Reference: "registry.example/app:1"}
	data, err := MarshalSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: img})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"properties":{}`)) {
		t.Errorf("export serializes an empty properties object: %s", data)
	}
	var doc struct {
		Runs []struct {
			Properties *map[string]any `json:"properties"`
			Results    []struct {
				Properties map[string]any `json:"properties"`
				Message    struct {
					Text string `json:"text"`
				} `json:"message"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("unexpected shape: %s", data)
	}
	run := doc.Runs[0]
	if run.Properties != nil {
		t.Errorf("run properties = %v, want the key omitted", *run.Properties)
	}
	result := run.Results[0]
	for key := range result.Properties {
		if strings.HasPrefix(key, "synapse.image") {
			t.Errorf("result properties carry %q for an all-empty image", key)
		}
	}
	if want := "CVE-2026-0001 in openssl@3.0.1"; result.Message.Text != want {
		t.Errorf("message = %q, want %q (no attribution suffix)", result.Message.Text, want)
	}
	if got, want := result.PartialFingerprints[sarifFingerprintKey], fingerprintOf("vuln:CVE-2026-0001:openssl:3.0.1"); got != want {
		t.Errorf("fingerprint = %q, want sha256(dedup key) %q", got, want)
	}
}

// TestSARIFImageFingerprintSurvivesRebuild pins the #2452 review: two builds of the same tag have
// different manifest digests on the same platform, and must give the same fingerprint and message,
// so approvals and code-scanning state follow the finding across builds. Two platforms still differ.
func TestSARIFImageFingerprintSurvivesRebuild(t *testing.T) {
	t.Parallel()
	export := func(img *sbom.ImageInfo) SARIFResult {
		return buildSARIF(imagePlatformFindings(), "v9", SARIFOptions{Image: img}).Runs[0].Results[0]
	}
	first := export(imagePlatformFixture("linux", "amd64", "", "sha256:aa"))
	rebuilt := export(imagePlatformFixture("linux", "amd64", "", "sha256:cc"))
	other := export(imagePlatformFixture("linux", "arm64", "", "sha256:aa"))
	if sarifFingerprint(first) != sarifFingerprint(rebuilt) {
		t.Errorf("rebuild changed the fingerprint: %q -> %q", sarifFingerprint(first), sarifFingerprint(rebuilt))
	}
	if first.Message.Text != rebuilt.Message.Text {
		t.Errorf("rebuild changed the message: %q -> %q", first.Message.Text, rebuilt.Message.Text)
	}
	if sarifFingerprint(first) == sarifFingerprint(other) {
		t.Errorf("amd64 and arm64 share fingerprint %q", sarifFingerprint(first))
	}
}

// The platform text comes from the image, so text that is no platform name must not reach a result or its
// fingerprint.
func TestSARIFImagePlatformRejectsHostileText(t *testing.T) {
	findings := []finding.Finding{{ID: "v1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"}}
	plain, err := json.Marshal(buildSARIF(findings, "1", SARIFOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	for name, img := range map[string]sbom.ImageInfo{
		"very long variant": {OS: "linux", Architecture: "arm64", Variant: strings.Repeat("v", 1<<20)},
		"control character": {OS: "linux", Architecture: "arm64", Variant: "v8\x1b[2J"},
		"NUL":               {OS: "linux", Architecture: "arm64\x00platform:x"},
		"line break":        {OS: "linux", Architecture: "arm64\n" + "x"},
		"bracket":           {OS: "linux", Architecture: "arm64] [amd64"},
		"extra part":        {OS: "linux", Architecture: "arm64/v8", Variant: "x"},
	} {
		got, err := json.Marshal(buildSARIF(findings, "1", SARIFOptions{Image: &img}))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(plain) {
			t.Errorf("%s: SARIF differs from the one of an image without a known platform", name)
		}
	}
	for _, img := range []sbom.ImageInfo{{OS: "linux", Architecture: "amd64"}, {OS: "linux", Architecture: "arm64", Variant: "v8"}, {OS: "windows", Architecture: "amd64"}} {
		if got := sarifImagePlatform(&img); got != img.PlatformString() {
			t.Errorf("platform %q became %q", img.PlatformString(), got)
		}
	}
}
