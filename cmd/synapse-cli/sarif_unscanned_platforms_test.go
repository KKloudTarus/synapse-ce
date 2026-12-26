package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestSARIFNotificationsDiscloseUnscannedImagePlatforms(t *testing.T) {
	const indexDigest = "sha256:9999999999999999999999999999999999999999999999999999999999999999"
	const nestedLabel = "linux/arm/v7 (nested image index sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa not followed)"

	for name, tc := range map[string]struct {
		img        *sbom.ImageInfo
		wantCount  int
		wantSubstr []string
		forbid     []string
	}{
		"non-image scan": {
			img:       nil,
			wantCount: 0,
		},
		"single-platform image": {
			img:       &sbom.ImageInfo{OS: "linux", Architecture: "amd64", Digest: "sha256:1111"},
			wantCount: 0,
		},
		"index with no unscanned platforms": {
			img:       &sbom.ImageInfo{OS: "linux", Architecture: "amd64", IndexDigest: indexDigest},
			wantCount: 0,
		},
		"blank unscanned entries ignored": {
			img:       &sbom.ImageInfo{OS: "linux", Architecture: "amd64", IndexDigest: indexDigest, UnscannedPlatforms: []string{"", "   "}},
			wantCount: 0,
		},
		"mixed blank and padded unscanned entries trimmed": {
			img: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "amd64",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"", " linux/arm64 ", "   ", "linux/arm/v7"},
			},
			wantCount:  1,
			wantSubstr: []string{indexDigest, "linux/arm64, linux/arm/v7", "linux/amd64"},
			forbid:     []string{", ,", ": ,"},
		},
		"index with other platforms": {
			img: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "amd64",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"linux/arm64", "linux/arm/v7"},
			},
			wantCount:  1,
			wantSubstr: []string{indexDigest, "linux/arm64, linux/arm/v7", "linux/amd64"},
		},
		"index with nested index and overflow summary": {
			img: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "arm64",
				Variant:            "v8",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"linux/amd64", nestedLabel, "+2 more"},
			},
			wantCount:  1,
			wantSubstr: []string{indexDigest, "linux/amd64", nestedLabel, "+2 more", "linux/arm64/v8"},
		},
		"unscanned platforms without index digest": {
			img: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "amd64",
				UnscannedPlatforms: []string{"linux/arm64"},
			},
			wantCount:  1,
			wantSubstr: []string{"image index has platforms", "linux/arm64", "linux/amd64"},
		},
		"partial image config omits broken scanned platform": {
			img: &sbom.ImageInfo{
				Architecture:       "amd64",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"linux/arm64"},
			},
			wantCount:  1,
			wantSubstr: []string{indexDigest, "linux/arm64"},
			forbid:     []string{"/amd64", "only  was"},
		},
		"hostile image config platform is not copied into notification": {
			img: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "amd64\x1b[2J",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"linux/arm64"},
			},
			wantCount:  1,
			wantSubstr: []string{indexDigest, "linux/arm64"},
			forbid:     []string{"\x1b[2J"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := &scauc.ScanResult{
				EngineOutcomes: []scanrun.EngineOutcome{completed("sca")},
				SourceWarnings: []string{"private runner path"},
				Image:          tc.img,
			}
			got := sarifNotifications(res, resultFilters{})
			if len(got) != tc.wantCount {
				t.Fatalf("notifications = %+v (len %d), want len %d", got, len(got), tc.wantCount)
			}
			if tc.wantCount == 0 {
				raw, err := exportuc.MarshalSARIF(nil, "v1", scanSARIFOptions(res, exportuc.SARIFOptions{
					Notifications: got,
				}))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), `"invocations"`) {
					t.Fatalf("expected no invocations when nothing is unscanned, got: %s", raw)
				}
				return
			}
			if got[0].Level != "warning" {
				t.Errorf("level = %q, want warning", got[0].Level)
			}
			text := got[0].Message.Text
			if !strings.Contains(text, "not scanned") || strings.Contains(text, "private runner path") {
				t.Fatalf("expected only the image coverage gap, got %q", text)
			}
			for _, want := range tc.wantSubstr {
				if !strings.Contains(text, want) {
					t.Errorf("notification %q does not contain %q", text, want)
				}
			}
			for _, bad := range tc.forbid {
				if strings.Contains(text, bad) {
					t.Errorf("notification %q unexpectedly contains %q", text, bad)
				}
			}

			// Verify the marshaled SARIF log carries invocations[0].toolExecutionNotifications.
			raw, err := exportuc.MarshalSARIF(nil, "v1", scanSARIFOptions(res, exportuc.SARIFOptions{
				Notifications: got,
			}))
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Runs []struct {
					Invocations []exportuc.SARIFInvocation `json:"invocations"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Runs) != 1 || len(doc.Runs[0].Invocations) != 1 || len(doc.Runs[0].Invocations[0].ToolExecutionNotifications) != 1 {
				t.Fatalf("sarif invocations = %+v, want 1 notification", doc.Runs[0].Invocations)
			}
			emitted := doc.Runs[0].Invocations[0].ToolExecutionNotifications[0]
			if !doc.Runs[0].Invocations[0].ExecutionSuccessful || emitted.Level != "warning" || emitted.Message.Text != text {
				t.Errorf("emitted notification = %+v, want warning %q", emitted, text)
			}
		})
	}

	// Unscanned platforms coexist with findings and other notifications without overwriting them.
	t.Run("coexists with findings and filter notifications", func(t *testing.T) {
		res := &scauc.ScanResult{
			EngineOutcomes: []scanrun.EngineOutcome{completed("sca")},
			Findings: []finding.Finding{
				{ID: "f1", Title: "CVE-2026-0001 in openssl@3.0.1", Severity: shared.SeverityHigh, Status: finding.StatusOpen, DedupKey: "vuln:CVE-2026-0001:openssl:3.0.1"},
			},
			Image: &sbom.ImageInfo{
				OS:                 "linux",
				Architecture:       "amd64",
				Digest:             "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				IndexDigest:        indexDigest,
				UnscannedPlatforms: []string{"linux/arm64"},
			},
		}
		notes := sarifNotifications(res, resultFilters{MinConfidence: "high", BelowMinConfidence: 2})
		if len(notes) != 2 {
			t.Fatalf("notifications = %+v, want 2", notes)
		}
		raw, err := exportuc.MarshalSARIF(res.Findings, "v1", scanSARIFOptions(res, exportuc.SARIFOptions{
			Notifications: notes,
		}))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Runs []struct {
				Invocations []exportuc.SARIFInvocation `json:"invocations"`
				Results     []exportuc.SARIFResult     `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Runs[0].Results) != 1 || len(doc.Runs[0].Invocations) != 1 || len(doc.Runs[0].Invocations[0].ToolExecutionNotifications) != 2 {
			t.Fatalf("unexpected SARIF shape: results=%d invocations=%+v", len(doc.Runs[0].Results), doc.Runs[0].Invocations)
		}
	})
}
