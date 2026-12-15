package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
)

func TestWriteCSAFCoverageWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		coverage ownadvisory.CSAFCoverage
		want     []string
	}{
		{name: "fully associated input prints nothing"},
		{
			name: "unresolved streams are itemised",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "BaseOS-EUS", PlatformCPE: "cpe:/o:redhat:rhel_eus:9::baseos", Reason: ownadvisory.CSAFReasonStreamMinor, Bindings: 2},
					{PlatformID: "7Server-ELS", Reason: ownadvisory.CSAFReasonUnsupportedPlatform, Bindings: 1024, AtBound: true},
				},
				EntriesTruncated: true,
			},
			want: []string{
				"synapse-cli: warning: at least 1026 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   BaseOS-EUS (cpe:/o:redhat:rhel_eus:9::baseos): release stream does not name one minor release, 2 bindings\n",
				"synapse-cli: warning:   7Server-ELS: unsupported Red Hat Enterprise Linux platform, at least 1024 bindings\n",
				"synapse-cli: warning:   further platform entries were not itemised; their bindings are not in the total\n",
			},
		},
		{
			name: "a capped entry alone makes the total a lower bound",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "7Server-ELS", Reason: ownadvisory.CSAFReasonUnsupportedPlatform, Bindings: 1024, AtBound: true},
				},
			},
			want: []string{
				"synapse-cli: warning: at least 1024 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   7Server-ELS: unsupported Red Hat Enterprise Linux platform, at least 1024 bindings\n",
			},
		},
		{
			name: "an untruncated report prints an exact total",
			coverage: ownadvisory.CSAFCoverage{
				Unresolved: []ownadvisory.CSAFUnresolvedPlatform{
					{PlatformID: "BaseOS-EUS", Reason: ownadvisory.CSAFReasonStreamMinor, Bindings: 2},
				},
			},
			want: []string{
				"synapse-cli: warning: 2 Red Hat package bindings in the CSAF input were not associated with a package:\n",
				"synapse-cli: warning:   BaseOS-EUS: release stream does not name one minor release, 2 bindings\n",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			writeCSAFCoverageWarning(&out, tc.coverage)
			if got, want := out.String(), strings.Join(tc.want, ""); got != want {
				t.Fatalf("warning:\n got %q\nwant %q", got, want)
			}
		})
	}
}

// TestCSAFDirFeedCoverageReachesTheWarning reads the sanitized RHEL 9.4 EUS fixtures through the same feed the
// sync-advisories --csaf command uses, and checks every unresolved binding reaches the printed warning.
func TestCSAFDirFeedCoverageReachesTheWarning(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"csaf-redhat-rhel94-eus-baseos.json", "csaf-redhat-rhel94-eus-appstream.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "infrastructure", "tools", "ownadvisory", "testdata", name))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	feed := ownadvisory.NewCSAFDirFeed(dir)
	ingested := 0
	if _, err := feed.Each(t.Context(), func(advisory.Advisory) error {
		ingested++
		return nil
	}); err != nil {
		t.Fatalf("Each: %v", err)
	}
	if ingested != 4 {
		t.Fatalf("want 4 advisories with an association, got %d", ingested)
	}
	var out bytes.Buffer
	writeCSAFCoverageWarning(&out, feed.Coverage())
	text := out.String()
	for _, want := range []string{
		"3 Red Hat package bindings",
		"BaseOS-EUS (cpe:/o:redhat:rhel_eus:9::baseos): " + ownadvisory.CSAFReasonStreamMinor,
		"AppStream-9.4.0.Z.EUS (cpe:/a:redhat:rhel_eus:9.4::appstream): " + ownadvisory.CSAFReasonModularPackage,
		"7Server-ELS (cpe:/o:redhat:rhel_els:7): " + ownadvisory.CSAFReasonUnsupportedPlatform,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("warning is missing %q:\n%s", want, text)
		}
	}
}

// The CSAF summary keeps deliveries and distinct ids apart, so a revised advisory is not read as two
// stored records.
func TestWriteCSAFDeliverySummary(t *testing.T) {
	var out bytes.Buffer
	writeCSAFDeliverySummary(&out, ownadvisory.CSAFDelivery{Delivered: 4, DistinctIDs: 2})
	want := "synapse-cli: CSAF input delivered 4 advisory records for 2 distinct advisory ids; for an id with several revisions, the one last in path order is stored\n"
	if out.String() != want {
		t.Fatalf("summary = %q, want %q", out.String(), want)
	}
}
