package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type namedSource string

func (s namedSource) Name() string { return string(s) }
func (s namedSource) Scan(context.Context, *sbom.SBOM) ([]vulnerability.RawFinding, error) {
	return nil, nil
}

// countingDeps records every detection dependency the resolver constructs or connects.
type countingDeps struct {
	connects, osvBuilds, grypeBuilds int
	connectErr                       error
}

func (c *countingDeps) deps() detectionDeps {
	return detectionDeps{
		connectAdvisoryStore: func(context.Context, string) (ports.DetectionSource, error) {
			c.connects++
			if c.connectErr != nil {
				return nil, c.connectErr
			}
			return namedSource("advisory-store"), nil
		},
		newOSV:   func(config.Config) ports.DetectionSource { c.osvBuilds++; return namedSource("osv") },
		newGrype: func(config.Config) ports.DetectionSource { c.grypeBuilds++; return namedSource("grype") },
	}
}

func TestResolveCLIDetectionSourcesBuildsOnlyWhatTheModeMatches(t *testing.T) {
	const dsn = "postgres://synapse@db.invalid/synapse"
	for _, tc := range []struct {
		name       string
		mode       string
		cfg        config.Config
		osvAllowed bool
		connectErr error

		wantSources []string
		wantErr     string
		wantCounts  [3]int // advisory-store connects, OSV builds, Grype builds
	}{
		{
			name: "licenses offline with no source or database configured",
			mode: "licenses", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true},
		},
		{
			name: "licenses with an explicit unused source and a database",
			mode: "licenses", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true, DetectionSources: "grype,advisory-store", DBDSN: dsn},
		},
		{
			name: "licenses online never builds live OSV",
			mode: " LICENSES ", cfg: config.Config{OwnedAdvisoryEnabled: true}, osvAllowed: true,
		},
		{
			name: "vulnerabilities offline with no source keeps the empty-source check",
			mode: "vulnerabilities", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true},
			wantErr: "no detection sources resolved", wantCounts: [3]int{0, 0, 1},
		},
		{
			name: "full offline with no source keeps the empty-source check",
			mode: "full", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true},
			wantErr: "no detection sources resolved", wantCounts: [3]int{0, 0, 1},
		},
		{
			name: "an empty mode is full and keeps the empty-source check",
			mode: "", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true},
			wantErr: "no detection sources resolved", wantCounts: [3]int{0, 0, 1},
		},
		{
			name: "vulnerabilities with a database connects the owned advisory store",
			mode: "vulnerabilities", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true, DBDSN: dsn},
			wantSources: []string{"advisory-store"}, wantCounts: [3]int{1, 0, 1},
		},
		{
			name: "full online builds live OSV and the owned store",
			mode: "full", cfg: config.Config{OwnedAdvisoryEnabled: true, DBDSN: dsn}, osvAllowed: true,
			wantSources: []string{"osv", "advisory-store"}, wantCounts: [3]int{1, 1, 1},
		},
		{
			name: "a failed advisory database connection fails a matching scan",
			mode: "vulnerabilities", cfg: config.Config{Offline: true, OwnedAdvisoryEnabled: true, DBDSN: dsn}, connectErr: errors.New("refused"),
			wantErr: "connect owned advisory store: refused", wantCounts: [3]int{1, 0, 0},
		},
		{
			name: "an unknown source still fails a matching scan",
			mode: "vulnerabilities", cfg: config.Config{DetectionSources: "nope"},
			wantErr: `unknown SYNAPSE_DETECTION_SOURCES entry "nope"`, wantCounts: [3]int{0, 0, 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &countingDeps{connectErr: tc.connectErr}
			got, err := resolveCLIDetectionSources(context.Background(), tc.cfg, tc.mode, tc.osvAllowed, c.deps())
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			names := make([]string, 0, len(got))
			for _, s := range got {
				names = append(names, s.Name())
			}
			if !slices.Equal(names, tc.wantSources) && len(names)+len(tc.wantSources) > 0 {
				t.Fatalf("sources = %v, want %v", names, tc.wantSources)
			}
			if counts := [3]int{c.connects, c.osvBuilds, c.grypeBuilds}; counts != tc.wantCounts {
				t.Fatalf("connects/OSV/Grype = %v, want %v", counts, tc.wantCounts)
			}
		})
	}
}

func TestModeMatchesVulnerabilities(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want bool
	}{
		{"licenses", false},
		{" Licenses ", false},
		{"vulnerabilities", true},
		{"full", true},
		{"", true},
		{"bogus", true}, // rejected before run; never relaxes the source check
	} {
		if got := modeMatchesVulnerabilities(tc.mode); got != tc.want {
			t.Errorf("modeMatchesVulnerabilities(%q) = %v, want %v", tc.mode, got, tc.want)
		}
	}
}
