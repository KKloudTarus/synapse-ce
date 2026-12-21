package sca

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// decodedSighting is a history hit shaped as the secret decode pass emits it: an "(base64-encoded)" title,
// a redacted match, and the fingerprint of the decoded credential.
func decodedSighting(file string, line int, commit, firstSeen, fingerprint string) ports.SecretRawFinding {
	return ports.SecretRawFinding{
		File: file, Line: line, RuleID: "github-token", Category: "VCS", Title: "GitHub token (base64-encoded)",
		Severity: shared.SeverityHigh, Match: "ghp_***", FromHistory: true,
		Commit: commit, FirstSeen: firstSeen, Fingerprint: fingerprint,
	}
}

// An encoded credential committed in two places is one leak to rotate. With the decoded fingerprint on each
// sighting the finding layer reports it once, at the earliest sighting, with the spread in the description.
func TestBuildSecretFindingsCollapsesDecodedHistorySightings(t *testing.T) {
	const fp = "4f1c0d6e2b9a"
	raws := []ports.SecretRawFinding{
		decodedSighting("second.yaml", 3, "bbbbbbbbbbbb", "2024-05-01T00:00:00Z", fp),
		decodedSighting("first.yaml", 2, "aaaaaaaaaaaa", "2024-01-01T00:00:00Z", fp),
	}
	got := buildSecretFindings("eng1", raws, time.Now().UTC(), shared.SeverityLow, false)
	if len(got) != 1 {
		t.Fatalf("one encoded credential in two commits must be one finding, got %d", len(got))
	}
	if !strings.Contains(got[0].Description, "appears 2 times") || !strings.Contains(got[0].Description, "in 2 commits") {
		t.Errorf("the description must carry the spread, got %q", got[0].Description)
	}
	if got[0].DedupKey != "secret:github-token:first.yaml:2:history:aaaaaaaaaaaa" {
		t.Errorf("the earliest sighting must be the representative, got %q", got[0].DedupKey)
	}
	if strings.Contains(got[0].DedupKey, fp) || strings.Contains(got[0].Description, fp) {
		t.Errorf("the fingerprint must not reach the dedup key or the description")
	}
}

// The grouping keys on the fingerprint, so a sighting without one cannot be grouped. This is the shape the
// decode pass produced before it set a fingerprint: one finding per commit for a single credential.
func TestBuildSecretFindingsCannotGroupUnfingerprintedSightings(t *testing.T) {
	raws := []ports.SecretRawFinding{
		decodedSighting("second.yaml", 3, "bbbbbbbbbbbb", "2024-05-01T00:00:00Z", ""),
		decodedSighting("first.yaml", 2, "aaaaaaaaaaaa", "2024-01-01T00:00:00Z", ""),
	}
	got := buildSecretFindings("eng1", raws, time.Now().UTC(), shared.SeverityLow, false)
	if len(got) != 2 {
		t.Fatalf("sightings without a fingerprint stay separate, got %d", len(got))
	}
}

// FirstSeen keeps the author's UTC offset, so the representative is chosen by instant, not by string. A at
// 2026-01-01T01:00:00+03:00 is 22:00 UTC on Dec 31, an hour before B at 2025-12-31T23:00:00Z, even though A
// sorts later as text. Grouping must therefore keep A's identity in either input order: the same finding
// ID, dedup key and revision as A alone, with A's own date shown as the earliest sighting.
func TestBuildSecretFindingsPicksTheEarliestInstantAcrossOffsets(t *testing.T) {
	const fp = "4f1c0d6e2b9a"
	// A's commit sorts after B's, so a commit tie-break cannot rescue a string comparison of the dates.
	a := decodedSighting("a.yaml", 4, "bbbbbbbbbbbb", "2026-01-01T01:00:00+03:00", fp)
	b := decodedSighting("b.yaml", 7, "aaaaaaaaaaaa", "2025-12-31T23:00:00Z", fp)
	now := time.Now().UTC()

	alone := buildSecretFindings("eng1", []ports.SecretRawFinding{a}, now, shared.SeverityLow, false)
	if len(alone) != 1 {
		t.Fatalf("A alone: %d findings, want 1", len(alone))
	}
	want := alone[0]
	if want.DedupKey != "secret:github-token:a.yaml:4:history:bbbbbbbbbbbb" {
		t.Fatalf("A alone: dedup key %q", want.DedupKey)
	}

	orders := map[string][]ports.SecretRawFinding{
		"A then B": {a, b},
		"B then A": {b, a},
	}
	for name, raws := range orders {
		t.Run(name, func(t *testing.T) {
			got := buildSecretFindings("eng1", raws, now, shared.SeverityLow, false)
			if len(got) != 1 {
				t.Fatalf("one credential must be one finding, got %d", len(got))
			}
			if got[0].ID != want.ID {
				t.Errorf("finding ID %q, want A's %q", got[0].ID, want.ID)
			}
			if got[0].DedupKey != want.DedupKey {
				t.Errorf("dedup key %q, want A's %q (revision bbbbbbbbbbbb)", got[0].DedupKey, want.DedupKey)
			}
			if got[0].Title != want.Title {
				t.Errorf("title %q, want A's %q", got[0].Title, want.Title)
			}
			if gl, wl := got[0].SourceLocation, want.SourceLocation; gl == nil || wl == nil ||
				gl.File != wl.File || gl.StartLine != wl.StartLine || gl.EndLine != wl.EndLine {
				t.Errorf("source location %+v, want A's %+v", gl, wl)
			}
			// A alone has no spread, so its description is exactly A's own attribution; the grouped finding
			// must start with it and add only the spread sentence.
			if !strings.HasPrefix(got[0].Description, want.Description) {
				t.Errorf("description %q does not start with A's %q", got[0].Description, want.Description)
			}
			if !strings.Contains(got[0].Description, "Earliest sighting: 2026-01-01T01:00:00+03:00.") {
				t.Errorf("the earliest date must be A's own, got %q", got[0].Description)
			}
			if strings.Contains(got[0].Description, "aaaaaaaaaaaa") || strings.Contains(got[0].Description, "2025-12-31T23:00:00Z") {
				t.Errorf("B's revision or date leaked into the description: %q", got[0].Description)
			}
		})
	}
}

// Two sightings at the same instant written with different offsets tie on the date, so the commit decides,
// and the result does not depend on input order.
func TestBuildSecretFindingsBreaksSameInstantTiesDeterministically(t *testing.T) {
	const fp = "4f1c0d6e2b9a"
	a := decodedSighting("a.yaml", 4, "bbbbbbbbbbbb", "2026-01-01T01:00:00+03:00", fp)
	c := decodedSighting("c.yaml", 9, "aaaaaaaaaaaa", "2025-12-31T22:00:00Z", fp)
	now := time.Now().UTC()
	const wantKey = "secret:github-token:c.yaml:9:history:aaaaaaaaaaaa"
	for name, raws := range map[string][]ports.SecretRawFinding{"A then C": {a, c}, "C then A": {c, a}} {
		t.Run(name, func(t *testing.T) {
			got := buildSecretFindings("eng1", raws, now, shared.SeverityLow, false)
			if len(got) != 1 {
				t.Fatalf("one credential must be one finding, got %d", len(got))
			}
			if got[0].DedupKey != wantKey {
				t.Errorf("dedup key %q, want %q", got[0].DedupKey, wantKey)
			}
			if !strings.Contains(got[0].Description, "Earliest sighting: 2025-12-31T22:00:00Z.") {
				t.Errorf("the earliest date must be the representative's own, got %q", got[0].Description)
			}
		})
	}
}

func TestCompareFirstSeen(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2026-01-01T01:00:00+03:00", "2025-12-31T23:00:00Z", -1},
		{"2025-12-31T23:00:00Z", "2026-01-01T01:00:00+03:00", 1},
		{"2026-01-01T01:00:00+03:00", "2025-12-31T22:00:00Z", 0},
		{"2025-12-31T22:00:00.5Z", "2025-12-31T22:00:00Z", 1},
		{"2025-12-31T22:00:00Z", "not a date", -1},
		{"not a date", "2025-12-31T22:00:00Z", 1},
		{"x", "y", -1},
	}
	for _, tc := range cases {
		if got := compareFirstSeen(tc.a, tc.b); got != tc.want {
			t.Errorf("compareFirstSeen(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
