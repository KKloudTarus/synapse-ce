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
