package sca

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestSecretHistoryValuesAtOneLocationStayDistinct is the finding-layer half of #1995: two different
// redacted history values at one path and line, introduced by different commits, become two findings, each
// with its own revision in its identity and description. The opaque value identity (the fingerprint) only
// groups sightings; it never appears in a dedup key, an ID, or any text a finding carries.
func TestSecretHistoryValuesAtOneLocationStayDistinct(t *testing.T) {
	const (
		commitA = "1111111111111111111111111111111111111111"
		commitB = "2222222222222222222222222222222222222222"
		fpA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		fpB     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	hit := func(commit, fp, seen string) ports.SecretRawFinding {
		return ports.SecretRawFinding{
			File: "config.py", Line: 1, RuleID: "aws-access-key-id", Category: "AWS", Title: "AWS access key ID",
			Severity: shared.SeverityHigh, Match: "AKI******MN", FromHistory: true,
			Commit: commit, Author: "Test", FirstSeen: seen, Fingerprint: fp,
		}
	}
	cases := []struct {
		name        string
		raws        []ports.SecretRawFinding
		wantCommits []string
	}{
		{
			name:        "different values, different revisions",
			raws:        []ports.SecretRawFinding{hit(commitA, fpA, "2026-01-01T00:00:00Z"), hit(commitB, fpB, "2026-02-01T00:00:00Z")},
			wantCommits: []string{commitA, commitB},
		},
		{
			name: "same value seen again collapses to its earliest revision",
			raws: []ports.SecretRawFinding{
				hit(commitA, fpA, "2026-01-01T00:00:00Z"), hit(commitB, fpB, "2026-02-01T00:00:00Z"),
				hit("3333333333333333333333333333333333333333", fpA, "2026-03-01T00:00:00Z"),
			},
			wantCommits: []string{commitA, commitB},
		},
	}
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildSecretFindings(shared.ID("eng-1"), tc.raws, now, shared.SeverityLow, false)
			if len(got) != len(tc.wantCommits) {
				t.Fatalf("got %d findings, want %d", len(got), len(tc.wantCommits))
			}
			ids := map[shared.ID]bool{}
			for i, f := range got {
				if ids[f.ID] {
					t.Errorf("finding %d reuses ID %s", i, f.ID)
				}
				ids[f.ID] = true
				if !strings.Contains(f.DedupKey, tc.wantCommits[i]) {
					t.Errorf("finding %d dedup key %q lacks its revision %s", i, f.DedupKey, tc.wantCommits[i])
				}
				if !strings.Contains(f.Description, tc.wantCommits[i][:12]) {
					t.Errorf("finding %d description lacks its revision", i)
				}
				if f.SourceLocation == nil || f.SourceLocation.File != "config.py" || f.SourceLocation.StartLine != 1 {
					t.Errorf("finding %d lost its site: %+v", i, f.SourceLocation)
				}
				dump := fmt.Sprintf("%+v", f)
				for _, fp := range []string{fpA, fpB} {
					if strings.Contains(dump, fp) {
						t.Errorf("finding %d carries the opaque value identity", i)
					}
				}
			}
			// Replay: the same input yields the same IDs.
			again := buildSecretFindings(shared.ID("eng-1"), tc.raws, now, shared.SeverityLow, false)
			for i := range got {
				if got[i].ID != again[i].ID || got[i].DedupKey != again[i].DedupKey {
					t.Errorf("finding %d identity changed on replay", i)
				}
			}
		})
	}
}
