package sca

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestSecretHistoryValuesAtOneLocationStayDistinct pins the finding-mapper contract the scanner change relies
// on: two different redacted history values at one path and line, introduced by different commits, become two
// findings, each with its own revision in its identity and description. The opaque value identity (the
// fingerprint) only groups sightings; it never appears in a dedup key, an ID, or any text a finding carries.
//
// It stops at the mapper. It does not show that the revision and the site survive a database readback or an
// export; that is separate storage and reporting work.
func TestSecretHistoryValuesAtOneLocationStayDistinct(t *testing.T) {
	const (
		commitA = "1111111111111111111111111111111111111111"
		commitB = "2222222222222222222222222222222222222222"
		commitC = "3333333333333333333333333333333333333333"
		fpA     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		fpB     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	// Each revision has its own private author marker, so the assertions can tell where author metadata
	// lands: in the description of that revision's own finding, and nowhere else.
	author := map[string]string{
		commitA: "private-author-marker-a@example.invalid",
		commitB: "private-author-marker-b@example.invalid",
		commitC: "private-author-marker-c@example.invalid",
	}
	hit := func(commit, fp, seen string) ports.SecretRawFinding {
		return ports.SecretRawFinding{
			File: "config.py", Line: 1, RuleID: "aws-access-key-id", Category: "AWS", Title: "AWS access key ID",
			Severity: shared.SeverityHigh, Match: "AKI******MN", FromHistory: true,
			Commit: commit, Author: author[commit], FirstSeen: seen, Fingerprint: fp,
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
				hit(commitC, fpA, "2026-03-01T00:00:00Z"),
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
				// Author metadata is attribution text: it appears only in the description of the finding for
				// its own revision, never in an identity field, the title, or another revision's finding.
				for commit, marker := range author {
					inDescription := strings.Contains(f.Description, marker)
					if commit == tc.wantCommits[i] && !inDescription {
						t.Errorf("finding %d description lacks its own author attribution", i)
					}
					if commit != tc.wantCommits[i] && inDescription {
						t.Errorf("finding %d description carries the author of revision %s", i, commit[:12])
					}
					if strings.Contains(f.DedupKey, marker) || strings.Contains(string(f.ID), marker) || strings.Contains(f.Title, marker) {
						t.Errorf("finding %d carries an author marker outside its description", i)
					}
				}
			}
			// Replay: the same input yields the same IDs and the same location history, finding by finding.
			again := buildSecretFindings(shared.ID("eng-1"), tc.raws, now, shared.SeverityLow, false)
			if len(again) != len(got) {
				t.Fatalf("replay gave %d findings, want %d", len(again), len(got))
			}
			for i := range got {
				if got[i].ID != again[i].ID || got[i].DedupKey != again[i].DedupKey {
					t.Errorf("finding %d identity changed on replay", i)
				}
				if again[i].SourceLocation == nil || got[i].SourceLocation == nil ||
					again[i].SourceLocation.File != got[i].SourceLocation.File ||
					again[i].SourceLocation.StartLine != got[i].SourceLocation.StartLine ||
					again[i].SourceLocation.EndLine != got[i].SourceLocation.EndLine {
					t.Errorf("finding %d location changed on replay: %+v, then %+v", i, got[i].SourceLocation, again[i].SourceLocation)
				}
			}
		})
	}
}
