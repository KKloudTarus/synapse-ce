package postgres

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/export"
)

type secretHistoryClock struct{ now time.Time }

func (c secretHistoryClock) Now() time.Time { return c.now }

// TestFindingSecretHistoryReadbackAndSARIF stores two inert, pre-redacted observations of one rule at
// config.py:1 in different revisions, replays them idempotently, and checks readback and SARIF export.
// It needs a real PostgreSQL instance (SYNAPSE_TEST_DB_DSN) and skips when none is configured.
func TestFindingSecretHistoryReadbackAndSARIF(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	now := time.Now().UTC().Truncate(time.Second)
	eid := shared.ID("secret-history-" + randHex(t))
	item, err := engagement.New(eid, "", "Secret history readback", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ctx, item); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup := context.WithoutCancel(ctx)
		_, _ = pool.Exec(cleanup, "DELETE FROM findings WHERE engagement_id=$1", eid.String())
		_, _ = pool.Exec(cleanup, "DELETE FROM engagements WHERE id=$1", eid.String())
	})

	const (
		revA      = "1111111111111111111111111111111111111111"
		revB      = "2222222222222222222222222222222222222222"
		snippetA  = "SYN******01"
		snippetB  = "SYN******02"
		authorA   = "synthetic-author-a@example.invalid"
		ruleKey   = "synthetic-token-rule"
		filePath  = "config.py"
		startLine = 1
	)
	location := finding.SourceLocation{File: filePath, StartLine: startLine, EndLine: startLine}
	mk := func(suffix, description, revision string) finding.Finding {
		return finding.Finding{
			ID: eid + shared.ID("-"+suffix), EngagementID: eid,
			Title: "Hardcoded secret (config.py:1)", Description: description,
			Severity: shared.SeverityCritical, Status: finding.StatusOpen,
			Kind: finding.KindSecret, RuleKey: ruleKey,
			DedupKey:       "secret:" + ruleKey + ":config.py:1:history:" + revision,
			SourceLocation: &location,
			Audit:          shared.Audit{CreatedAt: now, UpdatedAt: now},
		}
	}
	a := mk("a", snippetA+" introduced by "+authorA, revA)
	b := mk("b", snippetB, revB)
	repository := NewFindingRepository(pool)
	if err := repository.Upsert(ctx, []finding.Finding{a, b}); err != nil {
		t.Fatal(err)
	}
	if err := repository.Upsert(ctx, []finding.Finding{a, b}); err != nil {
		t.Fatal(err)
	}
	noLocationA, noLocationB := a, b
	noLocationA.SourceLocation, noLocationB.SourceLocation = nil, nil
	if err := repository.Upsert(ctx, []finding.Finding{noLocationA, noLocationB}); err != nil {
		t.Fatal(err)
	}

	expectPair := func(label string, got []finding.Finding) {
		t.Helper()
		if len(got) != 2 {
			t.Fatalf("%s: findings = %d, want 2", label, len(got))
		}
		seenIDs, seenRevisions := map[shared.ID]bool{}, map[string]bool{}
		for _, f := range got {
			if f.Version != 1 {
				t.Errorf("%s: finding %s version = %d, want 1", label, f.DedupKey, f.Version)
			}
			if f.SourceLocation == nil || *f.SourceLocation != location {
				t.Errorf("%s: finding %s source location = %+v, want %+v", label, f.DedupKey, f.SourceLocation, location)
			}
			if f.ID == "" || seenIDs[f.ID] {
				t.Errorf("%s: finding %s has a missing or shared ID", label, f.DedupKey)
			}
			seenIDs[f.ID] = true
			revision := ""
			for _, candidate := range []string{revA, revB} {
				if f.DedupKey == "secret:"+ruleKey+":config.py:1:history:"+candidate {
					revision = candidate
				}
			}
			if revision == "" || seenRevisions[revision] {
				t.Errorf("%s: finding %s does not carry its own revision", label, f.DedupKey)
			}
			seenRevisions[revision] = true
		}
		if len(seenIDs) != 2 || len(seenRevisions) != 2 {
			t.Errorf("%s: unique IDs = %d, unique revisions = %d, want 2 and 2", label, len(seenIDs), len(seenRevisions))
		}
	}

	publishable, err := repository.ListPublishableByEngagement(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	expectPair("ListPublishableByEngagement", publishable)

	report, err := repository.ListPublishableForReport(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	if len(report) != 2 {
		t.Fatalf("ListPublishableForReport: findings = %d, want 2", len(report))
	}
	expected := map[shared.ID]finding.Finding{a.ID: a, b.ID: b}
	seenReportIDs := map[shared.ID]bool{}
	for _, f := range report {
		original, ok := expected[f.ID]
		if !ok || seenReportIDs[f.ID] {
			t.Errorf("ListPublishableForReport: unexpected or duplicate finding ID %q", f.ID)
			continue
		}
		seenReportIDs[f.ID] = true
		if f.SourceLocation == nil || *f.SourceLocation != location {
			t.Errorf("ListPublishableForReport: finding %s source location = %+v, want %+v", f.ID, f.SourceLocation, location)
		}
		if f.Description != original.Description {
			t.Errorf("ListPublishableForReport: finding %s description = %q, want its own description %q", f.ID, f.Description, original.Description)
		}
	}

	for _, original := range []finding.Finding{a, b} {
		got, err := repository.GetByEngagementAndDedupKey(ctx, eid, original.DedupKey)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != original.ID || got.Version != 1 || got.Description != original.Description ||
			got.SourceLocation == nil || *got.SourceLocation != location {
			t.Errorf("dedup readback %s = %+v, want ID %s, version 1, own description and location", original.DedupKey, got, original.ID)
		}
	}
	gotA, err := repository.GetByEngagementAndDedupKey(ctx, eid, a.DedupKey)
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := repository.GetByEngagementAndDedupKey(ctx, eid, b.DedupKey)
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Description == gotB.Description {
		t.Error("the two revisions must keep their own isolated descriptions")
	}

	svc := export.NewService(repository, secretHistoryClock{now: now}, "test")
	log, err := svc.SARIF(ctx, eid)
	if err != nil {
		t.Fatal(err)
	}
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("SARIF results = %d, want 2", len(results))
	}
	fingerprints, revisions := map[string]bool{}, map[string]bool{}
	for _, result := range results {
		if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil ||
			result.Locations[0].PhysicalLocation.ArtifactLocation.URI != filePath ||
			result.Locations[0].PhysicalLocation.Region == nil ||
			result.Locations[0].PhysicalLocation.Region.StartLine != startLine {
			t.Errorf("SARIF location = %+v, want config.py:1", result.Locations)
		}
		fingerprint := result.PartialFingerprints["synapseFindingKey/v1"]
		if fingerprint == "" || fingerprints[fingerprint] {
			t.Errorf("SARIF fingerprint %q is missing or shared", fingerprint)
		}
		fingerprints[fingerprint] = true
		revision, _ := result.Properties["synapse.historyRevision"].(string)
		if revision != revA && revision != revB {
			t.Errorf("SARIF synapse.historyRevision = %q, want one of the two revisions", revision)
		}
		if revision != "" && revisions[revision] {
			t.Errorf("SARIF revision %q is shared", revision)
		}
		revisions[revision] = true
	}
	if len(fingerprints) != 2 || len(revisions) != 2 {
		t.Errorf("unique fingerprints = %d, unique revisions = %d, want 2 and 2", len(fingerprints), len(revisions))
	}
	encoded, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{authorA, snippetA, snippetB} {
		if strings.Contains(string(encoded), banned) {
			t.Errorf("SARIF leaked pre-redacted occurrence metadata %q", banned)
		}
	}
}
