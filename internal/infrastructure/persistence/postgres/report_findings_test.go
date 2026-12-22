package postgres

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// reportFindingFixture is one stored finding row for the parity tests. Zero values
// use the defaults below unless the case needs a populated value.
type reportFindingFixture struct {
	id             shared.ID
	title          string
	kind           finding.Kind
	status         finding.Status
	evidenceScore  int
	proposedBy     string
	dedup          string
	nullDedup      bool
	severity       shared.Severity
	class          string
	priority       int
	kev            bool
	riskScore      float64
	sources        []string
	directBumps    []string
	publicExploit  bool
	epssPercentile float64
	dataFlow       *finding.DataFlowTrace
	// sourceLocation is stored directly via a post-upsert UPDATE when Upsert
	// cannot carry it (Upsert derives source_location only from a data flow).
	sourceLocation *finding.SourceLocation
}

// seedReportFindings upserts the fixtures and returns the engagement they live in.
// The tenant must exist first: findings.tenant_id references tenants(id).
// RuleKey is set only for rule-based kinds (ValidateRuleKey forbids it otherwise).
func seedReportFindings(t *testing.T, ctx context.Context, pool *pgxpool.Pool, repo *FindingRepository, tenant shared.ID, eid shared.ID, fs []reportFindingFixture) {
	t.Helper()
	seedReportTenant(t, pool, tenant)
	batch := make([]finding.Finding, 0, len(fs))
	now := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	for i, f := range fs {
		ruleKey := ""
		if f.kind.IsRuleBased() {
			ruleKey = "cspm:s3-public-read"
		}
		severity := f.severity
		if severity == "" {
			severity = shared.SeverityHigh
		}
		sources := f.sources
		if sources == nil {
			sources = []string{"grype", "osv"}
		}
		directBumps := f.directBumps
		if directBumps == nil {
			directBumps = []string{"left-pad"}
		}
		priority := f.priority
		if priority == 0 {
			priority = 3
		}
		risk := f.riskScore
		if risk == 0 {
			risk = float64(10 - i)
		}
		batch = append(batch, finding.Finding{
			ID: f.id, EngagementID: eid, Title: f.title, Description: "description of " + f.title,
			Severity: severity, Status: f.status, Kind: f.kind, EvidenceScore: f.evidenceScore,
			ProposedBy: f.proposedBy, DedupKey: f.dedup, Priority: priority,
			Sources: sources, CWE: "CWE-79", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			RuleKey: ruleKey, RiskScore: risk, KEV: f.kev,
			Class: f.class, ClassReachability: "unreferenced", DirectBumps: directBumps,
			PublicExploit: f.publicExploit, EPSSPercentile: f.epssPercentile, DataFlow: f.dataFlow,
			Audit: shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}
	if err := repo.Upsert(ctx, batch); err != nil {
		t.Fatalf("upsert findings: %v", err)
	}
	for _, f := range fs {
		if f.sourceLocation == nil {
			continue
		}
		// Upsert derives source_location only from a data flow; a stored location
		// without a trace (e.g. an authored overlay location) is written directly,
		// exactly the raw stored value the source_location column lets a row carry.
		location, err := json.Marshal(*f.sourceLocation)
		if err != nil {
			t.Fatalf("marshal source location for %s: %v", f.id, err)
		}
		if err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE findings SET source_location=$3::jsonb WHERE engagement_id=$1 AND id=$2`,
				eid.String(), f.id.String(), string(location))
			return err
		}); err != nil {
			t.Fatalf("store source location for %s: %v", f.id, err)
		}
	}
	for _, f := range fs {
		if !f.nullDedup {
			continue
		}
		if err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE findings SET dedup_key=NULL WHERE engagement_id=$1 AND id=$2`, eid.String(), f.id.String())
			return err
		}); err != nil {
			t.Fatalf("null dedup for %s: %v", f.id, err)
		}
	}
}

// reportTieDataFlow is a valid stored source-to-sink trace for populated-field cases.
func reportTieDataFlow() *finding.DataFlowTrace {
	source := finding.SourceLocation{File: "app/views.py", StartLine: 10, EndLine: 10}
	sink := finding.SourceLocation{File: "app/db.py", StartLine: 42, EndLine: 42}
	return &finding.DataFlowTrace{
		Language: "python", Source: source, Sink: sink,
		Steps: []finding.SourceLocation{source, sink}, CoverageComplete: true,
	}
}

// deleteReportRows removes fixture rows under the tenant the runtime role acts as;
// RLS rejects an unbound delete, so cleanup must bind the tenant like the repositories do.
func deleteReportRows(pool *pgxpool.Pool, tenant shared.ID, stmt string, args ...any) error {
	ctx := shared.WithTenant(context.Background(), tenant)
	return WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, stmt, args...)
		return err
	})
}

// cleanupReportFixture removes one engagement's seeded rows under its tenant; extra
// statements run before findings/engagements are deleted.
func cleanupReportFixture(t *testing.T, pool *pgxpool.Pool, tenant, eid shared.ID, extra ...string) {
	t.Helper()
	t.Cleanup(func() {
		for _, stmt := range extra {
			if err := deleteReportRows(pool, tenant, stmt, eid.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		for _, stmt := range []string{"DELETE FROM findings WHERE engagement_id=$1", "DELETE FROM engagements WHERE id=$1"} {
			if err := deleteReportRows(pool, tenant, stmt, eid.String()); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
	})
}

// seedReportTenant inserts the tenants row a finding's tenant_id references.
func seedReportTenant(t *testing.T, pool *pgxpool.Pool, tenant shared.ID) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `INSERT INTO tenants (id, name) VALUES ($1,$1) ON CONFLICT (id) DO NOTHING`, tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant.String())
	})
}

// reportParityCases covers eligible and withheld records: evidence at/below the
// 75 threshold, proposers (incl. whitespace), empty kinds, closed statuses and
// history-bearing rows. Fixtures are given in seeded (seed) order; both reads
// must return the same publishable subset in the repository's report order.
var reportParityCases = []struct {
	name string
	rows []reportFindingFixture
	want []shared.ID // expected ordered IDs after gate + report ordering
}{
	{
		name: "all eligible native manual findings",
		rows: []reportFindingFixture{
			{id: "rm-1", title: "Alpha", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 90, kev: true, dedup: "d-2"},
			{id: "rm-2", title: "Beta", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 90, kev: true, dedup: "d-1"},
		},
		// All sort keys equal except title: Alpha must beat Beta, and the distinct
		// dedup keys are ordered opposite to ID, so dropping title ordering breaks it.
		want: []shared.ID{"rm-1", "rm-2"},
	},
	{
		name: "sca findings with sources are eligible",
		rows: []reportFindingFixture{
			{id: "rs-1", title: "Old lib", kind: finding.KindSCA, status: finding.StatusOpen, evidenceScore: 0, dedup: "d-1"},
		},
		want: []shared.ID{"rs-1"},
	},
	{
		name: "evidence score at 75 publishes, 74 is withheld",
		rows: []reportFindingFixture{
			{id: "rg-75", title: "At threshold", kind: finding.KindExploitation, status: finding.StatusConfirmed, evidenceScore: 75, proposedBy: "agent:a", dedup: "d-1"},
			{id: "rg-74", title: "Below threshold", kind: finding.KindExploitation, status: finding.StatusConfirmed, evidenceScore: 74, proposedBy: "agent:a", dedup: "d-2"},
		},
		want: []shared.ID{"rg-75"},
	},
	{
		name: "proposed non-exploitation gates at 75",
		rows: []reportFindingFixture{
			{id: "rp-75", title: "Proposed at bar", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 75, proposedBy: "agent:b", dedup: "d-1"},
			{id: "rp-74", title: "Proposed below bar", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 74, proposedBy: "agent:b", dedup: "d-2"},
		},
		want: []shared.ID{"rp-75"},
	},
	{
		name: "whitespace proposer is not a proposer",
		rows: []reportFindingFixture{
			// TrimSpace("") == "": a whitespace-only proposer does not gate, so both
			// native manual findings publish regardless of evidence score.
			{id: "rw-75", title: "Padded proposer at bar", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 75, proposedBy: "  ", dedup: "d-1"},
			{id: "rw-74", title: "Padded proposer below bar", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 74, proposedBy: "  ", dedup: "d-2"},
		},
		// equal KEV, risk 10 then 9: rw-75 first by risk DESC.
		want: []shared.ID{"rw-75", "rw-74"},
	},
	{
		name: "empty kind normalizes to sca and publishes",
		rows: []reportFindingFixture{
			{id: "rk-1", title: "Legacy row", kind: "", status: finding.StatusOpen, evidenceScore: 0, dedup: "d-1"},
		},
		want: []shared.ID{"rk-1"},
	},
	{
		name: "closed statuses stay publishable for the report",
		rows: []reportFindingFixture{
			{id: "rc-rem", title: "Fixed vuln", kind: finding.KindSCA, status: finding.StatusRemediated, dedup: "d-1"},
			{id: "rc-fp", title: "Noise", kind: finding.KindSCA, status: finding.StatusFalsePos, dedup: "d-2"},
		},
		// equal risk_score 0, then severity tie, then title: Fixed vuln < Noise
		want: []shared.ID{"rc-rem", "rc-fp"},
	},
	{
		name: "historical class and populated optional values",
		rows: []reportFindingFixture{
			{id: "rh-2", title: "Modern issue", kind: finding.KindSCA, status: finding.StatusOpen, severity: shared.SeverityCritical,
				kev: true, riskScore: 9.5, priority: 1, publicExploit: true, epssPercentile: 0.91,
				directBumps: []string{"left-pad", "right-pad"}, sources: []string{"grype", "osv", "nvd"},
				class: finding.ClassThirdParty, dataFlow: reportTieDataFlow(), dedup: "d-2"},
			{id: "rh-1", title: "Historic advisory", kind: finding.KindManual, status: finding.StatusConfirmed,
				severity: shared.SeverityLow, kev: true, riskScore: 9.5, priority: 1,
				class: finding.ClassFirstPartyHistoric, dedup: "d-1"},
		},
		// priority, KEV and risk are all tied: only the severity CASE DESC separates
		// critical from low, so dropping severity ordering flips the result.
		want: []shared.ID{"rh-2", "rh-1"},
	},
	{
		name: "equal sort keys fall through to id ascending",
		rows: []reportFindingFixture{
			{id: "rt-c", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, nullDedup: true, dedup: "tie-c"},
			{id: "rt-a", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, nullDedup: true, dedup: "tie-a"},
			{id: "rt-b", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, nullDedup: true, dedup: "tie-b"},
		},
		// NULL dedup keys coalesce to '' for all three, so ID ascending decides:
		// the retained NULL tie.
		want: []shared.ID{"rt-a", "rt-b", "rt-c"},
	},
	{
		name: "distinct dedup keys ordered opposite to id",
		rows: []reportFindingFixture{
			{id: "rd-c", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, dedup: "tie-z"},
			{id: "rd-a", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, dedup: "tie-m"},
			{id: "rd-b", title: "Same title", kind: finding.KindManual, status: finding.StatusOpen, riskScore: 5, priority: 2, dedup: "tie-a"},
		},
		// Every earlier key ties; dedup 'tie-a' < 'tie-m' < 'tie-z' contradicts the ID
		// order a < b < c, so dropping the dedup key ordering flips the result.
		want: []shared.ID{"rd-b", "rd-a", "rd-c"},
	},
	{
		name: "stored source location with origin and no data flow",
		rows: []reportFindingFixture{
			// An authored overlay location without a trace: the stored
			// source_location column must decode and compare
			// equal on both reads, Origin included.
			{id: "rl-1", title: "Overlay located", kind: finding.KindMisconfig, status: finding.StatusOpen,
				sourceLocation: &finding.SourceLocation{File: "overlay/job-patch.yaml", StartLine: 11, EndLine: 11, Origin: "field"}, dedup: "d-1"},
			{id: "rl-2", title: "Trace sink wins", kind: finding.KindSAST, status: finding.StatusOpen,
				dataFlow: reportTieDataFlow(), dedup: "d-2"},
		},
		// equal priority 3, KEV false, risk 10 then 9: rl-1 first by risk DESC.
		want: []shared.ID{"rl-1", "rl-2"},
	},
	{
		name: "all withheld yields empty result",
		rows: []reportFindingFixture{
			{id: "rx-1", title: "Unproven one", kind: finding.KindExploitation, status: finding.StatusOpen, evidenceScore: 10, proposedBy: "agent:c", dedup: "d-1"},
			{id: "rx-2", title: "Unproven two", kind: finding.KindExploitation, status: finding.StatusOpen, evidenceScore: 20, proposedBy: "agent:c", dedup: "d-2"},
		},
		want: []shared.ID{},
	},
}

// sameReportFinding compares every field both report reads project, including the
// derived source location and data-flow trace, so parity cannot hide a missing column.
// The location comparison goes through finding.EqualSourceLocation so Origin, which
// the structured comparison in sameSourceLocation ignores, must match too.
func sameReportFinding(a, b finding.Finding) bool {
	if a.ID != b.ID || a.DedupKey != b.DedupKey || a.Title != b.Title || a.Description != b.Description ||
		a.Severity != b.Severity || a.CVSSVector != b.CVSSVector || a.CWE != b.CWE ||
		a.Status != b.Status || a.EvidenceScore != b.EvidenceScore || a.KEV != b.KEV ||
		a.RiskScore != b.RiskScore || a.Priority != b.Priority || a.Kind != b.Kind ||
		a.ProposedBy != b.ProposedBy || a.Class != b.Class ||
		a.ClassReachability != b.ClassReachability || a.RuleKey != b.RuleKey ||
		a.PublicExploit != b.PublicExploit || a.EPSSPercentile != b.EPSSPercentile ||
		!slices.Equal(a.DirectBumps, b.DirectBumps) || !slices.Equal(a.Sources, b.Sources) ||
		!finding.EqualDataFlowTrace(a.DataFlow, b.DataFlow) {
		return false
	}
	if (a.SourceLocation == nil) != (b.SourceLocation == nil) {
		return false
	}
	return finding.EqualSourceLocation(a.SourceLocation, b.SourceLocation)
}

func reportFindingIDs(fs []finding.Finding) []shared.ID {
	ids := make([]shared.ID, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	return ids
}

func TestReportFindingParity(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)

	// Runtime assertion: the real repository must satisfy the optional reader.
	var reader ports.ReportFindingReader = repo
	_ = reader

	for _, tc := range reportParityCases {
		t.Run(tc.name, func(t *testing.T) {
			ectx := shared.WithTenant(context.Background(), "shared")
			seedReportTenant(t, pool, "shared")
			eid := shared.ID("rfp-" + randHex(t))
			e, err := engagement.New(eid, "shared", "report-parity", "", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
				t.Fatalf("create engagement: %v", err)
			}
			cleanupReportFixture(t, pool, "shared", eid)
			seedReportFindings(t, ectx, pool, repo, "shared", eid, tc.rows)

			full, err := repo.ListPublishableByEngagement(ectx, eid)
			if err != nil {
				t.Fatalf("full read: %v", err)
			}
			narrow, err := repo.ListPublishableForReport(ectx, eid)
			if err != nil {
				t.Fatalf("narrow read: %v", err)
			}
			fullIDs := make([]shared.ID, 0, len(full))
			for _, f := range full {
				fullIDs = append(fullIDs, f.ID)
			}
			narrowIDs := make([]shared.ID, 0, len(narrow))
			for _, f := range narrow {
				narrowIDs = append(narrowIDs, f.ID)
			}
			if !slices.Equal(fullIDs, narrowIDs) {
				t.Fatalf("narrow IDs %v differ from full IDs %v", narrowIDs, fullIDs)
			}
			if !slices.Equal(narrowIDs, tc.want) {
				t.Fatalf("ordered IDs = %v, want %v", narrowIDs, tc.want)
			}
			if !slices.EqualFunc(full, narrow, sameReportFinding) {
				t.Fatalf("narrow findings differ from full findings on report-relevant values")
			}
		})
	}
}

// TestReportFindingParityWrongTenant pins tenant scoping on the narrow read: a
// tenant-bound context other than the row's owner sees nothing, and an unbound
// context is refused rather than leaking.
func TestReportFindingParityWrongTenant(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "tenant-a")
	seedReportTenant(t, pool, "tenant-b")
	ectx := shared.WithTenant(context.Background(), "tenant-a")
	eid := shared.ID("rfp-t-" + randHex(t))
	e, err := engagement.New(eid, "tenant-a", "report-parity-tenant", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "tenant-a", eid)
	seedReportFindings(t, ectx, pool, repo, "tenant-a", eid, []reportFindingFixture{
		{id: "rt-1", title: "Owned", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 90, dedup: "d-1"},
	})

	other := shared.WithTenant(context.Background(), "tenant-b")
	got, err := repo.ListPublishableForReport(other, eid)
	if err != nil {
		t.Fatalf("narrow read under foreign tenant: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("foreign tenant saw %d findings, want 0", len(got))
	}
	fullOther, err := repo.ListPublishableByEngagement(other, eid)
	if err != nil {
		t.Fatalf("full read under foreign tenant: %v", err)
	}
	if len(fullOther) != 0 {
		t.Fatalf("full read under foreign tenant saw %d findings, want 0", len(fullOther))
	}
	missing := context.Background()
	if _, err := repo.ListPublishableForReport(missing, eid); err == nil {
		t.Fatal("narrow read without a tenant context must fail")
	}
	if _, err := repo.ListPublishableByEngagement(missing, eid); err == nil {
		t.Fatal("full read without a tenant context must fail")
	}
}

// TestReportFindingParityCloudObservation pins the active cloud-observation
// EXISTS on both reads: a cloud_posture finding whose observation was
// deactivated by a later complete reconcile, and one never observed, are
// withheld; the still-observed one is published.
func TestReportFindingParityCloudObservation(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	eid := shared.ID("rfp-c-" + randHex(t))
	e, err := engagement.New(eid, "shared", "report-parity-cloud", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", eid, "DELETE FROM cspm_observations WHERE engagement_id=$1")
	seedReportFindings(t, ectx, pool, repo, "shared", eid, []reportFindingFixture{
		{id: "cl-inactive", title: "Cloud inactive", kind: finding.KindCloudPosture, status: finding.StatusOpen, dedup: "d-1"},
		{id: "cl-active", title: "Cloud active", kind: finding.KindCloudPosture, status: finding.StatusOpen, dedup: "d-2"},
		{id: "cl-unobserved", title: "Cloud unobserved", kind: finding.KindCloudPosture, status: finding.StatusOpen, dedup: "d-3"},
	})
	// The first complete reconcile observes both; the second no longer sees
	// cl-inactive, so its observation row stays but turns inactive.
	store := NewCloudObservationStore(pool)
	for _, observed := range [][]shared.ID{{"cl-inactive", "cl-active"}, {"cl-active"}} {
		if err := store.ReconcileCloudObservations(ectx, "shared", eid, "cspm-probe", shared.ID("ev-1"), nil, observed, nil, true); err != nil {
			t.Fatalf("reconcile cloud observations: %v", err)
		}
	}
	var inactiveRows int
	if err := WithContextTenant(ectx, pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ectx, `SELECT count(*) FROM cspm_observations
			WHERE engagement_id=$1 AND object_id='cl-inactive' AND NOT active`, eid.String()).Scan(&inactiveRows)
	}); err != nil {
		t.Fatalf("count inactive observations: %v", err)
	}
	if inactiveRows != 1 {
		t.Fatalf("cl-inactive has %d inactive observation rows, want 1", inactiveRows)
	}

	for _, name := range []string{"ListPublishableByEngagement", "ListPublishableForReport"} {
		var got []shared.ID
		var err error
		switch name {
		case "ListPublishableByEngagement":
			var fs []finding.Finding
			fs, err = repo.ListPublishableByEngagement(ectx, eid)
			for _, f := range fs {
				got = append(got, f.ID)
			}
		case "ListPublishableForReport":
			var fs []finding.Finding
			fs, err = repo.ListPublishableForReport(ectx, eid)
			for _, f := range fs {
				got = append(got, f.ID)
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(got, []shared.ID{"cl-active"}) {
			t.Fatalf("%s = %v, want [cl-active]", name, got)
		}
	}
}

// TestReportFindingParityOptionalNulls pins that a row with NULL optional columns
// (dedup_key, data_flow and every column added later with a default) scans to the
// same zero values on both reads, so the narrow projection's COALESCE defaults match.
func TestReportFindingParityOptionalNulls(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	eid := shared.ID("rfp-n-" + randHex(t))
	e, err := engagement.New(eid, "shared", "report-parity-nulls", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", eid)
	if err := WithContextTenant(ectx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ectx, `INSERT INTO findings (id, tenant_id, engagement_id, title, status, kind, dedup_key)
			VALUES ('ro-null', 'shared', $1, 'Minimal row', 'open', 'manual', NULL)`, eid.String())
		return err
	}); err != nil {
		t.Fatalf("seed minimal row: %v", err)
	}

	full, err := repo.ListPublishableByEngagement(ectx, eid)
	if err != nil {
		t.Fatalf("full read: %v", err)
	}
	narrow, err := repo.ListPublishableForReport(ectx, eid)
	if err != nil {
		t.Fatalf("narrow read: %v", err)
	}
	if !slices.Equal(reportFindingIDs(narrow), []shared.ID{"ro-null"}) {
		t.Fatalf("ordered IDs = %v, want [ro-null]", reportFindingIDs(narrow))
	}
	if !slices.EqualFunc(full, narrow, sameReportFinding) {
		t.Fatalf("narrow findings differ from full findings for NULL optional columns: full=%+v narrow=%+v", full, narrow)
	}
}

// TestReportFindingParityOtherEngagement pins that the narrow read never leaks a
// neighbouring engagement's findings in the same tenant.
func TestReportFindingParityOtherEngagement(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	eids := []shared.ID{shared.ID("rfp-e1-" + randHex(t)), shared.ID("rfp-e2-" + randHex(t))}
	for i, eid := range eids {
		e, err := engagement.New(eid, "shared", "report-parity-neighbour", "", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
			t.Fatalf("create engagement %d: %v", i, err)
		}
		cleanupReportFixture(t, pool, "shared", eid)
	}
	seedReportFindings(t, ectx, pool, repo, "shared", eids[0], []reportFindingFixture{
		{id: "re-1", title: "First engagement", kind: finding.KindManual, status: finding.StatusOpen, dedup: "d-1"},
	})
	seedReportFindings(t, ectx, pool, repo, "shared", eids[1], []reportFindingFixture{
		{id: "re-2", title: "Second engagement", kind: finding.KindManual, status: finding.StatusOpen, dedup: "d-1"},
	})

	for i, eid := range eids {
		full, err := repo.ListPublishableByEngagement(ectx, eid)
		if err != nil {
			t.Fatalf("full read %d: %v", i, err)
		}
		narrow, err := repo.ListPublishableForReport(ectx, eid)
		if err != nil {
			t.Fatalf("narrow read %d: %v", i, err)
		}
		want := [][]shared.ID{{"re-1"}, {"re-2"}}[i]
		if !slices.Equal(reportFindingIDs(narrow), want) {
			t.Fatalf("engagement %d narrow IDs = %v, want %v", i, reportFindingIDs(narrow), want)
		}
		if !slices.EqualFunc(full, narrow, sameReportFinding) {
			t.Fatalf("engagement %d narrow findings differ from full", i)
		}
	}
}

// TestReportFindingParityMalformedTrace pins that a corrupt stored data_flow
// fails both reads identically, before any publishability filtering, so a bad
// row can never silently vanish from a report.
func TestReportFindingParityMalformedTrace(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	eid := shared.ID("rfp-m-" + randHex(t))
	e, err := engagement.New(eid, "shared", "report-parity-trace", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", eid)
	if err := WithContextTenant(ectx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ectx, `INSERT INTO findings (id, tenant_id, engagement_id, title, status, kind, dedup_key, data_flow)
			VALUES ('rfp-bad', 'shared', $1, 'bad trace', 'open', 'manual', 'd-bad', '{"flow":"unknown-field"}')`, eid.String())
		return err
	}); err != nil {
		t.Fatalf("seed bad row: %v", err)
	}
	if _, err := repo.ListByEngagement(ectx, eid); err == nil {
		t.Fatal("full read accepted a malformed data_flow")
	}
	if _, err := repo.ListPublishableForReport(ectx, eid); err == nil {
		t.Fatal("narrow read accepted a malformed data_flow")
	}
}

// TestReportFindingParityMalformedSourceLocation pins that a corrupt stored
// source_location fails both reads identically, mirroring the malformed-trace
// contract above. The narrow projection must decode and validate the column
// even though no renderer consumes it, so a bad row can never vanish from only
// one of the two reads.
func TestReportFindingParityMalformedSourceLocation(t *testing.T) {
	pool, _ := ownershipTestDatabase(t, 0, nil)
	repo := NewFindingRepository(pool)
	seedReportTenant(t, pool, "shared")
	ectx := shared.WithTenant(context.Background(), "shared")
	eid := shared.ID("rfp-s-" + randHex(t))
	e, err := engagement.New(eid, "shared", "report-parity-location", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	cleanupReportFixture(t, pool, "shared", eid)
	// source_location that Validate rejects: traversal in the file path.
	if err := WithContextTenant(ectx, pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ectx, `INSERT INTO findings (id, tenant_id, engagement_id, title, status, kind, dedup_key, source_location)
			VALUES ('rfp-bad-loc', 'shared', $1, 'bad location', 'open', 'manual', 'd-bad', '{"file":"../escape.tf","start_line":1,"end_line":1}')`, eid.String())
		return err
	}); err != nil {
		t.Fatalf("seed bad row: %v", err)
	}
	if _, err := repo.ListByEngagement(ectx, eid); err == nil {
		t.Fatal("full read accepted a malformed source_location")
	}
	if _, err := repo.ListPublishableForReport(ectx, eid); err == nil {
		t.Fatal("narrow read accepted a malformed source_location")
	}
}

// TestReportFindingRealRole runs both report reads through a pool logged in as a
// NOSUPERUSER NOBYPASSRLS role, so the tenant isolation of the narrow read is
// exercised by row-level security and not only by the engagement ID: every other
// report test connects as the postgres superuser, which bypasses RLS entirely.
// The fixtures seed as the superuser; the runtime role only reads and cleans up.
func TestReportFindingRealRole(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	adminPool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// t.Cleanup, not defer: the fixture cleanups below use this pool, and Go runs
	// deferred closes before t.Cleanup callbacks (the hazard aup_audit_test.go
	// documents). Registered first, so LIFO closes it after every other cleanup.
	t.Cleanup(adminPool.Close)

	role := uniqueProbeRole(t, dsn, "report_finding_runtime")
	runtimePool, err := runtimeAUPPool(ctx, adminPool, dsn, role)
	if err != nil {
		t.Fatalf("runtime role setup: %v", err)
	}
	defer runtimePool.Close()
	// runtimeAUPPool grants only audit_log; the report reads touch findings,
	// engagements, tenants and cspm_observations.
	if _, err := adminPool.Exec(ctx, "GRANT SELECT ON findings, engagements, tenants, cspm_observations TO "+role); err != nil {
		t.Fatalf("runtime role grants: %v", err)
	}
	// The assertions below are vacuous unless the connected role really is
	// constrained by RLS: superuser and BYPASSRLS both bypass it entirely.
	var super, bypass bool
	if err := runtimePool.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&super, &bypass); err != nil {
		t.Fatalf("inspect runtime role: %v", err)
	}
	if super || bypass {
		t.Fatalf("runtime role %s bypasses RLS (super=%v bypass=%v); assertions would be vacuous", role, super, bypass)
	}
	if err := CheckRLSRuntimeRole(ctx, runtimePool); err != nil {
		t.Fatalf("runtime role must satisfy the RLS runtime guard: %v", err)
	}

	repo := NewFindingRepository(runtimePool)
	tenant, other := shared.ID("rfp-role-a"), shared.ID("rfp-role-b")
	ectx, otherCtx := shared.WithTenant(ctx, tenant), shared.WithTenant(ctx, other)
	for _, tn := range []shared.ID{tenant, other} {
		seedReportTenant(t, adminPool, tn)
	}
	// The shared test database outlives one run, so fixture IDs must be unique
	// per run: a leftover row from an aborted run must never collide on the
	// findings primary key.
	prefix := "rr" + randHex(t)
	eid := shared.ID("rfp-role-" + randHex(t))
	e, err := engagement.New(eid, tenant, "report-parity-real-role", "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(adminPool).Create(ectx, e); err != nil {
		t.Fatalf("create engagement: %v", err)
	}
	// Cleanup also runs on failure, and drops the role (uniqueProbeRole) plus all
	// fixture rows. cspm_observations first; findings/engagements/tenants last.
	cleanupReportFixture(t, adminPool, tenant, eid, "DELETE FROM cspm_observations WHERE engagement_id=$1")
	seedReportFindings(t, ectx, adminPool, NewFindingRepository(adminPool), tenant, eid, []reportFindingFixture{
		{id: shared.ID(prefix + "-1"), title: "Owned eligible", kind: finding.KindManual, status: finding.StatusConfirmed, evidenceScore: 90, dedup: "d-1"},
		{id: shared.ID(prefix + "-2"), title: "Owned withheld", kind: finding.KindExploitation, status: finding.StatusConfirmed, evidenceScore: 10, proposedBy: "agent:r", dedup: "d-2"},
		{id: shared.ID(prefix + "-3"), title: "Cloud located", kind: finding.KindCloudPosture, status: finding.StatusOpen, dataFlow: reportTieDataFlow(), dedup: "d-3"},
		{id: shared.ID(prefix + "-4"), title: "Cloud no longer observed", kind: finding.KindCloudPosture, status: finding.StatusOpen, dedup: "d-4"},
	})
	// Both cloud findings are observed, then a later complete reconcile drops
	// the fourth, leaving its observation inactive: the cloud_posture EXISTS
	// must withhold it on both reads.
	store := NewCloudObservationStore(adminPool)
	evidenceID := shared.ID("ev-" + randHex(t))
	for _, observed := range [][]shared.ID{{shared.ID(prefix + "-3"), shared.ID(prefix + "-4")}, {shared.ID(prefix + "-3")}} {
		if err := store.ReconcileCloudObservations(ectx, tenant, eid, "cspm-probe", evidenceID, nil, observed, nil, true); err != nil {
			t.Fatalf("reconcile cloud observations: %v", err)
		}
	}

	full, err := repo.ListPublishableByEngagement(ectx, eid)
	if err != nil {
		t.Fatalf("full read under runtime role: %v", err)
	}
	narrow, err := repo.ListPublishableForReport(ectx, eid)
	if err != nil {
		t.Fatalf("narrow read under runtime role: %v", err)
	}
	wantIDs := []shared.ID{shared.ID(prefix + "-1"), shared.ID(prefix + "-3")}
	if !slices.Equal(reportFindingIDs(narrow), wantIDs) {
		t.Fatalf("narrow IDs = %v, want %v", reportFindingIDs(narrow), wantIDs)
	}
	// Both reads agree with each other and carry the same report-relevant values;
	// the unpublishable -2 and the no longer observed -4 are absent from both.
	if !slices.EqualFunc(full, narrow, sameReportFinding) {
		t.Fatalf("narrow findings differ from full findings under the runtime role: full=%+v narrow=%+v", full, narrow)
	}
	// The cloud_posture finding must round-trip its stored trace identically on
	// both reads; the EXISTS decision above already proved parity of the gate.
	cloudID := shared.ID(prefix + "-3")
	for _, fs := range [][]finding.Finding{full, narrow} {
		for _, f := range fs {
			if f.ID != cloudID {
				continue
			}
			if !finding.EqualDataFlowTrace(f.DataFlow, reportTieDataFlow()) {
				t.Fatalf("cloud finding trace mismatch: %+v", f.DataFlow)
			}
		}
	}

	// Another tenant's context with the same engagement ID: both reads return the
	// same empty result under the runtime role's RLS, leaking nothing.
	for name, read := range map[string]func(context.Context) ([]finding.Finding, error){
		"full":   func(c context.Context) ([]finding.Finding, error) { return repo.ListPublishableByEngagement(c, eid) },
		"narrow": func(c context.Context) ([]finding.Finding, error) { return repo.ListPublishableForReport(c, eid) },
	} {
		got, err := read(otherCtx)
		if err != nil {
			t.Fatalf("%s read under foreign tenant: %v", name, err)
		}
		if len(got) != 0 {
			t.Fatalf("%s read under foreign tenant saw %d findings, want 0", name, len(got))
		}
	}
	// A malformed stored source_location is refused by both reads under the role.
	if err := WithContextTenant(ectx, adminPool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ectx, `INSERT INTO findings (id, tenant_id, engagement_id, title, status, kind, dedup_key, source_location)
			VALUES ($3, $2, $1, 'bad location', 'open', 'manual', 'd-bad', '{"file":"../escape.tf","start_line":1,"end_line":1}')`,
			eid.String(), tenant.String(), prefix+"-bad")
		return err
	}); err != nil {
		t.Fatalf("seed bad location row: %v", err)
	}
	if _, err := repo.ListPublishableByEngagement(ectx, eid); err == nil {
		t.Fatal("full read under runtime role accepted a malformed source_location")
	}
	if _, err := repo.ListPublishableForReport(ectx, eid); err == nil {
		t.Fatal("narrow read under runtime role accepted a malformed source_location")
	}
}
