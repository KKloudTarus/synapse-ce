package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	ownershipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ownership"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/jackc/pgx/v5"
)

type ownershipServiceClock struct{ at time.Time }

func (c ownershipServiceClock) Now() time.Time { return c.at }

func TestOwnershipServiceAuditFailureRollsBack(t *testing.T) {
	f := newOwnershipFixture(t)
	svc, err := ownershipuc.NewService(f.repo, f.repo, NewFindingRepository(f.pool), NewTenantTransactionRunner(f.pool), NewAuditLog(f.pool), ownershipServiceClock{f.at}, &ownershipTestIDs{}, "observe", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ddl.Exec(`CREATE FUNCTION ownership_api_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END; $$; CREATE TRIGGER ownership_api_audit_failure BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION ownership_api_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveTeam(f.ctx, "alice", "pay", ownershipuc.TeamInput{Slug: "pay", Name: "Changed", Revision: 1}); err == nil {
		t.Fatal("admin audit failure ignored")
	}
	team, err := f.repo.GetTeam(f.ctx, "pay")
	if err != nil || team.Revision != 1 || team.Name != "pay" {
		t.Fatalf("partial team update: %+v %v", team, err)
	}
	if err := svc.Member(f.ctx, "alice", "ops", "alice", 1, false); err == nil {
		t.Fatal("membership audit failure ignored")
	}
	team, err = f.repo.GetTeam(f.ctx, "ops")
	members, membersErr := f.repo.ListMembers(f.ctx, "ops", "", 200)
	if err != nil || membersErr != nil || team.Revision != 1 || len(members) != 1 || members[0].UserID != "bob" {
		t.Fatalf("partial membership: %+v %+v %v %v", team, members, err, membersErr)
	}
	if _, err := svc.SetLegacyAssignee(f.ctx, "own-a-eng", "own-a-legacy", "", "alice", 1); err == nil {
		t.Fatal("legacy clear audit failure ignored")
	}
	cur, err := f.repo.GetAssignment(f.ctx, "own-a-eng", "own-a-legacy")
	if err != nil || cur.FindingVersion != 1 || cur.FindingAssignee != "Old owner" || cur.Assignment.Revision != 0 {
		t.Fatalf("partial legacy clear: %+v %v", cur, err)
	}
	for _, table := range []string{"ownership_decisions", "ownership_intents", "audit_log"} {
		if err := WithTenant(f.ctx, f.pool, "own-a", func(tx pgx.Tx) error {
			var n int
			if err := tx.QueryRow(f.ctx, `SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("partial %s: %d", table, n)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.ddl.Exec(`DROP TRIGGER ownership_api_audit_failure ON audit_log; DROP FUNCTION ownership_api_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	updated, err := svc.SetLegacyAssignee(f.ctx, "own-a-eng", "own-a-legacy", "", "alice", 1)
	if err != nil || updated.Version != 2 || updated.Assignee != "" {
		t.Fatalf("retry clear: %+v %v", updated, err)
	}
	if _, err := svc.SetLegacyAssignee(f.ctx, "own-a-eng", "own-a-legacy", "ignored", "alice", 1); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale clear retry: %v", err)
	}
	history, err := f.repo.ListDecisions(f.ctx, "own-a-eng", "own-a-legacy", ports.OwnershipHistoryCursor{Limit: 200})
	if err != nil || len(history) != 1 || history[0].After.Mode != "manual" || history[0].After.ManualGeneration != 1 {
		t.Fatalf("retry history: %+v %v", history, err)
	}
}

func TestLegacyAssigneePickerIDPublishesPersonalInbox(t *testing.T) {
	f := newOwnershipFixture(t)
	svc, err := ownershipuc.NewService(f.repo, f.repo, NewFindingRepository(f.pool), NewTenantTransactionRunner(f.pool), NewAuditLog(f.pool), ownershipServiceClock{f.at}, &ownershipTestIDs{}, "observe", true)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := svc.SetLegacyAssignee(f.ctx, "own-a-eng", "own-a-legacy", "bob", "alice", 1)
	if err != nil || updated.AssigneeUserID != "bob" {
		t.Fatalf("picker assignment did not return canonical ID: %+v %v", updated, err)
	}
	var afterID string
	if err := WithTenant(f.ctx, f.pool, "own-a", func(tx pgx.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT payload->'after'->>'assignee_id' FROM ownership_decisions
			WHERE tenant_id='own-a' AND finding_id='own-a-legacy'`).Scan(&afterID)
	}); err != nil || afterID != "bob" {
		t.Fatalf("decision lost canonical assignee %q: %v", afterID, err)
	}
	source := NewNotificationSource(f.pool, NewNotificationRepository(f.pool), time.Minute)
	if err := WithTenant(f.ctx, f.pool, "own-a", func(tx pgx.Tx) error {
		_, err := source.pollOwnership(f.ctx, tx, "own-a", 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := WithTenant(f.ctx, f.pool, "own-a", func(tx pgx.Tx) error {
		return tx.QueryRow(f.ctx, `SELECT count(*) FROM user_notifications
			WHERE tenant_id='own-a' AND user_id='bob' AND event_type='finding.ownership_changed'`).Scan(&count)
	}); err != nil || count != 1 {
		t.Fatalf("assignee received %d inbox rows: %v", count, err)
	}
	current, err := f.repo.GetAssignment(f.ctx, "own-a-eng", "own-a-legacy")
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.repo.ApplyAssignment(f.ctx, ports.OwnershipMutation{
		EngagementID: "own-a-eng", FindingID: "own-a-legacy", Actor: "alice",
		Kind: "transfer", Key: "transfer-to-ops", DecisionID: "decision-transfer-to-ops",
		TeamID: "ops", AssigneeID: "bob", LegacyAssignee: "bob",
		ExpectedFindingVersion: current.FindingVersion, ExpectedRevision: current.Assignment.Revision,
		ExpectedManualGeneration: current.Assignment.ManualGeneration, Notify: true, At: f.at.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	// The picker can search all tenant users, but a selected ID outside the
	// current team must fail instead of succeeding as an unbound legacy label.
	if _, err := svc.SetLegacyAssignee(f.ctx, "own-a-eng", "own-a-legacy", "alice", "alice", current.FindingVersion+1); err == nil {
		t.Fatal("out-of-team picker selection was accepted without routing")
	}
}

// The inbox reads what the DAST proof review needs, also for rows stored without a key.
func TestOwnershipInboxReadsFindingIdentity(t *testing.T) {
	f := newOwnershipFixture(t)
	scan, err := finding.NewDAST("own-a-dast", "own-a-eng", finding.DASTInput{CWE: "CWE-79", Location: "https://app.test/", Rule: "xss", Source: "first_party", Fingerprint: "fp"}, f.at)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewFindingRepository(f.pool).Upsert(f.ctx, []finding.Finding{scan}); err != nil {
		t.Fatal(err)
	}
	if err := WithTenant(f.ctx, f.pool, "own-a", func(tx pgx.Tx) error {
		_, err := tx.Exec(f.ctx, `UPDATE findings SET dedup_key=NULL WHERE id='own-a-legacy'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	page, err := f.repo.OwnershipInbox(f.ctx, ports.OwnershipInboxFilter{EngagementID: "own-a-eng", Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]ports.OwnershipInboxItem{}
	for _, item := range page.Items {
		got[item.ID] = item
	}
	if item := got[scan.ID]; item.DedupKey != scan.DedupKey || item.CWE != scan.CWE || item.Title != scan.Title {
		t.Errorf("DAST row = %+v", item)
	}
	if item, ok := got["own-a-legacy"]; !ok || item.DedupKey != "" {
		t.Errorf("row without a key = %+v, %v", item, ok)
	}
}
