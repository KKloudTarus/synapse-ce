package postgres

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/httpapi"
	"github.com/KKloudTarus/synapse-ce/internal/domain/authz"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/user"
	render "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aup"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

type reviewEvidence struct{ ledger *evidence.Service }

func (r reviewEvidence) ReportInsight(ctx context.Context, id shared.ID) (ports.ReportInsight, error) {
	v, exhibits, err := r.ledger.VerifyForReport(ctx, id)
	return ports.ReportInsight{EvidenceIntact: v.Intact, EvidenceHead: v.Head, EvidenceCount: v.Verified, VerifiedExhibits: exhibits}, err
}

func TestJudgmentReviewRecovery(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	clock := aupTestClock{now: time.Now().UTC().Truncate(time.Microsecond)}
	ids := &postgresLineageIDs{prefix: rand.Text()}
	const reviewer = "human:reviewer"
	token := rand.Text()
	policy := aup.NewService(NewAUPStore(f.runtime), f.audit, clock, "review")
	if err := policy.Accept(ctx, reviewer, "review"); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"accept", "verify"} {
		for _, fault := range []string{"healthy", "seal", "delivery", "reply"} {
			t.Run(route+"/"+fault, func(t *testing.T) {
				eid := ids.NewID()
				eng, err := engagement.New(eid, "", "review-recovery", "", clock.Now())
				if err != nil {
					t.Fatal(err)
				}
				if err := NewEngagementRepository(f.admin).Create(ctx, eng); err != nil {
					t.Fatal(err)
				}
				var claim judgment.Claim = judgment.RiskNarrativeClaim{Drivers: []string{"kev"}, Priority: 1}
				capability, kind, action := judgment.CapRiskNarrative, analysis.AcceptedEvidenceKind, ports.JudgmentAcceptedAction
				body := `{"version":1}`
				if route == "verify" {
					claim = judgment.ReachabilityClaim{Reachable: "not_reachable", Tier: "tier-1.5", Confidence: 90}
					capability, kind, action = judgment.CapReachability, analysis.VerdictEvidenceKind, "judgment.verdict"
					body = `{"version":1,"score":80,"rationale":"reviewed"}`
				}
				var store *JudgmentRepository
				var service *analysis.Service
				var reports *report.Service
				var handler http.Handler
				var pool *pgxpool.Pool
				open := func() {
					t.Helper()
					if pool != nil {
						pool.Close()
					}
					fresh, err := pgxpool.NewWithConfig(ctx, f.runtime.Config())
					if err != nil {
						t.Fatal(err)
					}
					pool = fresh
					audit := NewAuditLog(pool)
					ledger, err := evidence.NewService(NewEvidenceStore(pool), nil, audit, clock, ids)
					if err != nil {
						t.Fatal(err)
					}
					store = NewJudgmentRepository(pool)
					service, err = analysis.NewService(store, ledger, audit, clock, ids)
					if err != nil {
						t.Fatal(err)
					}
					repo := NewEngagementRepository(pool)
					reports = report.NewService(repo, NewFindingRepository(pool), nil, ledger, render.NewRenderer(), reviewEvidence{ledger}, clock, "test")
					reports.RegisterFormat(report.FormatHTML, render.NewHTMLRenderer())
					reports.SetJudgments(store)
					auth := httpapi.NewAuthenticator(func(_ context.Context, presented string) (httpapi.Principal, error) {
						if presented != token {
							return httpapi.Principal{}, authz.ErrCredentialInvalid
						}
						return httpapi.Principal{ID: reviewer, TenantID: shared.DefaultTenant.String(), Role: string(user.RoleReviewer)}, nil
					})
					router := httpapi.NewRouter(slog.New(slog.DiscardHandler), auth, enguc.NewService(repo, clock, ids, audit), nil, aup.NewService(NewAUPStore(pool), audit, clock, "review"), nil, nil, reports, ledger, nil, nil, nil, nil, nil, nil, nil)
					router.SetJudgments(service)
					handler = router.Handler()
				}
				open()
				defer func() { pool.Close() }()
				j, err := service.Propose(ctx, "agent:proposer", eid, capability, judgment.SubjectFinding, "f1", claim)
				if err != nil {
					t.Fatal(err)
				}
				request := func(drop bool, want int) {
					t.Helper()
					sendReviewRequest(t, handler, token, eid, j.ID, route, body, drop, want)
				}
				type decision struct {
					seal         shared.ID
					hash, digest string
				}
				read := func(committed, pending bool) decision {
					t.Helper()
					current, err := store.GetByID(ctx, eid, j.ID)
					if err != nil {
						t.Fatal(err)
					}
					state, version, proofs, events := judgment.StateProposed, 1, 1, 0
					if committed {
						state, version, proofs = judgment.StateConfirmed, 2, 2
						if !pending {
							events = 1
						}
					}
					if current.State != state || current.Version != version || current.ID != j.ID {
						t.Fatalf("decision %s v%d, want %s v%d", current.State, current.Version, state, version)
					}
					if committed && route == "verify" && (current.VerifiedBy != reviewer || current.EvidenceScore != 80 || current.VerdictRationale != "reviewed") {
						t.Fatal("verdict identity changed")
					}
					seals, err := NewEvidenceStore(pool).ListByEngagement(ctx, eid)
					if err != nil || len(seals) != proofs || seals[0].Kind != analysis.ProposedEvidenceKind || seals[0].CreatedBy != "agent:proposer" {
						t.Fatalf("seals=%d want %d: %v", len(seals), proofs, err)
					}
					html, _, digest, err := reports.Render(ctx, shared.DefaultTenant, eid, report.Options{Format: report.FormatHTML})
					if err != nil {
						t.Fatal(err)
					}
					projected := bytes.Contains(html, []byte("finding:f1: priority 1, drivers kev."))
					if len(html) == 0 || digest == "" || projected != (committed && route == "accept") {
						t.Fatalf("projection=%v committed=%v", projected, committed)
					}
					var obligations, delivered int
					if err := f.admin.QueryRow(ctx, `SELECT count(*),count(completed_at) FROM judgment_verdict_audit_status WHERE judgment_id=$1`, j.ID.String()).Scan(&obligations, &delivered); err != nil || obligations != version-1 || delivered != events {
						t.Fatalf("obligations=%d delivered=%d: %v", obligations, delivered, err)
					}
					var count int
					if err := f.admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE target=$1 AND action=$2`, j.ID.String(), action).Scan(&count); err != nil || count != events {
						t.Fatalf("events=%d want %d: %v", count, events, err)
					}
					t.Logf("state=%s v%d seals=%d pending=%v events=%d projected=%v", state, version, len(seals), pending, events, projected)
					if !committed {
						return decision{digest: digest}
					}
					seal := seals[1]
					var payload struct {
						ID         string `json:"judgment_id"`
						AcceptedBy string `json:"accepted_by"`
						Verifier   string `json:"verifier"`
					}
					if err := json.Unmarshal(seal.Content, &payload); err != nil || payload.ID != j.ID.String() || seal.CreatedBy != reviewer || seal.Kind != kind || seal.ID.IsZero() || seal.Hash == "" {
						t.Fatalf("review seal mismatch: %v", err)
					}
					if route == "accept" && payload.AcceptedBy != reviewer || route == "verify" && payload.Verifier != reviewer {
						t.Fatal("sealed reviewer changed")
					}
					var key, link string
					err = f.admin.QueryRow(ctx, `SELECT metadata->>'idempotency_key',COALESCE(metadata->>'evidence_id','') FROM judgment_verdict_audit_status WHERE tenant_id=$1 AND engagement_id=$2 AND judgment_id=$3 AND target=$3 AND version=2 AND actor=$4 AND action=$5`, shared.DefaultTenant.String(), eid.String(), j.ID.String(), reviewer, action).Scan(&key, &link)
					if err != nil || key != action+":"+j.ID.String()+":2" || route == "accept" && link != seal.ID.String() {
						t.Fatalf("outbox identity mismatch: %v", err)
					}
					if events == 1 {
						err = f.admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1 AND target=$2 AND actor=$3 AND action=$4 AND metadata->>'idempotency_key'=$5 AND COALESCE(metadata->>'evidence_id','')=$6`, shared.DefaultTenant.String(), j.ID.String(), reviewer, action, key, link).Scan(&count)
						if err != nil || count != 1 {
							t.Fatalf("event identity mismatch: count=%d err=%v", count, err)
						}
					}
					t.Logf("reviewer=%s judgment=%s version=%d seal=%s report=%s", reviewer, j.ID, version, seal.ID, digest)
					return decision{seal.ID, seal.Hash, digest}
				}
				before := read(false, false)
				// Each constraint rejects just one write stage in this disposable database.
				table, condition := "", ""
				switch fault {
				case "seal":
					table, condition = "evidence", "kind NOT IN ('judgment_accepted','judgment_verdict')"
				case "delivery":
					table, condition = "audit_log", "action NOT IN ('judgment.accepted','judgment.verdict')"
				}
				if table != "" {
					if _, err := f.admin.Exec(ctx, "ALTER TABLE "+table+" ADD CONSTRAINT review_interruption CHECK ("+condition+") NOT VALID"); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if _, err := f.admin.Exec(ctx, "ALTER TABLE "+table+" DROP CONSTRAINT IF EXISTS review_interruption"); err != nil {
							t.Error(err)
						}
					})
					request(false, http.StatusInternalServerError)
				} else {
					request(fault == "reply", http.StatusOK)
				}
				saved := read(fault != "seal", fault == "delivery")
				open()
				if after := read(fault != "seal", fault == "delivery"); after != saved {
					t.Fatal("decision changed after restart")
				}
				if table != "" {
					if _, err := f.admin.Exec(ctx, "ALTER TABLE "+table+" DROP CONSTRAINT review_interruption"); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "seal" {
					if saved != before {
						t.Fatal("early failure changed the proposal")
					}
					request(false, http.StatusOK)
					saved = read(true, false)
				}
				// Gated judgments preserve the existing rejection of a second verdict.
				retry := http.StatusOK
				if route == "verify" {
					retry = http.StatusBadRequest
				}
				request(false, retry)
				if after := read(true, fault == "delivery" && route == "verify"); after != saved {
					t.Fatal("retry changed the committed decision")
				}
				recovery, err := analysis.NewGovernanceReconciler(store, NewAuditLog(pool))
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if ready, err := recovery.Reconcile(ctx, eid); err != nil || !ready {
						t.Fatalf("reconcile: ready=%v err=%v", ready, err)
					}
					if read(true, false) != saved {
						t.Fatal("recovery changed the committed decision")
					}
				}
			})
		}
	}
}

func sendReviewRequest(t *testing.T, handler http.Handler, token string, eid, jid shared.ID, route, body string, drop bool, want int) {
	ctx := t.Context()
	t.Helper()
	h := handler
	status := make(chan int, 1)
	if drop {
		// Suppress only the reply after the actual handler has finished.
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, r)
			status <- recorder.Code
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		})
	}
	server := httptest.NewServer(h)
	defer server.Close()
	path := fmt.Sprintf("%s/api/v1/engagements/%s/judgments/%s/%s", server.URL, eid, jid, route)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := server.Client().Do(req)
	if drop {
		if res != nil {
			res.Body.Close()
			t.Fatalf("reply reached client: %d", res.StatusCode)
		}
		if !errors.Is(err, io.EOF) {
			t.Fatalf("lost reply: %v", err)
		}
		select {
		case code := <-status:
			if code != want {
				t.Fatalf("server returned %d, want %d", code, want)
			}
			t.Logf("server=%d client=EOF", code)
		default:
			t.Fatal("handler did not finish")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		t.Fatalf("HTTP %d, want %d", res.StatusCode, want)
	}
	if want == http.StatusOK {
		var result struct {
			ID      shared.ID
			Version int
			State   judgment.State
		}
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil || result.ID != jid || result.Version != 2 || result.State != judgment.StateConfirmed {
			t.Fatalf("response %+v: %v", result, err)
		}
	}
	t.Logf("HTTP %d", res.StatusCode)
}
