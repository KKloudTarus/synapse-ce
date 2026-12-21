package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/mcpserver"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

const readbackToken = "readback-token"

// readbackFixture is one tenant's engagement with one finding and one evidence metadata row.
type readbackFixture struct {
	tenant     shared.ID
	engagement shared.ID
	findingID  shared.ID
	title      string
	evidenceID shared.ID
	evidenceH  string
}

// runtimePool connects as a fresh NOSUPERUSER NOBYPASSRLS login role, the posture production
// requires, so row-level security actually filters every read the MCP server makes.
func runtimePool(t *testing.T, ctx context.Context, admin *pgxpool.Pool, dsn string) *pgxpool.Pool {
	t.Helper()
	role := fmt.Sprintf("mcp_readback_%d", time.Now().UnixNano())
	for _, stmt := range []string{
		"CREATE ROLE " + role + " LOGIN PASSWORD 'readback-password' NOSUPERUSER NOBYPASSRLS",
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("runtime role setup %q: %v", stmt, err)
		}
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = "readback-password"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect runtime role: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		bg := context.Background()
		_, _ = admin.Exec(bg, "DROP OWNED BY "+role)
		_, _ = admin.Exec(bg, "DROP ROLE IF EXISTS "+role)
	})
	if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
		t.Fatalf("runtime role must enforce RLS: %v", err)
	}
	return pool
}

func seedReadback(t *testing.T, ctx context.Context, admin *pgxpool.Pool, tenant shared.ID, suffix string, withRecords bool) readbackFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := admin.Exec(ctx, `INSERT INTO tenants(id, name) VALUES ($1,$1) ON CONFLICT DO NOTHING`, tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	fx := readbackFixture{tenant: tenant, engagement: shared.ID("eng-" + suffix)}
	e, err := engagement.New(fx.engagement, tenant, "readback "+suffix, "client", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewEngagementRepository(admin).Create(ctx, e); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	if !withRecords {
		return fx
	}
	tctx := shared.WithTenant(ctx, tenant)
	fx.findingID, fx.title = shared.ID("fnd-"+suffix), "stored finding "+suffix
	f, err := finding.NewManual(fx.findingID, fx.engagement, finding.ManualInput{Title: fx.title, Severity: shared.SeverityHigh}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.NewFindingRepository(admin).Upsert(tctx, []finding.Finding{f}); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	evSvc, err := evidenceuc.NewService(postgres.NewEvidenceStore(admin), nil, postgres.NewAuditLog(admin), idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evSvc.SealForFinding(tctx, fx.engagement, fx.findingID, "manual_note", []byte("evidence body "+suffix), "operator")
	if err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	fx.evidenceID, fx.evidenceH = ev.ID, ev.Hash
	return fx
}

// composeServer wires synapse-mcp the way main does: resolve the owner, build the catalog over the
// PostgreSQL stores, and bind the server to that owner. tenantOverride replaces the resolved owner
// to model a misbound server.
func composeServer(t *testing.T, ctx context.Context, pool *pgxpool.Pool, engagementID, tenantOverride shared.ID) (http.Handler, shared.ID) {
	t.Helper()
	owner, err := resolveEngagementOwner(ctx, postgres.NewEngagementRepository(pool), engagementID)
	if err != nil {
		t.Fatalf("resolve owner: %v", err)
	}
	if !tenantOverride.IsZero() {
		owner = tenantOverride
	}
	cat, judgments, err := buildCatalog(postgres.NewFindingRepository(pool), postgres.NewEvidenceStore(pool), postgres.NewAuditLog(pool), postgres.NewJudgmentRepository(pool), idgen.SystemClock{}, idgen.RandomID{})
	if err != nil || !judgments {
		t.Fatalf("build catalog: judgments=%v err=%v", judgments, err)
	}
	srv, err := mcpserver.New(cat, engagementID, readbackToken, "test", slog.New(slog.NewTextHandler(io.Discard, nil)), mcpserver.WithTenant(owner))
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), owner
}

// callTool runs one tools/call and returns the decoded payload text and the isError flag.
func callTool(t *testing.T, h http.Handler, name, args string) (string, bool) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+readbackToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d", name, rec.Code)
	}
	var out struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Result.Content) != 1 {
		t.Fatalf("%s: bad response %s (%v)", name, rec.Body.String(), err)
	}
	return out.Result.Content[0].Text, out.Result.IsError
}

type listedFindings struct {
	Findings []struct {
		ID       string `json:"id"`
		Title    string `json:"title"`
		Severity string `json:"severity"`
	} `json:"findings"`
	Total int `json:"total"`
}

type listedEvidence struct {
	Evidence []struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		FindingID string `json:"finding_id"`
		Hash      string `json:"hash"`
	} `json:"evidence"`
	Total int `json:"total"`
}

func readbackDB(t *testing.T) (context.Context, *pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN for the synapse-mcp PostgreSQL readback test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	if err := postgres.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	admin, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var super bool
	if err := admin.QueryRow(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil || !super {
		t.Skip("the readback test needs a superuser fixture role to create the runtime role")
	}
	return ctx, admin, runtimePool(t, ctx, admin, dsn)
}

// TestMCPOwnerReadbackAgainstPostgres is the owner-readback acceptance: three rounds of list_findings and
// list_evidence through the composed service, each reconciled with the stored record, then a
// standard proposal reconciled with its engagement and sealed evidence.
func TestMCPOwnerReadbackAgainstPostgres(t *testing.T) {
	ctx, admin, pool := readbackDB(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA, tenantB := shared.ID("mcp-rb-a-"+suffix), shared.ID("mcp-rb-b-"+suffix)
	a := seedReadback(t, ctx, admin, tenantA, "a-"+suffix, true)
	b := seedReadback(t, ctx, admin, tenantB, "b-"+suffix, true)

	h, owner := composeServer(t, ctx, pool, a.engagement, "")
	if owner != tenantA {
		t.Fatalf("resolved owner = %q, want %q", owner, tenantA)
	}

	successes := 0
	for round := 1; round <= 3; round++ {
		text, isErr := callTool(t, h, "list_findings", "{}")
		var lf listedFindings
		if isErr || json.Unmarshal([]byte(text), &lf) != nil {
			t.Fatalf("round %d list_findings isError=%v text=%s", round, isErr, text)
		}
		if lf.Total != 1 || len(lf.Findings) != 1 || lf.Findings[0].ID != a.findingID.String() ||
			lf.Findings[0].Title != a.title || lf.Findings[0].Severity != string(shared.SeverityHigh) {
			t.Fatalf("round %d list_findings = %+v, want only %s %q", round, lf, a.findingID, a.title)
		}
		successes++

		text, isErr = callTool(t, h, "list_evidence", "{}")
		var le listedEvidence
		if isErr || json.Unmarshal([]byte(text), &le) != nil {
			t.Fatalf("round %d list_evidence isError=%v text=%s", round, isErr, text)
		}
		if le.Total != 1 || len(le.Evidence) != 1 || le.Evidence[0].ID != a.evidenceID.String() ||
			le.Evidence[0].Hash != a.evidenceH || le.Evidence[0].FindingID != a.findingID.String() || le.Evidence[0].Kind != "manual_note" {
			t.Fatalf("round %d list_evidence = %+v, want only %s", round, le, a.evidenceID)
		}
		if strings.Contains(text, "evidence body") {
			t.Fatalf("round %d list_evidence exposed evidence content: %s", round, text)
		}
		successes++
	}
	if successes != 6 {
		t.Fatalf("reconciled list results = %d, want 6", successes)
	}

	// Tenant B holds its own finding and evidence; the lists above returned only A's records.
	var bRows int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM findings WHERE id=$1 AND tenant_id=$2`, b.findingID.String(), tenantB.String()).Scan(&bRows); err != nil || bRows != 1 {
		t.Fatalf("tenant B fixture rows = %d (%v), want 1", bRows, err)
	}

	text, isErr := callTool(t, h, "propose_critique", `{"subject_id":"`+a.findingID.String()+`","verdict":"sound","driver":"false_match","confidence":40}`)
	if isErr {
		t.Fatalf("propose_critique failed: %s", text)
	}
	var proposed struct {
		JudgmentID    string `json:"judgment_id"`
		State         string `json:"state"`
		EvidenceScore int    `json:"evidence_score"`
		Publishable   bool   `json:"publishable"`
	}
	if err := json.Unmarshal([]byte(text), &proposed); err != nil || proposed.JudgmentID == "" {
		t.Fatalf("proposal payload %s: %v", text, err)
	}
	if proposed.State != "proposed" || proposed.EvidenceScore != 0 || proposed.Publishable {
		t.Fatalf("proposal changed review authority: %+v", proposed)
	}
	var jTenant, jEngagement, jState, jSubject string
	var jScore int
	if err := admin.QueryRow(ctx, `SELECT tenant_id, engagement_id, state, evidence_score, subject_id FROM judgments WHERE id=$1`, proposed.JudgmentID).
		Scan(&jTenant, &jEngagement, &jState, &jScore, &jSubject); err != nil {
		t.Fatalf("read stored judgment: %v", err)
	}
	if jTenant != tenantA.String() || jEngagement != a.engagement.String() || jState != "proposed" || jScore != 0 || jSubject != a.findingID.String() {
		t.Fatalf("stored judgment tenant=%s engagement=%s state=%s score=%d subject=%s", jTenant, jEngagement, jState, jScore, jSubject)
	}
	var sealed int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM evidence
		WHERE tenant_id=$1 AND engagement_id=$2 AND kind='judgment_proposed'
		  AND convert_from(content, 'UTF8')::jsonb->>'judgment_id' = $3`,
		tenantA.String(), a.engagement.String(), proposed.JudgmentID).Scan(&sealed); err != nil {
		t.Fatalf("read sealed proposal: %v", err)
	}
	if sealed != 1 {
		t.Fatalf("sealed proposal evidence rows = %d, want 1 in tenant %s engagement %s", sealed, tenantA, a.engagement)
	}
	text, isErr = callTool(t, h, "verify_custody", "{}")
	if isErr || !strings.Contains(text, `"ok":true`) || !strings.Contains(text, `"count":2`) {
		t.Fatalf("custody after proposal isError=%v text=%s", isErr, text)
	}
}

// TestMCPReadbackEmptyUnavailableAndCrossTenant covers the outcomes that must stay distinct from a
// successful read, and the tenant boundary.
func TestMCPReadbackEmptyUnavailableAndCrossTenant(t *testing.T) {
	ctx, admin, pool := readbackDB(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantA, tenantB := shared.ID("mcp-x-a-"+suffix), shared.ID("mcp-x-b-"+suffix)
	a := seedReadback(t, ctx, admin, tenantA, "xa-"+suffix, true)
	empty := seedReadback(t, ctx, admin, tenantA, "xe-"+suffix, false)
	seedReadback(t, ctx, admin, tenantB, "xb-"+suffix, true)

	t.Run("empty engagement is a successful empty list", func(t *testing.T) {
		h, _ := composeServer(t, ctx, pool, empty.engagement, "")
		for _, tool := range []string{"list_findings", "list_evidence"} {
			text, isErr := callTool(t, h, tool, "{}")
			if isErr || !strings.Contains(text, `"total":0`) {
				t.Fatalf("%s isError=%v text=%s, want a successful zero total", tool, isErr, text)
			}
		}
	})

	t.Run("server bound to another tenant reads nothing", func(t *testing.T) {
		h, owner := composeServer(t, ctx, pool, a.engagement, tenantB)
		if owner != tenantB {
			t.Fatalf("override not applied: %s", owner)
		}
		for _, tool := range []string{"list_findings", "list_evidence"} {
			text, isErr := callTool(t, h, tool, "{}")
			if isErr || !strings.Contains(text, `"total":0`) || strings.Contains(text, a.findingID.String()) {
				t.Fatalf("%s under tenant B for A's engagement isError=%v text=%s", tool, isErr, text)
			}
		}
	})

	t.Run("owner resolves to the recorded tenant and unknown ids fail", func(t *testing.T) {
		owner, err := resolveEngagementOwner(ctx, postgres.NewEngagementRepository(pool), a.engagement)
		if err != nil || owner != tenantA {
			t.Fatalf("owner = %q err = %v, want %q", owner, err, tenantA)
		}
		if _, err := resolveEngagementOwner(ctx, postgres.NewEngagementRepository(pool), shared.ID("eng-missing-"+suffix)); err == nil {
			t.Fatal("an unknown engagement must fail startup")
		}
	})

	t.Run("unavailable store is a distinct error without internals", func(t *testing.T) {
		h, _ := composeServer(t, ctx, pool, a.engagement, "")
		dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
		closed, err := postgres.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		closed.Close()
		cat, _, err := buildCatalog(postgres.NewFindingRepository(closed), postgres.NewEvidenceStore(closed), postgres.NewAuditLog(closed), postgres.NewJudgmentRepository(closed), idgen.SystemClock{}, idgen.RandomID{})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := mcpserver.New(cat, a.engagement, readbackToken, "test", slog.New(slog.NewTextHandler(io.Discard, nil)), mcpserver.WithTenant(tenantA))
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"list_findings", "list_evidence"} {
			text, isErr := callTool(t, srv.Handler(), tool, "{}")
			if !isErr || !strings.Contains(text, "temporarily unavailable") {
				t.Fatalf("%s on a closed pool isError=%v text=%s", tool, isErr, text)
			}
			for _, leak := range []string{"closed pool", "pool", "postgres", "rls", "tenant"} {
				if strings.Contains(strings.ToLower(text), leak) {
					t.Fatalf("%s error exposes %q: %s", tool, leak, text)
				}
			}
			// The healthy server still answers the same engagement, so the two outcomes differ.
			ok, okErr := callTool(t, h, tool, "{}")
			if okErr || !strings.Contains(ok, `"total":1`) {
				t.Fatalf("%s healthy read isError=%v text=%s", tool, okErr, ok)
			}
		}
	})
}
