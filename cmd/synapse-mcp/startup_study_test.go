//go:build mcpstartupstudy

package main

// This file is a measurement harness, not a regular test. It builds only with
// `-tags mcpstartupstudy` and times stock synapse-mcp binaries from launch to a successful
// initialize, at several owner positions in a fixed tenant directory, across independent
// databases. The comment on TestMCPStartupStudy lists its inputs.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

const (
	studyOwner     = shared.ID("n-owner")
	studyDirectory = 1002
	studyToken     = "startup-study-token"
	studyRolePass  = "startup-study-password"
)

// studyArm is one binary under test.
type studyArm struct {
	Name string
	Bin  string
}

// studyLaunch is one timed start.
type studyLaunch struct {
	Deployment int     `json:"deployment"`
	Position   int     `json:"position"`
	Arm        string  `json:"arm"`
	Run        int     `json:"run"`
	Warmup     bool    `json:"warmup"`
	Millis     float64 `json:"ms"`
	Reconciled bool    `json:"reconciled"`
	Failure    string  `json:"failure,omitempty"`
}

// studyCell summarises one arm at one position.
type studyCell struct {
	Arm      string  `json:"arm"`
	Position int     `json:"position"`
	Count    int     `json:"count"`
	Failed   int     `json:"failed"`
	Median   float64 `json:"median_ms"`
	Min      float64 `json:"min_ms"`
	Max      float64 `json:"max_ms"`
}

// TestMCPStartupStudy reads its inputs from the environment:
//
//	STUDY_DSNS           comma-separated superuser DSNs, one per independent deployment; each
//	                     must name an empty, disposable database, because the harness migrates
//	                     it and writes append-only evidence and audit rows (it refuses a
//	                     database that already has tables)
//	STUDY_PARENT_BIN     synapse-mcp built from the parent revision
//	STUDY_CANDIDATE_BIN  synapse-mcp built from the candidate revision
//	STUDY_RUNS           timed starts per arm and position (default 9)
//	STUDY_CPUS           CPU list for taskset (default "2,3")
//	STUDY_OUT            path for the JSON result
//
// A full study runs well past the default 10-minute test timeout, so pass a larger
// `go test -timeout`; a timeout panic skips t.Cleanup and leaves the runtime role behind.
func TestMCPStartupStudy(t *testing.T) {
	dsns := strings.Split(os.Getenv("STUDY_DSNS"), ",")
	parent, candidate := os.Getenv("STUDY_PARENT_BIN"), os.Getenv("STUDY_CANDIDATE_BIN")
	if len(dsns) == 0 || dsns[0] == "" || parent == "" || candidate == "" {
		t.Skip("set STUDY_DSNS, STUDY_PARENT_BIN and STUDY_CANDIDATE_BIN")
	}
	runs := 9
	if v := os.Getenv("STUDY_RUNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("STUDY_RUNS=%q", v)
		}
		runs = n
	}
	cpus := os.Getenv("STUDY_CPUS")
	if cpus == "" {
		cpus = "2,3"
	}
	arms := []studyArm{{"parent", parent}, {"candidate", candidate}}
	positions := []int{2, 502, 1002}

	var launches []studyLaunch
	for d, dsn := range dsns {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		fx, runtimeDSN := prepareStudyDeployment(t, ctx, dsn, d)
		// Rotate the position order per deployment so no position always runs first.
		order := append(append([]int{}, positions[d%len(positions):]...), positions[:d%len(positions)]...)
		for _, pos := range order {
			setOwnerPosition(t, ctx, fx.admin, pos)
			// One untimed start per arm warms the binary and the database for this position.
			for _, arm := range arms {
				l := launchStudy(t, arm, runtimeDSN, fx, cpus)
				l.Deployment, l.Position, l.Warmup = d+1, pos, true
				launches = append(launches, l)
			}
			for run := 1; run <= runs; run++ {
				// Alternate which arm starts first, shifted per deployment.
				ordered := arms
				if (run+d)%2 == 0 {
					ordered = []studyArm{arms[1], arms[0]}
				}
				for _, arm := range ordered {
					l := launchStudy(t, arm, runtimeDSN, fx, cpus)
					l.Deployment, l.Position, l.Run = d+1, pos, run
					launches = append(launches, l)
				}
			}
		}
		cancel()
	}

	cells := summariseStudy(launches, arms, positions)
	for _, c := range cells {
		t.Logf("%-9s position %4d: n=%d failed=%d median=%.3f ms range=%.3f..%.3f ms", c.Arm, c.Position, c.Count, c.Failed, c.Median, c.Min, c.Max)
	}
	if out := os.Getenv("STUDY_OUT"); out != "" {
		doc := map[string]any{"launches": launches, "cells": cells, "runs_per_cell_per_deployment": runs, "deployments": len(dsns), "directory": studyDirectory, "cpus": cpus}
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range launches {
		if !l.Reconciled || l.Failure != "" {
			t.Errorf("launch %+v did not reconcile", l)
		}
	}
}

// studyFixture keeps the admin pool next to the seeded engagement so positions can be rewritten.
type studyFixture struct {
	admin *pgxpool.Pool
	rb    readbackFixture
}

func prepareStudyDeployment(t *testing.T, ctx context.Context, dsn string, index int) (studyFixture, string) {
	t.Helper()
	admin, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("deployment %d connect: %v", index+1, err)
	}
	t.Cleanup(admin.Close)
	// The harness writes append-only evidence and audit rows, so it only touches a database
	// with no tables yet; a rerun or a misconfigured DSN stops here before any write.
	var tables int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`).Scan(&tables); err != nil {
		t.Fatalf("deployment %d inspect: %v", index+1, err)
	}
	if tables != 0 {
		t.Fatalf("deployment %d: database already has %d tables; STUDY_DSNS must name empty, disposable databases", index+1, tables)
	}
	if err := postgres.Migrate(ctx, dsn); err != nil {
		t.Fatalf("deployment %d migrate: %v", index+1, err)
	}
	role := fmt.Sprintf("mcp_study_%d_%d", index+1, time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD '"+studyRolePass+"' NOSUPERUSER NOBYPASSRLS"); err != nil {
		t.Fatalf("deployment %d create runtime role: %v", index+1, err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = admin.Exec(bg, "DROP OWNED BY "+role)
		_, _ = admin.Exec(bg, "DROP ROLE IF EXISTS "+role)
	})
	for _, stmt := range []string{
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO " + role,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + role,
	} {
		if _, err := admin.Exec(ctx, stmt); err != nil {
			t.Fatalf("deployment %d role setup %q: %v", index+1, stmt, err)
		}
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDSN := fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable&pool_max_conns=4",
		role, studyRolePass, cfg.ConnConfig.Host, cfg.ConnConfig.Port, cfg.ConnConfig.Database)

	rb := seedReadback(t, ctx, admin, studyOwner, "study", true)
	seedReadback(t, ctx, admin, studyOwner, "study-empty", false)
	return studyFixture{admin: admin, rb: rb}, runtimeDSN
}

// setOwnerPosition rewrites the unreferenced filler tenants so the owner sits at the given rank
// among exactly studyDirectory nonempty tenant IDs, ordered as ListTenantIDs orders them.
func setOwnerPosition(t *testing.T, ctx context.Context, admin *pgxpool.Pool, position int) {
	t.Helper()
	if _, err := admin.Exec(ctx, `DELETE FROM tenants WHERE id LIKE 'b-study-%' OR id LIKE 'z-study-%'`); err != nil {
		t.Fatalf("clear fillers: %v", err)
	}
	var others, before int
	if err := admin.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE id COLLATE "C" < $1) FROM tenants WHERE id <> '' AND id <> $1`, studyOwner.String()).Scan(&others, &before); err != nil {
		t.Fatalf("count tenants: %v", err)
	}
	fillers := studyDirectory - 1 - others
	lead := position - 1 - before
	if fillers < 0 || lead < 0 || lead > fillers {
		t.Fatalf("cannot place owner at %d: %d other tenants, %d before the owner", position, others, before)
	}
	batch := &strings.Builder{}
	args := []any{}
	batch.WriteString(`INSERT INTO tenants(id, name) VALUES `)
	for i := 0; i < fillers; i++ {
		prefix := "z-study-"
		if i < lead {
			prefix = "b-study-"
		}
		id := fmt.Sprintf("%s%04d", prefix, i)
		if i > 0 {
			batch.WriteString(",")
		}
		fmt.Fprintf(batch, "($%d,$%d)", len(args)+1, len(args)+1)
		args = append(args, id)
	}
	if fillers > 0 {
		if _, err := admin.Exec(ctx, batch.String(), args...); err != nil {
			t.Fatalf("insert fillers: %v", err)
		}
	}
	var total, rank int
	if err := admin.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE id COLLATE "C" <= $1) FROM tenants WHERE id <> ''`, studyOwner.String()).Scan(&total, &rank); err != nil {
		t.Fatalf("verify position: %v", err)
	}
	if total != studyDirectory || rank != position {
		t.Fatalf("directory=%d owner rank=%d, want %d and %d", total, rank, studyDirectory, position)
	}
}

func freeStudyPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// launchStudy starts one binary, times launch to a successful initialize, reconciles the finding
// and evidence metadata with the stored rows, and stops the process.
func launchStudy(t *testing.T, arm studyArm, runtimeDSN string, fx studyFixture, cpus string) studyLaunch {
	t.Helper()
	out := studyLaunch{Arm: arm.Name}
	addr := fmt.Sprintf("127.0.0.1:%d", freeStudyPort(t))
	cmd := exec.Command("taskset", "-c", cpus, arm.Bin)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GOMAXPROCS=2",
		"SYNAPSE_DB_DSN=" + runtimeDSN,
		"SYNAPSE_DB_AUTO_MIGRATE=false",
		"SYNAPSE_MCP_TOKEN=" + studyToken,
		"SYNAPSE_MCP_ENGAGEMENT_ID=" + fx.rb.engagement.String(),
		"SYNAPSE_MCP_ADDR=" + addr,
		"SYNAPSE_LOG_LEVEL=error",
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	client := &http.Client{Timeout: 200 * time.Millisecond}
	init := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		out.Failure = "start: " + err.Error()
		return out
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	stop := func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	}
	deadline := start.Add(60 * time.Second)
	for {
		select {
		case err := <-exited:
			out.Failure = fmt.Sprintf("exited before initialize: %v: %s", err, lastLine(stderr.String()))
			return out
		default:
		}
		if time.Now().After(deadline) {
			stop()
			out.Failure = "no initialize within 60s"
			return out
		}
		if ok := postInitialize(client, addr, init); ok {
			out.Millis = float64(time.Since(start).Microseconds()) / 1000
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	out.Reconciled, out.Failure = reconcileStudy(client, addr, fx.rb)
	stop()
	return out
}

func postInitialize(client *http.Client, addr string, body []byte) bool {
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+studyToken)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var r struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	return json.NewDecoder(resp.Body).Decode(&r) == nil && r.Result.ProtocolVersion != ""
}

func studyTool(client *http.Client, addr, name string) (string, bool, error) {
	body := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/mcp", strings.NewReader(body))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+studyToken)
	c := *client
	c.Timeout = 10 * time.Second
	resp, err := c.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	var out struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || len(out.Result.Content) != 1 {
		return "", false, fmt.Errorf("%s: bad response (%v)", name, err)
	}
	return out.Result.Content[0].Text, out.Result.IsError, nil
}

// reconcileStudy checks the served finding and evidence metadata against the seeded rows and
// returns only a sanitized failure reason.
func reconcileStudy(client *http.Client, addr string, rb readbackFixture) (bool, string) {
	text, isErr, err := studyTool(client, addr, "list_findings")
	if err != nil || isErr {
		return false, fmt.Sprintf("list_findings failed (isError=%v, err=%v)", isErr, err)
	}
	var lf listedFindings
	if json.Unmarshal([]byte(text), &lf) != nil || lf.Total != 1 || len(lf.Findings) != 1 ||
		lf.Findings[0].ID != rb.findingID.String() || lf.Findings[0].Title != rb.title || lf.Findings[0].Severity != string(shared.SeverityHigh) {
		return false, "list_findings did not match the stored finding"
	}
	text, isErr, err = studyTool(client, addr, "list_evidence")
	if err != nil || isErr {
		return false, fmt.Sprintf("list_evidence failed (isError=%v, err=%v)", isErr, err)
	}
	var le listedEvidence
	if json.Unmarshal([]byte(text), &le) != nil || le.Total != 1 || len(le.Evidence) != 1 ||
		le.Evidence[0].ID != rb.evidenceID.String() || le.Evidence[0].Hash != rb.evidenceH ||
		le.Evidence[0].FindingID != rb.findingID.String() || le.Evidence[0].Kind != "manual_note" {
		return false, "list_evidence did not match the stored evidence"
	}
	if strings.Contains(text, "evidence body") {
		return false, "list_evidence exposed evidence content"
	}
	return true, ""
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func summariseStudy(launches []studyLaunch, arms []studyArm, positions []int) []studyCell {
	var cells []studyCell
	for _, arm := range arms {
		for _, pos := range positions {
			c := studyCell{Arm: arm.Name, Position: pos}
			var ms []float64
			for _, l := range launches {
				if l.Warmup || l.Arm != arm.Name || l.Position != pos {
					continue
				}
				if l.Failure != "" || !l.Reconciled {
					c.Failed++
					continue
				}
				ms = append(ms, l.Millis)
			}
			c.Count = len(ms)
			if len(ms) > 0 {
				sort.Float64s(ms)
				c.Min, c.Max = ms[0], ms[len(ms)-1]
				if len(ms)%2 == 1 {
					c.Median = ms[len(ms)/2]
				} else {
					c.Median = (ms[len(ms)/2-1] + ms[len(ms)/2]) / 2
				}
			}
			cells = append(cells, c)
		}
	}
	return cells
}
