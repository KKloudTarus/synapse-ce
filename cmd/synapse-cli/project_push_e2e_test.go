package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// projectPush runs a real offline scan of root that records a Project analysis, and returns the result the
// server received and what the scan printed on stderr. The server answers with respond.
func projectPush(t *testing.T, root, baseRef string, baseExplicit bool, respond string) (scauc.ScanResult, string) {
	t.Helper()
	var received struct {
		Result scauc.ScanResult `json:"result"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode the pushed result: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(respond))
	}))
	defer srv.Close()
	_, stderr, err := captureOutput(t, func() error {
		return run(root, shared.SeverityCritical, scauc.ScanModeFull, "", "", baseRef, baseExplicit, false, false, "", ports.ImagePin{}, true, true, false, "", false, false, false, false,
			pushTarget{server: srv.URL, token: "test-token", project: "demo"})
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr:\n%s", err, stderr)
	}
	return received.Result, stderr
}

func TestProjectPushRecordsTheWholeProjectUnlessBaseIsExplicit(t *testing.T) {
	t.Setenv("SYNAPSE_DB_DSN", offlineScanDSN(t))
	t.Setenv("SYNAPSE_DETECTION_SOURCES", "advisory-store")
	root := newCodeBacklogRepo(t, cleanChange, "")
	backlog := func(res scauc.ScanResult) (n int) {
		for _, f := range res.Findings {
			if strings.Contains(f.DedupKey, "legacy.go") && f.Kind == "sast" {
				n++
			}
		}
		return n
	}

	plain, _ := projectPush(t, root, "", false, `{}`)
	if backlog(plain) == 0 || plain.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("backlog=%d gaps=%+v, want the full result", backlog(plain), plain.CodeQuality.Rating.Gaps)
	}

	found, stderr := projectPush(t, root, "main~1", false, `{}`)
	if backlog(found) != backlog(plain) || found.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("a base the CLI found limited the recorded result: backlog=%d, want %d", backlog(found), backlog(plain))
	}
	if !strings.Contains(stderr, "scoped to new code vs main~1") || !strings.Contains(stderr, "the full result was recorded") {
		t.Fatalf("stderr:\n%s", stderr)
	}

	explicit, stderr := projectPush(t, root, "main~1", true, `{"changed_lines_only":true}`)
	if backlog(explicit) != 0 || !explicit.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("explicit --base: backlog=%d gaps=%+v", backlog(explicit), explicit.CodeQuality.Rating.Gaps)
	}
	if !strings.Contains(stderr, "keeps it in the history as partial") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if _, stderr = projectPush(t, root, "main~1", true, `{}`); !strings.Contains(stderr, "the server is too old to tell") {
		t.Fatalf("a server that does not keep the result apart needs a warning; stderr:\n%s", stderr)
	}

	// An accepted risk stays out of the full result too.
	if err := os.WriteFile(filepath.Join(root, ".synapseignore"), []byte("suppress:\n  - path: legacy.go\n    reason: accepted\n    expires: 2099-01-01\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if accepted, stderr := projectPush(t, root, "main~1", false, `{}`); backlog(accepted) != 0 || accepted.CodeQuality.Rating.ChangedLinesOnly() {
		t.Fatalf("recorded backlog=%d, want the accepted findings left out; stderr:\n%s", backlog(accepted), stderr)
	}
}
