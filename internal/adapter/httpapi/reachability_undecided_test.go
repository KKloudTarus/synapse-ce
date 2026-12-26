package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// The real C++ scanner reads the source, and the findings list tells the three cases apart: a proven call, a call
// that the source alone cannot resolve, and no call at all.
func TestFindingsListTellsUndecidedReachabilityApart(t *testing.T) {
	dir := t.TempDir()
	const marker = "very_private_variable"
	source := "#include <curl/curl.h>\nvoid run() {\n  curl::easy::Session s;\n  s.setopt();\n  auto " + marker + " = make_pool();\n  " + marker + ".close();\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "main.cpp"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := fixedClock{t: time.Unix(1, 0)}
	vault, err := evidenceuc.NewService(memory.NewEvidenceStore(), nil, &harnessAudit{}, clock, &presentationIDs{})
	if err != nil {
		t.Fatal(err)
	}
	judgments, err := analysisuc.NewService(memory.NewJudgmentStore(), vault, &harnessAudit{}, clock, &presentationIDs{})
	if err != nil {
		t.Fatal(err)
	}
	analyzer, err := symreach.New("conan", symbolcanon.Cpp, srcimports.NewCppSymbolScanner())
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := reachproof.NewCoordinatorForLanguage(analyzer, judgments, &harnessAudit{}, clock, judgment.Tier2, reachproof.LanguageCPP)
	if err != nil {
		t.Fatal(err)
	}
	subjects := []ports.ReachabilitySubject{
		{FindingID: "called", Symbols: []string{"curl::easy::Session::setopt"}},
		{FindingID: "unresolved", Symbols: []string{"curl::easy::Pool::close"}},
		{FindingID: "absent", Symbols: []string{"curl::easy::Session::cleanup"}},
	}
	rt, repo := newFindingsRouter()
	rt.judgments = judgments
	for _, s := range subjects {
		repo.byID[s.FindingID] = finding.Finding{ID: s.FindingID, EngagementID: "e1", Kind: finding.KindSCA, Title: s.FindingID.String(), Priority: 3}
	}
	for scan, want := range []int{2, 0} { // the second scan of the same source records nothing new
		if n, err := coordinator.WithRaiseOnly().Record(t.Context(), "e1", dir, subjects); err != nil || n != want {
			t.Fatalf("scan %d recorded %d, want %d (err %v)", scan, n, want, err)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/e1/findings", nil)
	req.SetPathValue("id", "e1")
	rec := httptest.NewRecorder()
	rt.listFindings(rec, req)
	var rows []struct {
		ID       string
		Priority int
		Evidence struct {
			Label   string   `json:"label"`
			Reasons []string `json:"reasons"`
		} `json:"reachability_evidence"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil || len(rows) != 3 {
		t.Fatalf("status %d, %d rows, err %v: %s", rec.Code, len(rows), err, rec.Body.String())
	}
	want := map[string][2]string{
		"called": {"reachable", ""}, "unresolved": {"undecided", "unknown_receiver_type"}, "absent": {"no_analysis", ""},
	}
	for _, row := range rows {
		if got := [2]string{row.Evidence.Label, strings.Join(row.Evidence.Reasons, ",")}; got != want[row.ID] || row.Priority != 3 {
			t.Errorf("%s: %v priority %d, want %v", row.ID, got, row.Priority, want[row.ID])
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/engagements/e1/judgments", nil)
	req.SetPathValue("id", "e1")
	list := httptest.NewRecorder()
	rt.listJudgments(list, req)
	if !strings.Contains(list.Body.String(), "cpp:unresolved_reference:unknown_receiver_type") {
		t.Fatalf("judgments: %s", list.Body.String())
	}
	if strings.Contains(rec.Body.String()+list.Body.String(), marker) {
		t.Fatal("source text reached the API")
	}
}
