package recon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	reconinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// httpxHistory is a sanitized httpx record set: example.com hosts only, no headers or bodies. The
// stderr line is diagnostics that the parser must skip.
const httpxHistory = `{"url":"https://www.example.com","scheme":"https","status_code":200,"title":"Home"}
{"url":"http://api.example.com","scheme":"http","status_code":301}
{"url":"https://old.example.com","scheme":"https","status_code":200,"tls":{"expired":true,"self_signed":true}}
{"url":"https://cdn.example.com","scheme":"https","status_code":404,"tls":{"subject_cn":"cdn.example.com"}}
{"url":"https://evil.attacker.test","scheme":"https","status_code":200}
`

func httpxFake() fakeTool {
	return fakeTool{name: "httpx", accepts: engagement.TargetDomain, parse: reconinfra.HTTPX{}.Parse}
}

func runHTTPXHistory(t *testing.T) (*harness, recon.Run) {
	t.Helper()
	h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte(httpxHistory), Stderr: []byte("[INF] current httpx version\n")}}, httpxFake(), false)
	h.seedEngagement(t, true)
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	run, err := h.svc.Start(ctx, "alice", "e1", "httpx", "example.com")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	got, err := h.runs.Get(ctx, run.ID)
	if err != nil || got.Status != recon.StatusSucceeded || got.EvidenceID == "" {
		t.Fatalf("run = %+v, err = %v; want a succeeded run with sealed output", got, err)
	}
	return h, got
}

type wantResult struct {
	value  string
	status int
	trust  recon.CertificateTrust
	reason string
}

func assertResults(t *testing.T, got RunResults, want []wantResult) {
	t.Helper()
	if !got.Available || got.Reason != "" {
		t.Fatalf("available = %v reason = %q, want results read from sealed output", got.Available, got.Reason)
	}
	if len(got.Results) != len(want) {
		t.Fatalf("results = %+v, want %d in-scope", got.Results, len(want))
	}
	for i, w := range want {
		r := got.Results[i]
		if r.Value != w.value || r.HTTPStatus != w.status || r.Certificate == nil ||
			r.Certificate.Trust != w.trust || r.Certificate.Reason != w.reason {
			t.Errorf("result[%d] = %+v cert=%+v, want %+v", i, r, r.Certificate, w)
		}
	}
}

var wantHistory = []wantResult{
	{"https://www.example.com", 200, recon.CertificateUnchecked, recon.CertificateReasonNotRecorded},
	{"http://api.example.com", 301, recon.CertificateUnchecked, recon.CertificateReasonPlaintext},
	{"https://old.example.com", 200, recon.CertificateFailed, "expired,self_signed"},
	{"https://cdn.example.com", 404, recon.CertificateUnchecked, recon.CertificateReasonNoVerdict},
}

func TestResultsReadsSealedOutputWithStatusAndTrustSeparate(t *testing.T) {
	h, run := runHTTPXHistory(t)
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	got, err := h.svc.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	if got.RunID != run.ID || got.EvidenceID != run.EvidenceID {
		t.Errorf("ids = %s/%s, want %s/%s", got.RunID, got.EvidenceID, run.ID, run.EvidenceID)
	}
	assertResults(t, got, wantHistory)
	if run.ResultCount != len(got.Results) {
		t.Errorf("run counted %d in-scope results, read-back has %d", run.ResultCount, len(got.Results))
	}
}

// A new service over the same stores models a restart: the verdicts come only from the sealed bytes.
func TestResultsSurviveRestart(t *testing.T) {
	h, run := runHTTPXHistory(t)
	restarted, err := NewService(h.svc.guard, fakeRunner{}, h.runs, h.ev, h.eng, logstream.NewBroker(0), syncDispatcher{},
		h.svc.clock, &seqIDs{}, map[string]ports.ReconTool{"httpx": httpxFake()}, h.svc.timeout, h.svc.maxOut, false)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	first, err := restarted.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("results after restart: %v", err)
	}
	assertResults(t, first, wantHistory)
	second, err := restarted.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	assertResults(t, second, wantHistory)
}

func TestResultsUnavailableStates(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	cases := []struct {
		name   string
		mutate func(t *testing.T, h *harness, run *recon.Run)
		reason string
	}{
		{"no sealed output", func(t *testing.T, h *harness, run *recon.Run) {
			run.EvidenceID = ""
		}, ResultsReasonNoSealedOutput},
		{"evidence link missing from chain", func(t *testing.T, h *harness, run *recon.Run) {
			run.EvidenceID = "missing-evidence"
		}, ResultsReasonEvidenceMissing},
		{"linked evidence is not tool output", func(t *testing.T, h *harness, run *recon.Run) {
			ev, err := h.ev.Seal(ctx, "e1", "containment", []byte(`{}`), "alice")
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			run.EvidenceID = ev.ID
		}, ResultsReasonUnexpectedKind},
		{"tool no longer registered", func(t *testing.T, h *harness, run *recon.Run) {
			run.Tool = "retired-tool"
		}, ResultsReasonToolUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, run := runHTTPXHistory(t)
			run.ID = "variant-run" // a terminal run is final in the store, so seed the variant as its own run
			tc.mutate(t, h, &run)
			if err := h.runs.Save(ctx, run); err != nil {
				t.Fatalf("save: %v", err)
			}
			got, err := h.svc.Results(ctx, "e1", run.ID)
			if err != nil {
				t.Fatalf("results: %v", err)
			}
			if got.Available || got.Reason != tc.reason {
				t.Errorf("available = %v reason = %q, want unavailable with %q", got.Available, got.Reason, tc.reason)
			}
			if got.Results == nil || len(got.Results) != 0 {
				t.Errorf("results = %#v, want an empty, non-nil list", got.Results)
			}
		})
	}
}

func TestResultsRejectsRunOfAnotherEngagement(t *testing.T) {
	h, run := runHTTPXHistory(t)
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	_, err := h.svc.Results(ctx, "other-engagement", run.ID)
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// The read-back carries parsed fields only: nothing from the record beyond URL, status, title and
// the fixed certificate codes reaches the response.
func TestResultsDoNotEchoRawCertificateFields(t *testing.T) {
	h, run := runHTTPXHistory(t)
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	got, err := h.svc.Results(ctx, "e1", run.ID)
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	for _, r := range got.Results {
		if strings.Contains(r.Detail, "subject_cn") || (r.Certificate != nil && strings.Contains(r.Certificate.Reason, "cdn.example.com")) {
			t.Errorf("result %+v echoes raw certificate fields", r)
		}
	}
}
