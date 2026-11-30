package dastengine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive/dastactivetest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func senderRunner(t *testing.T, target string, authorize func(context.Context, ports.DASTRequest) error) *helperRunner {
	t.Helper()
	base, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return &helperRunner{
		base:      base,
		client:    &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		session:   dastsession.Config{Scheme: dastsession.SchemeBearer, DenyPaths: []string{"/admin"}},
		authorize: authorize,
	}
}

func TestActiveSenderRefusesBeforeAuthorizationOrNetwork(t *testing.T) {
	served := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		if r.URL.Path == "/big" {
			_, _ = w.Write([]byte(strings.Repeat("x", 10000)))
			return
		}
		http.Redirect(w, r, "https://syn0badc0de0001.invalid/", http.StatusFound)
	}))
	defer server.Close()
	var asked []ports.DASTRequest
	runner := senderRunner(t, server.URL, func(_ context.Context, r ports.DASTRequest) error {
		asked = append(asked, r)
		return nil
	})
	send := runner.activeSender(4096)
	for name, request := range map[string]dastactive.Request{
		"other host":   {Method: "GET", URL: "http://other.invalid/x?q=1"},
		"other port":   {Method: "GET", URL: strings.Replace(server.URL, "127.0.0.1:", "127.0.0.1:1", 1) + "/x"},
		"userinfo":     {Method: "GET", URL: strings.Replace(server.URL, "http://", "http://u:p@", 1) + "/x"},
		"denied path":  {Method: "GET", URL: server.URL + "/admin/users?q=1"},
		"logout path":  {Method: "GET", URL: server.URL + "/account/logout?q=1"},
		"other method": {Method: "PUT", URL: server.URL + "/x"},
	} {
		if _, err := send(context.Background(), request); !errors.Is(err, dastactive.ErrOutOfScope) {
			t.Errorf("%s: err=%v, want ErrOutOfScope", name, err)
		}
	}
	if len(asked) != 0 || served != 0 {
		t.Fatalf("refused requests reached authorization=%d network=%d", len(asked), served)
	}
	// An in-scope probe is authorized first, its redirect is read and never followed, and the
	// out-of-scope Location is not sent to the parent for authorization.
	resp, err := send(context.Background(), dastactive.Request{Method: "GET", URL: server.URL + "/go?next=x"})
	if err != nil || resp.Status != http.StatusFound || resp.Header.Get("Location") == "" {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	if len(asked) != 1 || served != 1 || strings.Contains(asked[0].URL, ".invalid") || strings.Contains(asked[0].URL, "next=x") {
		t.Fatalf("authorization requests=%+v served=%d", asked, served)
	}
	big, err := send(context.Background(), dastactive.Request{Method: "GET", URL: server.URL + "/big"})
	if err != nil || len(big.Body) != 4096 {
		t.Fatalf("response cap: read %d bytes err=%v", len(big.Body), err)
	}
	served--
	// A parent refusal is reported as ErrNotAuthorized and sends nothing.
	runner.authorize = func(context.Context, ports.DASTRequest) error { return errors.New("denied") }
	if _, err := send(context.Background(), dastactive.Request{Method: "GET", URL: server.URL + "/go?next=x"}); !errors.Is(err, dastactive.ErrNotAuthorized) || served != 1 {
		t.Fatalf("refused request err=%v served=%d", err, served)
	}
}

func TestRunActiveProbesABudgetLimitedCrawlOnly(t *testing.T) {
	fixture := &dastactivetest.Fixture{}
	server := httptest.NewServer(fixture)
	defer server.Close()
	surface := dastsurface.Surface{Requests: []dastsurface.Request{{Method: "GET", URL: server.URL + "/xss/vuln?q=hello", ExecutionURL: server.URL + "/xss/vuln?q=hello"}}}
	plan, err := dastactive.NormalizePlan(ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}})
	if err != nil {
		t.Fatal(err)
	}
	for reason, wantProbe := range map[string]bool{"page_or_request_limit": true, "wall_clock": true, "session_lost": false, "request_not_authorized": false} {
		t.Run(reason, func(t *testing.T) {
			runner := senderRunner(t, server.URL, func(context.Context, ports.DASTRequest) error { return nil })
			outcome, err := runActive(context.Background(), runner, plan, dastcrawl.Result{Surface: surface, Incomplete: true, Reason: reason})
			if err != nil {
				t.Fatal(err)
			}
			if wantProbe && (len(outcome.Proofs) != 1 || outcome.Incomplete) {
				t.Fatalf("budget-limited crawl not probed: %+v", outcome)
			}
			if !wantProbe && (outcome.Requests != 0 || outcome.Reason != "crawl_incomplete") {
				t.Fatalf("failed crawl probed: %+v", outcome)
			}
		})
	}
}
