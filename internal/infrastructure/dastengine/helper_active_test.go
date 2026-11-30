//go:build !windows

package dastengine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive/dastactivetest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// smallIndex keeps the subprocess test inside a few seconds at the helper's fixed rate limit.
const smallIndex = `<html><body><a href="/xss/vuln?q=hello">a</a> <a href="/xss/safe?q=hello">b</a> <a href="/go/vuln?next=/home">c</a> <a href="/go/safe?next=/home">d</a></body></html>`

func activeFixtureServer(t *testing.T) (*dastactivetest.Fixture, *httptest.Server) {
	t.Helper()
	fixture := &dastactivetest.Fixture{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(smallIndex))
			return
		}
		if r.URL.Path != "/login" && r.URL.Path != "/live" && r.Header.Get("Authorization") != "Bearer "+dastactivetest.Secret {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		fixture.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return fixture, server
}

func activeHelperPlan(target string) ports.DASTPlan {
	plan := testPlan(target, dastsession.SchemeBearer)
	plan.Session.LoginRequest = dastsession.Request{Method: "GET", Path: "/login"}
	plan.Session.Success = dastsession.SuccessSignal{StatusCode: 200}
	plan.Requests = nil
	plan.Crawl = &ports.DASTCrawlPlan{Target: target, Seeds: []dastsurface.Request{{Method: "GET", URL: target + "/"}}, Depth: 1, Pages: 20, Requests: 20, WallClock: time.Minute}
	plan.Active = &ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected, dastcheck.ActiveOpenRedirect}, MaxRequests: 40, MaxRequestsPerParameter: 4}
	return plan
}

func TestRunHelperActiveChecksThroughTheAuthorizationChannel(t *testing.T) {
	fixture, server := activeFixtureServer(t)
	host := strings.TrimPrefix(server.URL, "http://")
	var mu sync.Mutex
	var authorized []ports.DASTRequest
	outcome, raw := runHelper(t, activeHelperPlan(server.URL), map[string]string{"credential": dastactivetest.Secret}, func(r ports.DASTRequest) bool {
		mu.Lock()
		authorized = append(authorized, r)
		mu.Unlock()
		u, err := url.Parse(r.URL)
		return err == nil && u.Host == host
	})
	if outcome.Incomplete || outcome.Active == nil || outcome.Active.Incomplete {
		t.Fatalf("outcome=%+v active=%+v", outcome, outcome.Active)
	}
	var got []string
	for _, proof := range outcome.Active.Proofs {
		u, _ := url.Parse(proof.Endpoint)
		got = append(got, proof.CheckID+" "+u.Path)
		if err := (dastactive.Verifier{}).VerifyActiveProof(proof); err != nil {
			t.Errorf("%s: %v", proof.CheckID, err)
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "open-redirect /go/vuln,xss-reflected /xss/vuln" {
		t.Fatalf("proofs=%v", got)
	}
	if strings.Contains(raw, dastactivetest.Secret) || strings.Contains(raw, "hunter2") {
		t.Fatalf("helper output leaked a secret: %s", raw)
	}
	mu.Lock()
	defer mu.Unlock()
	// Every request the fixture saw was authorized first, and no redirect target was even asked.
	if len(fixture.Requests()) > len(authorized) {
		t.Fatalf("fixture served %d requests, parent authorized %d", len(fixture.Requests()), len(authorized))
	}
	for _, r := range authorized {
		if strings.Contains(r.URL, ".invalid") {
			t.Fatalf("redirect target reached the authorization channel: %s", r.URL)
		}
	}
	if outcome.Active.Requests > 40 {
		t.Fatalf("active requests=%d above budget", outcome.Active.Requests)
	}
}

func TestRunHelperActiveStopsWhenTheParentRefuses(t *testing.T) {
	fixture, server := activeFixtureServer(t)
	var mu sync.Mutex
	goVuln := 0
	outcome, _ := runHelper(t, activeHelperPlan(server.URL), map[string]string{"credential": dastactivetest.Secret}, func(r ports.DASTRequest) bool {
		mu.Lock()
		defer mu.Unlock()
		// The crawl's one request to /go/vuln is allowed. The next one, the active baseline, is
		// refused, as when the authorization window closes during the scan.
		if strings.Contains(r.URL, "/go/vuln") {
			goVuln++
			return goVuln == 1
		}
		return true
	})
	if outcome.Active == nil || !outcome.Active.Incomplete || outcome.Active.Reason != dastactive.ReasonNotAuthorized {
		t.Fatalf("active=%+v", outcome.Active)
	}
	served := 0
	for _, r := range fixture.Requests() {
		if r.Path == "/go/vuln" {
			served++
		}
		if strings.HasPrefix(r.Path, "/xss/") && strings.Contains(r.Query, "sx") {
			t.Fatalf("probe sent after the parent refused: %+v", r)
		}
	}
	if served != 1 {
		t.Fatalf("/go/vuln served %d times, want only the crawl request", served)
	}
}

func TestRunHelperValidatesActivePlanBeforeAnyRequest(t *testing.T) {
	fixture, server := activeFixtureServer(t)
	for name, mutate := range map[string]func(*ports.DASTPlan){
		"no crawl":       func(p *ports.DASTPlan) { p.Crawl = nil },
		"unknown check":  func(p *ports.DASTPlan) { p.Active.CheckIDs = []string{"sqli-time"} },
		"budget ceiling": func(p *ports.DASTPlan) { p.Active.MaxRequests = ports.MaxDASTActiveRequests + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			plan := activeHelperPlan(server.URL)
			mutate(&plan)
			input, _ := json.Marshal(plan)
			if err := RunHelper(context.Background(), bytes.NewReader(input), io.Discard); err == nil {
				t.Fatal("invalid active plan accepted")
			}
		})
	}
	if n := len(fixture.Requests()); n != 0 {
		t.Fatalf("fixture served %d requests for invalid plans", n)
	}
}
