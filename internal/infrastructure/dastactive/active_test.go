package dastactive

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive/dastactivetest"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var allChecks = []string{dastcheck.ActiveXSSReflected, dastcheck.ActiveSQLiError, dastcheck.ActiveSQLiBoolean, dastcheck.ActivePathTraversal, dastcheck.ActiveOpenRedirect, dastcheck.ActiveSSTI}

func testRedact(s string) string {
	return redact.String(strings.ReplaceAll(s, "password=hunter2", "password=[REDACTED]"), []string{dastactivetest.Secret})
}

func fixedOptions(base *url.URL) Options {
	return Options{Base: base, Redact: testRedact, Nonce: "0badc0de", Numbers: func() (int, int) { return 437, 611 }}
}

// newFixture starts the vulnerable fixture and crawls it once through dastcrawl, so discovery
// sees the same surface and observations the helper would.
func newFixture(t *testing.T) (*dastactivetest.Fixture, *httptest.Server, *url.URL, dastcrawl.Result) {
	t.Helper()
	fixture := &dastactivetest.Fixture{}
	server := httptest.NewServer(fixture)
	t.Cleanup(server.Close)
	base, _ := url.Parse(server.URL)
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	result, err := dastcrawl.Crawl(context.Background(), dastcrawl.Input{Target: server.URL, Seeds: []dastsurface.Request{{Method: "GET", URL: server.URL + "/"}}},
		dastcrawl.Limits{Depth: 1, Pages: 100, Requests: 100, WallClock: time.Minute},
		func(ctx context.Context, requests []dastsurface.Request) (ports.DASTOutcome, error) {
			var out ports.DASTOutcome
			for _, r := range requests {
				if !strings.HasSuffix(r.ExecutionURL, "/") {
					continue // only the index is fetched; discovery needs its links and forms
				}
				resp, err := client.Get(r.ExecutionURL)
				if err != nil {
					return out, err
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				out.Observations = append(out.Observations, ports.DASTObservation{Method: "GET", URL: r.ExecutionURL, Status: resp.StatusCode, BodyExcerpt: string(body)})
			}
			return out, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	return fixture, server, base, result
}

func clientSender(server *httptest.Server, base *url.URL, sent *atomic.Int64) Sender {
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, request Request) (Response, error) {
		target, err := url.Parse(request.URL)
		if err != nil || !sameOrigin(base, target) {
			return Response{}, ErrOutOfScope
		}
		var body io.Reader
		if request.Form != nil {
			body = strings.NewReader(request.Form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
		if err != nil {
			return Response{}, err
		}
		if request.Form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if sent != nil {
			sent.Add(1)
		}
		resp, err := client.Do(req)
		if err != nil {
			return Response{}, err
		}
		defer func() { _ = resp.Body.Close() }()
		read, _ := io.ReadAll(io.LimitReader(resp.Body, ports.DefaultDASTActiveResponseBytes))
		return Response{Status: resp.StatusCode, Header: resp.Header.Clone(), Body: read}, nil
	}
}

func findingSet(proofs []ports.DASTActiveProof) []string {
	out := make([]string, 0, len(proofs))
	for _, p := range proofs {
		u, _ := url.Parse(p.Endpoint)
		out = append(out, p.CheckID+" "+p.Method+" "+u.Path)
	}
	sort.Strings(out)
	return out
}

func TestActiveChecksDetectVulnerableAndIgnoreSafeEndpoints(t *testing.T) {
	_, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, true, nil)
	plan := ports.DASTActivePlan{CheckIDs: allChecks}
	outcome, err := Run(context.Background(), plan, discovery, clientSender(server, base, nil), fixedOptions(base))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Incomplete {
		t.Fatalf("outcome incomplete: %+v", outcome)
	}
	want := []string{
		"open-redirect GET /go/vuln",
		"path-traversal GET /file/vuln",
		"sqli-boolean GET /sqli/bool/num",
		"sqli-boolean GET /sqli/bool/vuln",
		"sqli-error GET /sqli/error/vuln",
		"ssti-arithmetic GET /tpl/vuln",
		"xss-reflected GET /xss/form",
		"xss-reflected GET /xss/two",
		"xss-reflected GET /xss/vuln",
		"xss-reflected POST /xss/post",
	}
	got := findingSet(outcome.Proofs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	verifier := Verifier{}
	for _, proof := range outcome.Proofs {
		if err := verifier.VerifyActiveProof(proof); err != nil {
			t.Errorf("%s %s: %v", proof.CheckID, proof.Endpoint, err)
		}
		switch proof.CheckID {
		case dastcheck.ActiveSQLiBoolean:
			if proof.Endpoint == server.URL+"/sqli/bool/num" && proof.Signature != "boolean_differential:numeric" {
				t.Errorf("numeric parameter proved with %s", proof.Signature)
			}
		case dastcheck.ActivePathTraversal:
			if got := proof.Exchanges[1].Excerpt; got != "ID=fixture\nPRETTY_NAME=\"Fixture Linux 1\"" {
				t.Errorf("traversal evidence kept more than the signature lines: %q", got)
			}
		}
	}
}

func TestActiveEvidenceIsRedacted(t *testing.T) {
	_, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
	for i := range discovery.Points {
		discovery.Points[i].Values.Set("sibling", "sibling-value-"+dastactivetest.Secret)
	}
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks}, discovery, clientSender(server, base, nil), fixedOptions(base))
	if err != nil || len(outcome.Proofs) == 0 {
		t.Fatalf("outcome=%+v err=%v", outcome, err)
	}
	raw, _ := json.Marshal(outcome)
	for _, leaked := range []string{dastactivetest.Secret, "hunter2", "sibling-value", "VERSION_CODENAME", "HOME_URL"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("evidence contains %q", leaked)
		}
	}
	if !strings.Contains(string(raw), "%5BREDACTED%5D") {
		t.Fatal("no redaction marker in evidence")
	}
}

func TestActiveRequestBudgetsAreHonoured(t *testing.T) {
	t.Run("scan budget", func(t *testing.T) {
		fixture, server, base, crawl := newFixture(t)
		before := len(fixture.Requests())
		var sent atomic.Int64
		discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
		outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks, MaxRequests: 7}, discovery, clientSender(server, base, &sent), fixedOptions(base))
		if err != nil {
			t.Fatal(err)
		}
		if !outcome.Incomplete || outcome.Reason != ReasonRequestBudget || outcome.Requests != 7 || sent.Load() != 7 || len(fixture.Requests())-before != 7 {
			t.Fatalf("outcome=%+v sent=%d served=%d", outcome, sent.Load(), len(fixture.Requests())-before)
		}
		if outcome.Skipped == 0 {
			t.Fatal("untested insertion points were not reported as skipped")
		}
	})
	t.Run("parameter budget", func(t *testing.T) {
		fixture, server, base, crawl := newFixture(t)
		before := len(fixture.Requests())
		discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
		const perParam = 3
		if _, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks, MaxRequestsPerParameter: perParam}, discovery, clientSender(server, base, nil), fixedOptions(base)); err != nil {
			t.Fatal(err)
		}
		originals := map[string]string{}
		for _, p := range discovery.Points {
			originals[p.Endpoint[len(server.URL):]+" "+p.Param] = p.Values.Get(p.Param)
		}
		probes := map[string]int{}
		for _, r := range fixture.Requests()[before:] {
			values, _ := url.ParseQuery(r.Query)
			for name, vals := range values {
				key := r.Path + " " + name
				if original, ok := originals[key]; ok && vals[0] != original {
					probes[key]++
				}
			}
		}
		for key, n := range probes {
			if n > perParam {
				t.Errorf("%s received %d probes, budget %d", key, n, perParam)
			}
		}
		if len(probes) == 0 {
			t.Fatal("no probe reached the fixture")
		}
	})
	t.Run("response cap", func(t *testing.T) {
		_, server, base, crawl := newFixture(t)
		discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
		outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}, discovery, clientSender(server, base, nil), fixedOptions(base))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range outcome.Proofs {
			if strings.HasSuffix(p.Endpoint, "/xss/late") {
				t.Fatal("a reflection past the response cap was detected")
			}
		}
	})
}

func TestActiveStopsAtFirstConfirmationPerRequest(t *testing.T) {
	fixture, server, base, crawl := newFixture(t)
	before := len(fixture.Requests())
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}, discovery, clientSender(server, base, nil), fixedOptions(base))
	if err != nil {
		t.Fatal(err)
	}
	two := 0
	for _, p := range outcome.Proofs {
		if strings.HasSuffix(p.Endpoint, "/xss/two") {
			two++
		}
	}
	probes := 0
	for _, r := range fixture.Requests()[before:] {
		if r.Path == "/xss/two" && strings.Contains(r.Query, "sx") {
			probes++
		}
	}
	if two != 1 || probes != 1 {
		t.Fatalf("/xss/two proofs=%d probes=%d, want 1 and 1", two, probes)
	}
}

func TestActiveRefusesOutOfScopeAndStopsWhenNotAuthorized(t *testing.T) {
	fixture, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, true, nil)
	for _, p := range discovery.Points {
		if !strings.HasPrefix(p.Endpoint, server.URL) {
			t.Fatalf("cross-origin form became an insertion point: %s", p.Endpoint)
		}
	}
	if discovery.Skipped == 0 {
		t.Fatal("cross-origin form was not counted as skipped")
	}
	// A forged cross-origin point is refused before any request exists.
	forged := Discovery{Points: []Point{{Method: "GET", Endpoint: "http://other.invalid/x", Location: LocationQuery, Param: "q", Values: url.Values{"q": {"1"}}}}}
	var sent atomic.Int64
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks}, forged, clientSender(server, base, &sent), fixedOptions(base))
	if err != nil || sent.Load() != 0 || outcome.Requests != 0 {
		t.Fatalf("forged point: outcome=%+v sent=%d err=%v", outcome, sent.Load(), err)
	}
	// The parent refusing a request ends the phase at once.
	before := len(fixture.Requests())
	calls := 0
	deny := func(ctx context.Context, r Request) (Response, error) {
		calls++
		if calls > 2 {
			return Response{}, ErrNotAuthorized
		}
		return clientSender(server, base, nil)(ctx, r)
	}
	outcome, err = Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks}, discovery, deny, fixedOptions(base))
	if err != nil || !outcome.Incomplete || outcome.Reason != ReasonNotAuthorized || calls != 3 || len(fixture.Requests())-before != 2 {
		t.Fatalf("outcome=%+v calls=%d served=%d err=%v", outcome, calls, len(fixture.Requests())-before, err)
	}
}

func TestActiveDiscoveryRespectsFormsAndDenyList(t *testing.T) {
	_, _, base, crawl := newFixture(t)
	getOnly := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
	withPost := Discover(base, crawl.Surface.Requests, crawl.Observations, true, nil)
	for _, p := range getOnly.Points {
		if p.Method != "GET" {
			t.Fatalf("POST point without opt-in: %+v", p)
		}
		if p.Param == "csrf_token" {
			t.Fatal("anti-forgery token became an insertion point")
		}
	}
	posts := 0
	for _, p := range withPost.Points {
		if p.Method == "POST" {
			posts++
			if p.Param != "comment" || p.Values.Get("pw") != "" || !p.Values.Has("pw") {
				t.Fatalf("POST point %+v", p)
			}
		}
	}
	if posts != 1 {
		t.Fatalf("POST points=%d want 1", posts)
	}
	denied := Discover(base, crawl.Surface.Requests, crawl.Observations, false, func(p string) bool { return strings.HasPrefix(p, "/sqli") })
	for _, p := range denied.Points {
		if strings.Contains(p.Endpoint, "/sqli") {
			t.Fatalf("denied path became an insertion point: %s", p.Endpoint)
		}
	}
}

func TestNormalizePlanRefusesAboveCeilings(t *testing.T) {
	for name, plan := range map[string]ports.DASTActivePlan{
		"no checks":     {},
		"unknown check": {CheckIDs: []string{"sqli-time"}},
		"duplicate":     {CheckIDs: []string{"xss-reflected", "xss-reflected"}},
		"per param":     {CheckIDs: allChecks, MaxRequestsPerParameter: ports.MaxDASTActiveRequestsPerParameter + 1},
		"per scan":      {CheckIDs: allChecks, MaxRequests: ports.MaxDASTActiveRequests + 1},
		"response cap":  {CheckIDs: allChecks, MaxResponseBytes: ports.MaxDASTActiveResponseBytes + 1},
		"timeout":       {CheckIDs: allChecks, RequestTimeout: ports.MaxDASTActiveRequestTimeout + time.Second},
		"passive check": {CheckIDs: []string{"security-headers"}},
	} {
		if _, err := NormalizePlan(plan); err == nil {
			t.Errorf("%s: plan accepted", name)
		}
	}
}

func TestVerifierRejectsTamperedProofs(t *testing.T) {
	_, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, true, nil)
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks}, discovery, clientSender(server, base, nil), fixedOptions(base))
	if err != nil {
		t.Fatal(err)
	}
	byCheck := map[string]ports.DASTActiveProof{}
	var postXSS ports.DASTActiveProof
	for _, p := range outcome.Proofs {
		if p.Method == "POST" {
			postXSS = p
			continue
		}
		byCheck[p.CheckID] = p
	}
	if postXSS.CheckID == "" {
		t.Fatal("no POST proof to tamper")
	}
	if len(byCheck) != len(allChecks) {
		t.Fatalf("checks with proofs=%d", len(byCheck))
	}
	rehash := func(p ports.DASTActiveProof) ports.DASTActiveProof { p.Hash = ProofHash(p); return p }
	copyEx := func(p ports.DASTActiveProof) ports.DASTActiveProof {
		p.Exchanges = append([]ports.DASTActiveExchange(nil), p.Exchanges...)
		return p
	}
	cases := map[string]func() ports.DASTActiveProof{
		"hash": func() ports.DASTActiveProof {
			p := byCheck[dastcheck.ActiveXSSReflected]
			p.Hash = strings.Repeat("0", 64)
			return p
		},
		"unknown check": func() ports.DASTActiveProof {
			p := byCheck[dastcheck.ActiveXSSReflected]
			p.CheckID = "sqli-time"
			return rehash(p)
		},
		"xss escaped excerpt": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].Excerpt = strings.ReplaceAll(p.Exchanges[0].Excerpt, "<sx", "&lt;sx")
			return rehash(p)
		},
		"xss json response": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].ContentType = "application/json"
			return rehash(p)
		},
		"sqli error in baseline only": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSQLiError])
			p.Exchanges[1].Excerpt = "item 1"
			return rehash(p)
		},
		"sqli error stacked payload": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSQLiError])
			p.Exchanges[1].Payload += "; DROP TABLE x"
			return rehash(p)
		},
		"boolean false equals baseline": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSQLiBoolean])
			p.Exchanges[3].NormalizedSHA256 = p.Exchanges[0].NormalizedSHA256
			p.Exchanges[3].Status = p.Exchanges[0].Status
			return rehash(p)
		},
		"boolean unstable baseline": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSQLiBoolean])
			p.Exchanges[1].NormalizedSHA256 = strings.Repeat("e", 64)
			return rehash(p)
		},
		"traversal extra content": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActivePathTraversal])
			p.Exchanges[1].Excerpt += "\nroot:x:0:0:root:/root:/bin/sh"
			return rehash(p)
		},
		"redirect in scope": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveOpenRedirect])
			p.Exchanges[0].Location = "/home"
			return rehash(p)
		},
		"ssti wrong product": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSSTI])
			p.Exchanges[1].Excerpt = strings.ReplaceAll(p.Exchanges[1].Excerpt, "267007", "267008")
			return rehash(p)
		},
		"sibling not redacted": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].URL += "&extra=plain"
			return rehash(p)
		},
		"form sibling not redacted": func() ports.DASTActiveProof {
			p := copyEx(postXSS)
			p.Exchanges[0].Body += "&pw=plain"
			return rehash(p)
		},
		"form sent as query": func() ports.DASTActiveProof {
			p := postXSS
			p.Location = LocationQuery
			return rehash(p)
		},
		"excerpt from an empty body": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].BodyBytes, p.Exchanges[0].BodySHA256 = 0, emptyBodySHA256
			return rehash(p)
		},
		"zero bytes with another digest": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].BodyBytes = 0
			return rehash(p)
		},
		"empty digest with a body size": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSSTI])
			p.Exchanges[1].BodySHA256 = emptyBodySHA256
			return rehash(p)
		},
		"contradiction in a baseline": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveSQLiError])
			p.Exchanges[0].BodyBytes = 0
			return rehash(p)
		},
		"excerpt longer than the body": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].Excerpt = xssPayload(p.Marker)
			p.Exchanges[0].BodyBytes = len(p.Exchanges[0].Excerpt) - 1
			return rehash(p)
		},
		"excerpt from a 204 response": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].Status = 204
			return rehash(p)
		},
		"excerpt from a 304 response": func() ports.DASTActiveProof {
			p := copyEx(byCheck[dastcheck.ActiveXSSReflected])
			p.Exchanges[0].Status = 304
			return rehash(p)
		},
		"payload in another parameter": func() ports.DASTActiveProof {
			p := byCheck[dastcheck.ActiveXSSReflected]
			p.Parameter = "other"
			return rehash(p)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			if err := (Verifier{}).VerifyActiveProof(build()); err == nil {
				t.Fatal("tampered proof verified")
			}
		})
	}
}

func TestBooleanCheckNeedsAStableBaseline(t *testing.T) {
	_, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
	var flaky []Point
	for _, p := range discovery.Points {
		if strings.HasSuffix(p.Endpoint, "/sqli/bool/flaky") {
			flaky = append(flaky, p)
		}
	}
	if len(flaky) != 1 {
		t.Fatalf("flaky points=%d", len(flaky))
	}
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveSQLiBoolean}}, Discovery{Points: flaky}, clientSender(server, base, nil), fixedOptions(base))
	if err != nil || len(outcome.Proofs) != 0 {
		t.Fatalf("alternating page proved a boolean differential: %+v err=%v", outcome.Proofs, err)
	}
}

func TestProberCapsResponsesItReads(t *testing.T) {
	base, _ := url.Parse("http://203.0.113.10")
	point := Point{Method: "GET", Endpoint: "http://203.0.113.10/s", Location: LocationQuery, Param: "q", Values: url.Values{"q": {"a"}}}
	// The Sender returns far more than the plan allows; the prober must not look past the cap.
	big := func(_ context.Context, r Request) (Response, error) {
		u, _ := url.Parse(r.URL)
		return Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(strings.Repeat("x", 8192) + u.Query().Get("q"))}, nil
	}
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}, MaxResponseBytes: 4096}, Discovery{Points: []Point{point}}, big, fixedOptions(base))
	if err != nil || len(outcome.Proofs) != 0 || outcome.Requests != 2 {
		t.Fatalf("reflection past the cap was read: outcome=%+v err=%v", outcome, err)
	}
}

func TestCrawledValuesNeverReachEvidence(t *testing.T) {
	_, server, base, crawl := newFixture(t)
	discovery := Discover(base, crawl.Surface.Requests, crawl.Observations, false, nil)
	const crawled = "crawled-value-4d2c"
	var points []Point
	for _, p := range discovery.Points {
		if strings.HasSuffix(p.Endpoint, "/sqli/error/vuln") || strings.HasSuffix(p.Endpoint, "/file/vuln") || strings.HasSuffix(p.Endpoint, "/tpl/vuln") {
			if strings.HasSuffix(p.Endpoint, "/file/vuln") {
				p.Values.Set(p.Param, "docs/"+crawled+".txt")
			} else {
				p.Values.Set(p.Param, crawled)
			}
			points = append(points, p)
		}
	}
	outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: allChecks}, Discovery{Points: points}, clientSender(server, base, nil), fixedOptions(base))
	if err != nil || len(outcome.Proofs) < 3 {
		t.Fatalf("proofs=%d err=%v", len(outcome.Proofs), err)
	}
	raw, _ := json.Marshal(outcome.Proofs)
	if strings.Contains(string(raw), "crawled-value") {
		t.Fatalf("crawled value reached evidence: %s", raw)
	}
	if !strings.Contains(string(raw), OriginalValue) {
		t.Fatal("no original-value placeholder recorded")
	}
	for _, proof := range outcome.Proofs {
		if err := (Verifier{}).VerifyActiveProof(proof); err != nil {
			t.Errorf("%s: %v", proof.CheckID, err)
		}
	}
}

func TestNonASCIIProofSurvivesTheEvidenceRoundTrip(t *testing.T) {
	base, _ := url.Parse("http://203.0.113.10")
	cjk := strings.Repeat("漢字テキスト", 120)
	latin1 := strings.Repeat("caf\xe9 ", 120)
	for name, filler := range map[string]string{"cjk": cjk, "latin-1": latin1} {
		t.Run(name, func(t *testing.T) {
			point := Point{Method: "GET", Endpoint: "http://203.0.113.10/s", Location: LocationQuery, Param: "q", Values: url.Values{"q": {"a"}}}
			send := func(_ context.Context, r Request) (Response, error) {
				u, _ := url.Parse(r.URL)
				return Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<p>" + filler + u.Query().Get("q") + filler + "</p>")}, nil
			}
			outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}, Discovery{Points: []Point{point}}, send, fixedOptions(base))
			if err != nil || len(outcome.Proofs) != 1 {
				t.Fatalf("proofs=%d err=%v", len(outcome.Proofs), err)
			}
			raw, _ := json.Marshal(outcome.Proofs[0])
			var sealed ports.DASTActiveProof
			if err := json.Unmarshal(raw, &sealed); err != nil {
				t.Fatal(err)
			}
			if err := (Verifier{}).VerifyActiveProof(sealed); err != nil {
				t.Fatalf("sealed proof rejected: %v", err)
			}
		})
	}
}

func TestDiscoverySkipsStateChangingPathsAndSecretNames(t *testing.T) {
	base, _ := url.Parse("http://203.0.113.10")
	surface := []dastsurface.Request{
		{Method: "GET", URL: "http://203.0.113.10/account/deactivate?confirm=1", ExecutionURL: "http://203.0.113.10/account/deactivate?confirm=1"},
		{Method: "GET", URL: "http://203.0.113.10/cb?code=abc&state=xyz&reset_key=k&user_token=t&q=1", ExecutionURL: "http://203.0.113.10/cb?code=abc&state=xyz&reset_key=k&user_token=t&q=1"},
		{Method: "GET", URL: "http://203.0.113.10/big?q=1", ExecutionURL: "http://203.0.113.10/big?q=" + strings.Repeat("x", MaxEncodedValues)},
	}
	discovery := Discover(base, surface, nil, false, nil)
	if len(discovery.Points) != 1 || discovery.Points[0].Param != "q" || !strings.HasSuffix(discovery.Points[0].Endpoint, "/cb") {
		t.Fatalf("points=%+v", discovery.Points)
	}
	if discovery.Skipped != 2 {
		t.Fatalf("skipped=%d want 2", discovery.Skipped)
	}
}

func TestRunRequiresRedactorAndValidNonce(t *testing.T) {
	base, _ := url.Parse("http://127.0.0.1")
	plan := ports.DASTActivePlan{CheckIDs: allChecks}
	if _, err := Run(context.Background(), plan, Discovery{}, func(context.Context, Request) (Response, error) { return Response{}, nil }, Options{Base: base}); err == nil {
		t.Fatal("run without a redactor accepted")
	}
	if _, err := Run(context.Background(), plan, Discovery{}, func(context.Context, Request) (Response, error) { return Response{}, nil }, Options{Base: base, Redact: testRedact, Nonce: "NOTHEX!!"}); err == nil {
		t.Fatal("invalid nonce accepted")
	}
	if _, err := Run(context.Background(), plan, Discovery{}, nil, Options{Base: base, Redact: testRedact}); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("nil sender err=%v", err)
	}
}

// window cuts an excerpt the way records sealed earlier did: the page around [start, start+length), at
// most MaxDASTActiveExcerptBytes long.
func window(body []byte, start, length int) string {
	half := (ports.MaxDASTActiveExcerptBytes - length) / 2
	if half < 0 {
		half = 0
	}
	from := max(start-half, 0)
	to := min(start+length+half, len(body))
	return string(body[from:to])
}

// Redaction and UTF-8 repair can make an excerpt longer than the body it came from, and the excerpt
// window can cut a placeholder in two. A credential such as TED is even redacted inside an earlier
// placeholder. None of that is a contradiction, so records that hold such an excerpt must still verify.
func TestVerifierAcceptsExcerptsGrownByRedaction(t *testing.T) {
	bodies := []string{"", "k=a ", "k=a k=b k=c ", "\xff \xfe ", "https://u@h/ ", "crawled1 ", "Hello TED ", "k=a TED ", strings.Repeat("k=a ", 200)}
	for n := 460; n < 560; n++ {
		bodies = append(bodies, "k=a"+strings.Repeat("x", n), "crawled1"+strings.Repeat("x", n), "https://u@"+strings.Repeat("x", n),
			strings.Repeat("x", n)+"k=a")
	}
	secret := regexp.MustCompile(`k=[a-z]`)
	base := &url.URL{Scheme: "https", Host: "app.test"}
	grown := 0
	for _, around := range bodies {
		for _, page := range []func(q string) string{
			func(q string) string { return around + q },
			func(q string) string { return q + around },
		} {
			var body []byte
			values := url.Values{"q": {"tea"}, "sid": {"crawled1"}}
			redactAll := func(s string) string {
				return redact.String(strings.ReplaceAll(secret.ReplaceAllString(s, "k=[REDACTED]"), "TED", "[REDACTED]"), nil)
			}
			outcome, err := Run(t.Context(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}},
				Discovery{Points: []Point{{Method: "GET", Endpoint: "https://app.test/s", Location: LocationQuery, Param: "q", Values: values}}},
				func(_ context.Context, r Request) (Response, error) {
					u, err := url.Parse(r.URL)
					if err != nil {
						return Response{}, err
					}
					body = []byte(page(u.Query().Get("q")))
					return Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: body}, nil
				}, Options{Base: base, Redact: redactAll})
			if err != nil || len(outcome.Proofs) != 1 {
				t.Fatalf("body %.20q: proofs=%d err=%v", around, len(outcome.Proofs), err)
			}
			// Give the proof the page window a record sealed earlier holds.
			stored := &outcome.Proofs[0]
			redacted, needle := []byte(scrubCrawled(redactAll(string(body)), values)), "<sx"+stored.Marker
			stored.Exchanges[0].Excerpt = truncate(redactAll(window(redacted, indexFoldASCII(redacted, needle), len(needle))), ports.MaxDASTActiveExcerptBytes)
			stored.Hash = ProofHash(*stored)
			if err := (Verifier{}).VerifyActiveProof(*stored); err != nil {
				t.Errorf("body %.20q (%d bytes): %v", around, len(around), err)
			}
			if ex := outcome.Proofs[0].Exchanges[0]; len(ex.Excerpt) > ex.BodyBytes {
				grown++
			}
		}
	}
	if grown == 0 {
		t.Fatal("no excerpt grew past its body, so the test proves nothing")
	}
}
