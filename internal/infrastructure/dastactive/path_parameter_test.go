package dastactive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive/dastactivetest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The probe must still send the session path parameter, while the proof must not keep it.
func TestActiveProofDropsPathParameters(t *testing.T) {
	const parameter = ";jsessionid=INERTSECRET"
	fixture := &dastactivetest.Fixture{}
	withParameter := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, parameter) {
			withParameter++
			r.URL.Path = strings.Replace(r.URL.Path, parameter, "", 1)
		}
		fixture.ServeHTTP(w, r)
	}))
	defer server.Close()
	_, _, _, crawl := newFixture(t)
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var surface []dastsurface.Request
	for _, request := range crawl.Surface.Requests {
		u, err := url.Parse(request.ExecutionURL)
		if err != nil {
			t.Fatal(err)
		}
		if u.RawQuery != "" {
			surface = append(surface, dastsurface.Request{Method: "GET", ExecutionURL: server.URL + u.Path + parameter + "?" + u.RawQuery})
		}
	}
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	outcome, err := Run(context.Background(), plan, Discover(base, surface, nil, false, nil), clientSender(server, base, nil), fixedOptions(base))
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Proofs) == 0 || withParameter == 0 {
		t.Fatalf("proofs=%d requests with the parameter=%d", len(outcome.Proofs), withParameter)
	}
	raw, err := json.Marshal(outcome.Proofs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "INERTSECRET") {
		t.Fatalf("proof kept the path parameter: %s", raw)
	}
	for _, proof := range outcome.Proofs {
		if err := (Verifier{}).VerifyActiveProof(proof); err != nil {
			t.Fatal(err)
		}
	}
}

// A redirect can echo a credential or a crawled value, raw or escaped. Then only its host is kept.
func TestActiveProofRedactsEchoedValuesInLocation(t *testing.T) {
	const credential, crawled, target, escaped, divided = "Inert+Pass 1", "crawled one^two", "/account?tab=1", "back%2Fhome", "first;second=2"
	base := &url.URL{Scheme: "https", Host: "app.test"}
	keyValue := regexp.MustCompile(`(token|session)=[^\s&]+`)
	for location, want := range map[string]string{
		"/welcome/" + credential:                   "/[REDACTED]",
		"/welcome/" + crawled:                      "/[REDACTED]",
		"/welcome/" + escaped:                      "/[REDACTED]",
		"/w?crawled+one%5etwo=1":                   "/[REDACTED]",
		"https://sso.test/w/Inert+Pass%201/x?a=b":  "https://sso.test/[REDACTED]",
		"/w?Inert%2BPass+1=x":                      "/[REDACTED]",
		"/; %20/token=AB%26PRIVATE":                "/[REDACTED]",
		"/w?" + escaped + "=1":                     "/[REDACTED]",
		"/welcome/" + divided:                      "/[REDACTED]",
		"/cb/token=AB%26PRIVATE":                   "/[REDACTED]",
		"/^token=AB%26PRIVATE":                     "/[REDACTED]",
		target + "&ticket=PRIVATE":                 "/account?tab=%5BREDACTED%5D&ticket=%5BREDACTED%5D",
		"/account/orders?session=PRIVATE&page=two": "/account/orders?page=%5BREDACTED%5D&session=%5BREDACTED%5D",
	} {
		point := Point{Method: "GET", Endpoint: "https://app.test/s", Location: LocationQuery, Param: "q", Values: url.Values{"q": {"a"}, "name": {crawled}, "next": {target}, "raw": {escaped, divided}}}
		send := func(_ context.Context, request Request) (Response, error) {
			u, err := url.Parse(request.URL)
			if err != nil {
				return Response{}, err
			}
			body := "ok"
			if strings.HasSuffix(u.Query().Get("q"), "'") {
				body = "You have an error in your SQL syntax"
			}
			return Response{Status: http.StatusFound, Header: http.Header{"Location": {location}}, Body: []byte(body)}, nil
		}
		opts := fixedOptions(base)
		opts.Redact = func(s string) string {
			return keyValue.ReplaceAllString(strings.ReplaceAll(s, credential, "[REDACTED]"), "$1=[REDACTED]")
		}
		outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveSQLiError}}, Discovery{Points: []Point{point}}, send, opts)
		if err != nil || len(outcome.Proofs) != 1 {
			t.Fatalf("proofs=%d err=%v", len(outcome.Proofs), err)
		}
		for _, exchange := range outcome.Proofs[0].Exchanges {
			if exchange.Location != want {
				t.Errorf("%s: location=%q, want %q", location, exchange.Location, want)
			}
		}
	}
}
