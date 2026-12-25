package dastactive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// A redirect can echo a credential or a crawled value that holds characters a URL path escapes.
func TestActiveProofRedactsEchoedValuesInLocation(t *testing.T) {
	const credential, crawled = "Inert^Pass|1", "crawled one^two"
	base := &url.URL{Scheme: "https", Host: "app.test"}
	for echoed, want := range map[string]string{credential: "/welcome/[REDACTED]", crawled: "/welcome/" + OriginalValue} {
		point := Point{Method: "GET", Endpoint: "https://app.test/s", Location: LocationQuery, Param: "q", Values: url.Values{"q": {"a"}, "name": {crawled}}}
		send := func(_ context.Context, request Request) (Response, error) {
			u, err := url.Parse(request.URL)
			if err != nil {
				return Response{}, err
			}
			body := "ok"
			if strings.HasSuffix(u.Query().Get("q"), "'") {
				body = "You have an error in your SQL syntax"
			}
			return Response{Status: http.StatusFound, Header: http.Header{"Location": {"/welcome/" + echoed}}, Body: []byte(body)}, nil
		}
		opts := fixedOptions(base)
		opts.Redact = func(s string) string { return strings.ReplaceAll(s, credential, "[REDACTED]") }
		outcome, err := Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveSQLiError}}, Discovery{Points: []Point{point}}, send, opts)
		if err != nil || len(outcome.Proofs) != 1 {
			t.Fatalf("proofs=%d err=%v", len(outcome.Proofs), err)
		}
		for _, exchange := range outcome.Proofs[0].Exchanges {
			if exchange.Location != want {
				t.Errorf("location=%q, want %q", exchange.Location, want)
			}
		}
	}
}
