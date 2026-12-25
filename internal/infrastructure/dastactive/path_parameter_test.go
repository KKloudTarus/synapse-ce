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
