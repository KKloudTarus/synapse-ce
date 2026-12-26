package dastengine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Every check must seal the text that proves it and nothing else of the page, with the redactor the
// helper really uses.
func TestActiveProofKeepsTheMatchAndNoPrivateText(t *testing.T) {
	const (
		private = "INERTTAIL"
		leaky   = `<script>{"access_token":"INERTTAIL"}</script><p>Authorization: Bearer INERTTAIL</p><a href="/x;jsessionid=INERTTAIL">`
		marker  = "syn0badc0de0001"
	)
	page := func(body string) dastactive.Response {
		return dastactive.Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(body)}
	}
	redirect := func(location string) dastactive.Response {
		return dastactive.Response{Status: 302, Header: http.Header{"Location": {location}}, Body: []byte(leaky)}
	}
	for _, tc := range []struct {
		name, check       string
		respond           func(value string) dastactive.Response
		excerpt, location string // of the exchange that carries the payload
		baselineLocation  string
	}{
		{name: "reflected element", check: dastcheck.ActiveXSSReflected, excerpt: "<sx" + marker + ">",
			respond: func(v string) dastactive.Response { return page(leaky + v + leaky) }},
		{name: "reflected element with page text inside", check: dastcheck.ActiveXSSReflected, excerpt: "<sx" + marker + " [REDACTED]>",
			respond: func(v string) dastactive.Response {
				return page(strings.TrimSuffix(v, ">") + ` data-k="INERTTAIL">`)
			}},
		{name: "database error", check: dastcheck.ActiveSQLiError, excerpt: "You have an error in your SQL syntax",
			respond: func(v string) dastactive.Response {
				if strings.HasSuffix(v, "'") {
					return page(leaky + "You have an error in your SQL syntax near INERTTAIL")
				}
				return page("ok")
			}},
		{name: "database error after a near match", check: dastcheck.ActiveSQLiError, excerpt: "ORA-01756",
			respond: func(v string) dastactive.Response {
				if strings.HasSuffix(v, "'") {
					return page(`<a href="/help/ora-01756">help</a> ORA-01756: quoted string`)
				}
				return page("ok")
			}},
		{name: "file signature", check: dastcheck.ActivePathTraversal, excerpt: "ID=fixture\nNAME=\"Fixture\"",
			respond: func(v string) dastactive.Response {
				if strings.HasSuffix(v, "os-release") {
					return page("ID=fixture\nNAME=\"Fixture\"\nBUILD=INERTTAIL\n" + leaky)
				}
				return page("ok")
			}},
		{name: "template product", check: dastcheck.ActiveSSTI, excerpt: marker + "267007" + marker, baselineLocation: "/login?code=%5BREDACTED%5D",
			respond: func(v string) dastactive.Response {
				if strings.Contains(v, "{{") {
					return page(leaky + marker + "267007" + marker + leaky)
				}
				return redirect("/login;jsessionid=INERTTAIL?code=INERTTAIL")
			}},
		{name: "template product after a near match", check: dastcheck.ActiveSSTI, excerpt: marker + "267007" + marker,
			respond: func(v string) dastactive.Response {
				if strings.Contains(v, "{{") {
					return page(strings.ToUpper(marker) + "267007" + strings.ToUpper(marker) + " " + marker + "267007" + marker)
				}
				return page("ok")
			}},
		{name: "redirect", check: dastcheck.ActiveOpenRedirect, location: "https://" + marker + ".invalid/cb?code=%5BREDACTED%5D",
			respond: func(v string) dastactive.Response {
				return redirect(v + "cb;jsessionid=INERTTAIL?code=INERTTAIL#INERTTAIL")
			}},
		{name: "boolean difference", check: dastcheck.ActiveSQLiBoolean,
			respond: func(v string) dastactive.Response {
				if strings.HasSuffix(v, "='8") || strings.HasSuffix(v, "='y") {
					return page("none " + private)
				}
				return page("rows " + private)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The parameter name makes every check applicable.
			point := dastactive.Point{Method: "GET", Endpoint: "https://app.test/s", Location: dastactive.LocationQuery, Param: "page_url", Values: url.Values{"page_url": {"home"}}}
			outcome, err := dastactive.Run(context.Background(), ports.DASTActivePlan{CheckIDs: []string{tc.check}}, dastactive.Discovery{Points: []dastactive.Point{point}},
				func(_ context.Context, request dastactive.Request) (dastactive.Response, error) {
					u, err := url.Parse(request.URL)
					if err != nil {
						return dastactive.Response{}, err
					}
					return tc.respond(u.Query().Get("page_url")), nil
				},
				dastactive.Options{Base: &url.URL{Scheme: "https", Host: "app.test"}, Redact: redactSecrets, Nonce: "0badc0de", Numbers: func() (int, int) { return 437, 611 }})
			if err != nil || len(outcome.Proofs) != 1 {
				t.Fatalf("proofs=%d err=%v", len(outcome.Proofs), err)
			}
			proof := outcome.Proofs[0]
			if err := (dastactive.Verifier{}).VerifyActiveProof(proof); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), private) {
				t.Fatalf("proof kept private text: %s", raw)
			}
			last := proof.Exchanges[len(proof.Exchanges)-1]
			if last.Excerpt != tc.excerpt || last.Location != tc.location || proof.Exchanges[0].Location != tc.baselineLocation && len(proof.Exchanges) > 1 {
				t.Fatalf("excerpt=%q location=%q first location=%q", last.Excerpt, last.Location, proof.Exchanges[0].Location)
			}
		})
	}
}
