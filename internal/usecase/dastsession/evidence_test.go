package dastsession

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type outcomeEngine struct{ outcome ports.DASTOutcome }

func (e outcomeEngine) Run(context.Context, ports.DASTPlan, []string, func(context.Context, ports.DASTRequest) error) (ports.DASTOutcome, error) {
	return e.outcome, nil
}

// The workflow evaluates the returned outcome, so sealing must sanitize a copy and leave it intact.
func TestSessionEvidenceKeepsNoPrivateValue(t *testing.T) {
	private := func() ports.DASTOutcome {
		request := dastsurface.Request{Method: "GET", URL: "https://203.0.113.10/a;jsessionid=INERTSECRET", ExecutionURL: "https://203.0.113.10/a;jsessionid=INERTSECRET?sid=INERTSECRET"}
		return ports.DASTOutcome{
			Observations: []ports.DASTObservation{{Method: "GET", URL: request.ExecutionURL, Status: 200, BodySHA256: strings.Repeat("a", 64), BodyBytes: 30, BodyExcerpt: `{"access_token":"INERTSECRET"}`, Headers: []string{"Strict-Transport-Security: valid"}, HeadersCaptured: true}},
			Surface:      dastsurface.Surface{Requests: []dastsurface.Request{request}},
			Coverage:     dastsurface.Coverage{Entries: []dastsurface.CoverageEntry{{Request: request, Status: dastsurface.CoverageRequested}}},
		}
	}
	for _, name := range []string{"replay", "crawl"} {
		t.Run(name, func(t *testing.T) {
			service, admitted, _, _ := sessionFixture(t, outcomeEngine{private()})
			var observations []ports.DASTObservation
			var surface dastsurface.Surface
			if name == "replay" {
				outcome, err := service.ExecuteWithBinding(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), nil)
				if err != nil {
					t.Fatal(err)
				}
				observations, surface = outcome.Observations, outcome.Surface
			} else {
				input, limits := crawlInput()
				result, err := service.CrawlWithRate(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1)
				if err != nil {
					t.Fatal(err)
				}
				observations, surface = result.Observations, result.Surface
			}
			if want := private(); !reflect.DeepEqual(observations, want.Observations) || !reflect.DeepEqual(surface, want.Surface) {
				t.Fatalf("sealing changed the returned outcome: %+v %+v", observations, surface)
			}
			items, err := service.evidence.List(context.Background(), "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			sealed := 0
			for _, item := range items {
				if item.Kind != evidenceKindSession {
					continue
				}
				sealed++
				content := string(item.Content)
				if strings.Contains(content, "INERTSECRET") {
					t.Fatalf("private value sealed: %s", content)
				}
				for _, kept := range []string{`"https://203.0.113.10/a"`, "sid=", "Strict-Transport-Security: valid", strings.Repeat("a", 64)} {
					if !strings.Contains(content, kept) {
						t.Fatalf("record lost %q: %s", kept, content)
					}
				}
			}
			if sealed != 1 {
				t.Fatalf("sealed session records = %d", sealed)
			}
		})
	}
}
