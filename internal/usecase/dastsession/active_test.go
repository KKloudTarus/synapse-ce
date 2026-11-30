package dastsession

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// activeEngine records the plan and authorizes each scripted helper request through the parent
// callback, as dastengine.Engine does over the authorization pipe.
type activeEngine struct {
	authorizingEngine
	calls int
	plan  ports.DASTPlan
}

func (e *activeEngine) Run(ctx context.Context, plan ports.DASTPlan, env []string, authorize func(context.Context, ports.DASTRequest) error) (ports.DASTOutcome, error) {
	e.calls++
	e.plan = plan
	if _, err := e.authorizingEngine.Run(ctx, plan, env, authorize); err != nil {
		return ports.DASTOutcome{}, err
	}
	return ports.DASTOutcome{Active: &ports.DASTActiveOutcome{Requests: len(e.requests), Proofs: []ports.DASTActiveProof{{CheckID: "unfiltered-proof-marker"}}}}, nil
}

func activePlan() ports.DASTActivePlan {
	return ports.DASTActivePlan{CheckIDs: []string{"xss-reflected"}, MaxRequests: 10, MaxRequestsPerParameter: 4}
}

func crawlInput() (dastcrawl.Input, dastcrawl.Limits) {
	return dastcrawl.Input{Target: "https://203.0.113.10/"}, dastcrawl.Limits{Depth: 1, Pages: 1, Requests: 1, WallClock: time.Minute}
}

func TestCrawlAndProbeRequiresActiveApproval(t *testing.T) {
	engine := &activeEngine{}
	service, passive, _, _ := sessionFixture(t, engine)
	input, limits := crawlInput()
	if _, _, err := service.CrawlAndProbe(context.Background(), passive, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1, activePlan()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("passive approval ran an active scan: err=%v", err)
	}
	if engine.calls != 0 {
		t.Fatalf("helper started %d time(s) without an active approval", engine.calls)
	}
	service, active, _, _ := sessionFixtureFor(t, engine, ToolActiveDAST, ActionActiveDAST)
	if _, err := service.CrawlWithRate(context.Background(), active, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("active approval reused for a passive crawl: err=%v", err)
	}
}

func TestCrawlAndProbeRefusesAutoApproval(t *testing.T) {
	engine := &activeEngine{}
	service, admitted, _, _ := sessionFixtureWith(t, engine, ToolActiveDAST, ActionActiveDAST, agent.ModeAuto, agent.RiskActive)
	if admitted.DecidedBy() != "auto" {
		t.Fatalf("fixture decidedBy=%q", admitted.DecidedBy())
	}
	input, limits := crawlInput()
	if _, _, err := service.CrawlAndProbe(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1, activePlan()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("auto-approved active scan err=%v", err)
	}
	if engine.calls != 0 {
		t.Fatal("helper started on an auto approval")
	}
}

func TestCrawlAndProbeAuthorizesEveryActiveRequest(t *testing.T) {
	engine := &activeEngine{authorizingEngine: authorizingEngine{requests: []ports.DASTRequest{
		{Method: "GET", URL: "https://203.0.113.10/search?q=%5BREDACTED%5D"},
		{Method: "POST", URL: "https://203.0.113.10/login"},
	}}}
	service, admitted, _, audit := sessionFixtureFor(t, engine, ToolActiveDAST, ActionActiveDAST)
	input, limits := crawlInput()
	_, outcome, err := service.CrawlAndProbe(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1, activePlan())
	if err != nil {
		t.Fatal(err)
	}
	if engine.plan.Active == nil || engine.plan.Active.MaxRequests != 10 || engine.plan.Crawl == nil || outcome.Requests != 2 {
		t.Fatalf("plan=%+v outcome=%+v", engine.plan, outcome)
	}
	authorized, preflight := 0, 0
	for _, entry := range audit.entries {
		if entry.Action == ActionActiveDAST && entry.Metadata["method"] != "" {
			authorized++
		}
		if entry.Action == ActionActiveDAST && entry.Metadata["phase"] == "active_preflight" {
			preflight++
		}
	}
	if authorized != 2 || preflight != 1 {
		t.Fatalf("authorized=%d preflight=%d audit=%+v", authorized, preflight, audit.entries)
	}
	if len(outcome.Proofs) != 1 {
		t.Fatalf("proofs were not returned to the workflow: %+v", outcome)
	}
	items, err := service.evidence.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Kind == evidenceKindSession && strings.Contains(string(item.Content), "unfiltered-proof-marker") {
			t.Fatal("session evidence sealed unfiltered active proofs")
		}
	}
}

func TestCrawlAndProbeRefusesBeforeTheHelperStarts(t *testing.T) {
	for name, mutate := range map[string]func(*testClock){
		"expired window": func(clock *testClock) { clock.now = clock.now.Add(2 * time.Hour) },
		"not yet open":   func(clock *testClock) { clock.now = clock.now.Add(-2 * time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			engine := &activeEngine{}
			service, admitted, clock, audit := sessionFixtureFor(t, engine, ToolActiveDAST, ActionActiveDAST)
			mutate(clock)
			input, limits := crawlInput()
			if _, _, err := service.CrawlAndProbe(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1, activePlan()); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err=%v, want ErrForbidden", err)
			}
			if engine.calls != 0 {
				t.Fatal("helper started outside the authorization window")
			}
			denied := false
			for _, entry := range audit.entries {
				if entry.Action == ActionActiveDAST+".denied" && entry.Metadata["reason"] == "expired_window" {
					denied = true
				}
			}
			if !denied {
				t.Fatalf("denial not audited: %+v", audit.entries)
			}
		})
	}
}

func TestCrawlAndProbeRefusesRequestsLeavingScopeOrWindow(t *testing.T) {
	for name, configure := range map[string]func(*activeEngine, *testClock){
		"other host": func(engine *activeEngine, _ *testClock) {
			engine.requests = []ports.DASTRequest{{Method: "GET", URL: "https://outside.example/search?q=x"}}
		},
		"window closes mid-scan": func(engine *activeEngine, clock *testClock) {
			engine.requests = []ports.DASTRequest{{Method: "GET", URL: "https://203.0.113.10/a?q=1"}, {Method: "GET", URL: "https://203.0.113.10/b?q=1"}}
			engine.before = func(i int) {
				if i == 1 {
					clock.now = clock.now.Add(2 * time.Hour)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			engine := &activeEngine{}
			service, admitted, clock, _ := sessionFixtureFor(t, engine, ToolActiveDAST, ActionActiveDAST)
			configure(engine, clock)
			input, limits := crawlInput()
			if _, _, err := service.CrawlAndProbe(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), input, limits, 1, 1, activePlan()); !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err=%v, want ErrForbidden", err)
			}
		})
	}
}
