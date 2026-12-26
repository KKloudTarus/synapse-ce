package reachproof

import (
	"context"
	"errors"
	"maps"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// goGraph answers as the Go call graph does: a symbol that it does not know is not reachable.
type goGraph struct {
	reached map[string]bool
	builds  int
}

func (a *goGraph) Analyze(_ context.Context, _ string, symbols []string) (*reachability.Analysis, error) {
	a.builds++
	out := &reachability.Analysis{Entrypoints: []string{"app.main"}}
	for _, symbol := range symbols {
		out.Results = append(out.Results, reachability.Result{Symbol: symbol, Reachable: a.reached[symbol]})
	}
	return out, nil
}

func TestTheGoCallGraphAnswersForGoModulesOnly(t *testing.T) {
	subjects := []ports.ReachabilitySubject{
		{FindingID: "go-used", PackagePURL: "pkg:golang/example.com/a@v1.0.0", Symbols: []string{"example.com/a.Used"}},
		{FindingID: "go-unused", PackagePURL: "pkg:golang/example.com/b@v1.0.0", Symbols: []string{"example.com/b.Unused"}},
		{FindingID: "crate", PackagePURL: "pkg:cargo/smallvec@0.6.9", Symbols: []string{"smallvec::SmallVec::grow"}},
		{FindingID: "maven", PackagePURL: "pkg:maven/org.example/lib@1.0", Symbols: []string{"org.example.Foo#sink"}},
		{FindingID: "npm", PackagePURL: "pkg:npm/lodash@4.17.20", Symbols: []string{"template"}},
		{FindingID: "nameless-used", Symbols: []string{"example.com/a.Used"}},
		{FindingID: "nameless", Symbols: []string{"example.com/c.Unused"}},
	}
	want := map[string]judgment.ReachabilityState{"go-used": judgment.Reachable, "go-unused": judgment.NotReachable, "nameless-used": judgment.Reachable}
	graph := &goGraph{reached: map[string]bool{"example.com/a.Used": true}}
	verdicts := func(store *storedJudgments) map[string]judgment.ReachabilityState {
		out := map[string]judgment.ReachabilityState{}
		for id, claim := range judgment.WinningReachabilityClaims(store.rows) {
			if claim.Decided() {
				out[id] = claim.Reachable
			}
		}
		return out
	}

	store := &storedJudgments{}
	recorder, err := NewGoRecorder(newCoord(t, graph, store))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := recorder.Record(t.Context(), "eng-1", "/work", subjects); err != nil {
			t.Fatal(err)
		}
		if got := verdicts(store); !maps.Equal(got, want) || len(store.rows) != len(want) {
			t.Errorf("verdicts = %v in %d rows, want %v", got, len(store.rows), want)
		}
	}

	t.Run("verdicts of older scans", func(t *testing.T) {
		store := &storedJudgments{}
		inner := newCoord(t, graph, store)
		if _, err := inner.Record(t.Context(), "eng-1", "/work", subjects); err != nil {
			t.Fatal(err)
		}
		if got := verdicts(store)["crate"]; got != judgment.NotReachable {
			t.Fatalf("the crate is %q before, want not_reachable", got)
		}
		recorder, err := NewGoRecorder(inner)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recorder.Record(t.Context(), "eng-1", "/work", subjects); err != nil {
			t.Fatal(err)
		}
		if got := verdicts(store); !maps.Equal(got, want) {
			t.Errorf("verdicts = %v, want %v", got, want)
		}
	})

	t.Run("symbols that the advisory lost", func(t *testing.T) {
		store := &storedJudgments{}
		inner := newCoord(t, graph, store)
		if _, err := inner.Record(t.Context(), "eng-1", "/work", subjects); err != nil {
			t.Fatal(err)
		}
		recorder, err := NewGoRecorder(inner)
		if err != nil {
			t.Fatal(err)
		}
		idle := []ports.ReachabilitySubject{{FindingID: "crate", PackagePURL: "pkg:cargo/smallvec@0.6.9"}, {FindingID: "nameless"}}
		builds := graph.builds
		if _, err := recorder.Record(t.Context(), "eng-1", "/work", idle); err != nil {
			t.Fatal(err)
		}
		if got := verdicts(store); got["crate"] != "" || got["nameless"] != "" || graph.builds != builds {
			t.Errorf("verdicts = %v after %d more builds, want none for both", got, graph.builds-builds)
		}
	})

	t.Run("no Go finding", func(t *testing.T) {
		idle := &goGraph{}
		recorder, err := NewGoRecorder(newCoord(t, idle, &storedJudgments{}))
		if err != nil {
			t.Fatal(err)
		}
		if n, err := recorder.Record(t.Context(), "eng-1", "/work", subjects[2:5]); n != 0 || err != nil || idle.builds != 0 {
			t.Errorf("%d verdicts, %v, after %d builds, want none", n, err, idle.builds)
		}
	})
}

func TestNewGoRecorderNeedsACoordinator(t *testing.T) {
	if _, err := NewGoRecorder(nil); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("err = %v, want a validation error", err)
	}
}
