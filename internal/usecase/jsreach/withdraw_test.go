package jsreach

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/jsprogram"
	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/modulegraph"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
)

type withdrawSealer struct{}

func (withdrawSealer) Seal(context.Context, shared.ID, string, []byte, string) (evidence.Evidence, error) {
	return evidence.Evidence{}, nil
}

type onceAudit struct{ fakeAudit }

func (onceAudit) RecordOnce(context.Context, ports.AuditEntry) error { return nil }

type countedIDs struct{ next int }

func (g *countedIDs) NewID() shared.ID {
	g.next++
	return shared.ID(rune('a' + g.next))
}

// stored returns a judgment service, the number of its judgments, and whether the negative of finding f holds.
func stored(t *testing.T) (*analysis.Service, func() (int, bool)) {
	t.Helper()
	store := memory.NewJudgmentStore()
	service, err := analysis.NewService(store, withdrawSealer{}, onceAudit{}, fixedClock{}, &countedIDs{})
	if err != nil {
		t.Fatal(err)
	}
	return service, func() (int, bool) {
		rows, err := store.ListByEngagement(t.Context(), "eng")
		if err != nil {
			t.Fatal(err)
		}
		return len(rows), judgment.WinningReachabilityClaims(rows)["f"].SuppressesFinding()
	}
}

// A later scan cannot answer the subject any more, and the negative of the earlier one goes.
func TestRecordersWithdrawWhatTheyCannotAnswer(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "lodash", Version: "4.17.15", PURL: lodashPURL}}}
	unused, unusedResult := graphWith("src/a.ts", []modulegraph.Edge{namedEdge("src/a.ts", "chunk")}, nil)
	opaque, opaqueResult := graphWith("src/a.ts", []modulegraph.Edge{namespaceEdge("src/a.ts", "_")}, []modulegraph.LocalUse{
		{Module: "src/a.ts", Local: "_", Kind: modulegraph.LocalUseOpaque, Detail: "the binding escapes as a value"},
	})
	unusedResult.Complete, opaqueResult.Complete = true, true
	unusedResult.DeclaredDependencies, opaqueResult.DeclaredDependencies = []string{"lodash"}, []string{"lodash"}
	symbol := []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{mustSubject(t, lodashPURL, "template")}}}
	empty := modulegraph.Graph{Modules: []modulegraph.Module{mod("src/index.ts")}, Roots: []string{"src/index.ts"}}
	for name, tc := range map[string]struct {
		record func(judgments recorderPort, answerable bool) error
	}{
		"tier 1": {func(judgments recorderPort, answerable bool) error {
			result := jsresolution.Result{Complete: true}
			if answerable {
				result.DeclaredDependencies = []string{"lodash"}
			}
			r, err := NewRecorder(fakeScanner{graph: empty}, fakeResolver{result: result}, judgments, fakeAudit{}, fixedClock{})
			if err == nil {
				_, err = r.RecordWithSBOM(t.Context(), "eng", "/ws", doc, []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{lodashPURL}}})
			}
			return err
		}},
		"tier 2": {func(judgments recorderPort, answerable bool) error {
			graph, result := unused, unusedResult
			if !answerable {
				graph, result = opaque, opaqueResult
			}
			r, err := NewSymbolRecorder(fakeScanner{graph: graph}, fakeResolver{result: result}, judgments, fakeAudit{}, fixedClock{})
			if err == nil {
				_, err = r.RecordWithSBOM(t.Context(), "eng", "/ws", doc, symbol)
			}
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			service, state := stored(t)
			for i, answerable := range []bool{true, false, false} {
				if err := tc.record(service, answerable); err != nil {
					t.Fatal(err)
				}
				if rows, negative := state(); rows != min(i+1, 2) || negative != answerable {
					t.Errorf("scan %d: %d judgments, negative = %v, want %d and %v", i+1, rows, negative, min(i+1, 2), answerable)
				}
			}
		})
	}
}

// Both Tier-2 provers run on one engagement, and at most one of them may give negatives. Neither touches what the other
// one gave.
func TestTheTwoSymbolProversLeaveEachOtherAlone(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "lodash", Version: "4.17.15", PURL: lodashPURL}}}
	graph, result := graphWith("src/a.ts", []modulegraph.Edge{namedEdge("src/a.ts", "chunk")}, nil)
	result.Complete, result.DeclaredDependencies = true, []string{"lodash"}
	at := jsprogram.Position{File: "app.js", Line: 1}
	facts := jsprogram.Document{
		SchemaVersion: jsprogram.SchemaVersion,
		Modules:       []jsprogram.Module{{Name: "app", File: "app.js", Pos: at}},
		Symbols:       []jsprogram.Symbol{{ID: jsprogram.CanonicalSymbolID("app", "<module>"), Module: "app", QualifiedName: "<module>", Name: "app", Kind: jsprogram.SymbolModule, Pos: at}},
		FilesSeen:     1, FilesParsed: 1,
	}
	subjects := []ports.ReachabilitySubject{{FindingID: "f", PackagePURL: lodashPURL, Symbols: []string{"template"}}}
	for name, suppress := range map[string]struct{ calls, bindings bool }{
		"call graph": {true, false}, "bindings": {false, true}, "both": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			service, state := stored(t)
			calls, err := NewInterprocRecorder(fakeFactsProvider{doc: facts, available: true}, service, fakeAudit{}, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			calls.WithSuppression(suppress.calls)
			bindings, err := NewSymbolRecorder(fakeScanner{graph: graph}, fakeResolver{result: result}, service, fakeAudit{}, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			if !suppress.bindings {
				bindings = bindings.WithRaiseOnly()
			}
			for scan := range 3 {
				if _, err := calls.Record(t.Context(), "eng", "/ws", subjects); err != nil {
					t.Fatal(err)
				}
				if _, err := bindings.RecordWithSBOM(t.Context(), "eng", "/ws", doc, EncodeNPMSubjects(subjects)); err != nil {
					t.Fatal(err)
				}
				if rows, negative := state(); rows != 1 || !negative {
					t.Errorf("scan %d: %d judgments, negative = %v, want 1 and true", scan+1, rows, negative)
				}
			}
		})
	}
}

func TestLegacyCallgraphNegativeWithdrawnBySymbolRecorder(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "lodash", Version: "4.17.15", PURL: lodashPURL}}}
	graph, result := graphWith("src/a.ts", []modulegraph.Edge{namedEdge("src/a.ts", "chunk")}, nil)
	result.Complete, result.DeclaredDependencies = true, []string{"lodash"}
	at := jsprogram.Position{File: "app.js", Line: 1}
	facts := jsprogram.Document{
		SchemaVersion: jsprogram.SchemaVersion,
		Modules:       []jsprogram.Module{{Name: "app", File: "app.js", Pos: at}},
		Symbols:       []jsprogram.Symbol{{ID: jsprogram.CanonicalSymbolID("app", "<module>"), Module: "app", QualifiedName: "<module>", Name: "app", Kind: jsprogram.SymbolModule, Pos: at}},
		FilesSeen:     1, FilesParsed: 1,
	}
	for name, missingDoc := range map[string]bool{"missing symbols": false, "missing SBOM": true} {
		t.Run(name, func(t *testing.T) {
			service, state := stored(t)
			analyzer, err := NewInterprocAnalyzer(fakeFactsProvider{doc: facts, available: true})
			if err != nil {
				t.Fatal(err)
			}
			old, err := reachproof.NewCoordinatorForLanguage(analyzer, service, fakeAudit{}, fixedClock{}, judgment.Tier2, reachproof.LanguageJavaScript)
			if err != nil {
				t.Fatal(err)
			}
			encoded := []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{mustSubject(t, lodashPURL, "template")}}}
			if _, err := old.Record(t.Context(), "eng", "/ws", encoded); err != nil {
				t.Fatal(err)
			}
			if rows, negative := state(); rows != 1 || !negative {
				t.Fatalf("legacy result: rows=%d negative=%t", rows, negative)
			}

			calls, err := NewInterprocRecorder(fakeFactsProvider{doc: facts, available: true}, service, fakeAudit{}, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			bindings, err := NewSymbolRecorder(fakeScanner{graph: graph}, fakeResolver{result: result}, service, fakeAudit{}, fixedClock{})
			if err != nil {
				t.Fatal(err)
			}
			for scan := range 2 {
				raw := []ports.ReachabilitySubject{{FindingID: "f", PackagePURL: lodashPURL}}
				if _, err := calls.Record(t.Context(), "eng", "/ws", raw); err != nil {
					t.Fatal(err)
				}
				currentDoc := doc
				if missingDoc {
					currentDoc = nil
				}
				_, err := bindings.RecordWithSBOM(t.Context(), "eng", "/ws", currentDoc, []ports.ReachabilitySubject{{FindingID: "f"}})
				if (err != nil) != missingDoc {
					t.Fatalf("scan %d: %v", scan, err)
				}
				if rows, negative := state(); rows != 2 || negative {
					t.Errorf("scan %d: rows=%d negative=%t", scan, rows, negative)
				}
			}
		})
	}
}

func TestPartialAdvisoryKeepsProvenCallWithoutNegative(t *testing.T) {
	for name, tc := range map[string]struct {
		symbol   string
		wantRows int
		want     judgment.ReachabilityState
	}{
		"reachable": {"template", 1, judgment.Reachable},
		"unreached": {"nonexistent", 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			service, _ := stored(t)
			analyzer := injectEvidence(t, wrapperGraph())
			coordinator, err := reachproof.NewCoordinatorForLanguage(analyzer, service, fakeAudit{}, fixedClock{}, judgment.Tier2, reachproof.LanguageJSCalls)
			if err != nil {
				t.Fatal(err)
			}
			raw := []ports.ReachabilitySubject{{FindingID: "f", PackagePURL: lodashPURL, Symbols: []string{tc.symbol, "Class.prototype.method"}}}
			if _, err := coordinator.Record(t.Context(), "eng", "/repo", EncodeNPMSubjects(raw)); err != nil {
				t.Fatal(err)
			}
			rows, err := service.List(t.Context(), "eng")
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != tc.wantRows {
				t.Fatalf("judgments = %+v", rows)
			}
			if tc.wantRows > 0 {
				got := judgment.WinningReachabilityClaims(rows)["f"]
				if got.Reachable != tc.want {
					t.Fatalf("claim = %+v", got)
				}
			}
		})
	}
}
