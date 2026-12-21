package jsprogram

import (
	"reflect"
	"runtime"
	"sort"
	"testing"
)

// referenceChildren is the grouping the resolver used before the shared-backing index: append per
// (parent, name), then sort each group. The equivalence tests compare the new index against it.
func referenceChildren(symbols []Symbol) map[string]map[string][]string {
	children := map[string]map[string][]string{}
	for _, symbol := range symbols {
		if symbol.ParentID == "" {
			continue
		}
		if children[symbol.ParentID] == nil {
			children[symbol.ParentID] = map[string][]string{}
		}
		children[symbol.ParentID][symbol.Name] = append(children[symbol.ParentID][symbol.Name], symbol.ID)
	}
	for parent := range children {
		for name := range children[parent] {
			sort.Strings(children[parent][name])
		}
	}
	return children
}

// referenceCallsByScope is the per-call append grouping the resolver used before the counting pass.
func referenceCallsByScope(calls []Call) map[string][]Call {
	byScope := map[string][]Call{}
	for _, call := range calls {
		byScope[call.CallerID] = append(byScope[call.CallerID], call)
	}
	return byScope
}

// mixedIndexDocument holds the shapes the index has to keep apart: one large call scope and many
// single-call scopes, repeated names under different parents, two symbols with one name under one
// parent (an ambiguous lookup), a unique and an ambiguous callback, and returned functions.
func mixedIndexDocument() *docBuilder {
	b := newDoc()
	app := b.module("app")
	lib := b.module("lib")
	target := b.fn("app", "target", "target", app, SymbolFunction)
	_ = target
	b.fn("app", "dupA", "dup", app, SymbolFunction)
	b.fn("app", "dupB", "dup", app, SymbolFunction)
	for _, module := range []struct{ name, id string }{{"app", app}, {"lib", lib}} {
		for _, class := range []string{"Alpha", "Beta"} {
			classID := b.class(module.name, class, module.id)
			b.fn(module.name, class+".run", "run", classID, SymbolMethod)
			b.fn(module.name, class+".stop", "stop", classID, SymbolMethod)
		}
	}
	invoke := b.fn("app", "invoke", "invoke", app, SymbolFunction)
	b.positionalParams(invoke, "callback")
	b.call("app", invoke, name("callback"), false)
	b.call("app", app, name("invoke"), false)
	b.doc.Calls[len(b.doc.Calls)-1].Arguments = []Argument{{Value: name("target")}}
	b.call("app", app, name("invoke"), false)
	b.doc.Calls[len(b.doc.Calls)-1].Arguments = []Argument{{Value: name("dup")}}
	b.call("app", app, name("dup"), false)
	for i := 0; i < 24; i++ {
		factoryName := "factory" + itoa(i)
		targetName := "made" + itoa(i)
		b.fn("app", targetName, targetName, app, SymbolFunction)
		factory := b.fn("app", factoryName, factoryName, app, SymbolFunction)
		b.doc.Returns = append(b.doc.Returns, Return{ScopeID: factory, Value: name(targetName), Pos: Position{File: "app.js", Line: 3}})
		b.call("app", app, callref(factoryName), false)
		b.call("app", factory, name(targetName), false)
	}
	return b
}

func indexFixtures() map[string]Document {
	callbacks, _ := callbackScaleDocument(64)
	returned, _ := returnedCallableScaleDocument(64)
	mixed := mixedIndexDocument()
	reversed := mixedIndexDocument()
	for i, j := 0, len(reversed.doc.Symbols)-1; i < j; i, j = i+1, j-1 {
		reversed.doc.Symbols[i], reversed.doc.Symbols[j] = reversed.doc.Symbols[j], reversed.doc.Symbols[i]
	}
	empty := newDoc()
	empty.module("app")
	return map[string]Document{
		"callbacks":          callbacks.doc,
		"returned":           returned.doc,
		"mixed":              mixed.doc,
		"mixed_reversed":     reversed.doc,
		"module_only":        empty.doc,
		"no_symbols_no_call": {SchemaVersion: SchemaVersion},
	}
}

func TestResolverIndexesMatchTheAppendGrouping(t *testing.T) {
	for label, document := range indexFixtures() {
		t.Run(label, func(t *testing.T) {
			if got, want := indexChildren(document.Symbols), referenceChildren(document.Symbols); !reflect.DeepEqual(got, want) {
				t.Errorf("children index differs:\n got %v\nwant %v", got, want)
			}
			if got, want := groupCallsByScope(document.Calls), referenceCallsByScope(document.Calls); !reflect.DeepEqual(got, want) {
				t.Errorf("calls-by-scope index differs:\n got %v\nwant %v", got, want)
			}
		})
	}
}

func TestResolveMatchesTheAppendGroupingResolution(t *testing.T) {
	for label, document := range indexFixtures() {
		if document.Validate() != nil {
			continue
		}
		t.Run(label, func(t *testing.T) {
			got, err := Resolve(document)
			if err != nil {
				t.Fatal(err)
			}
			reference := newSemanticResolver(document)
			reference.children = referenceChildren(document.Symbols)
			reference.callsByScope = referenceCallsByScope(document.Calls)
			want := reference.resolve()
			if !reflect.DeepEqual(got, want) {
				t.Errorf("resolution differs from the append grouping:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestMixedIndexDocumentExercisesAmbiguityAndCallbacks(t *testing.T) {
	res := resolveOrFatal(t, mixedIndexDocument())
	if res.Complete {
		t.Fatal("the duplicate name under one parent must leave an ambiguous call")
	}
	ambiguous := 0
	for _, call := range res.Calls {
		if call.Status == CallAmbiguous {
			ambiguous++
		}
	}
	if ambiguous == 0 {
		t.Fatal("the fixture must produce at least one ambiguous call")
	}
	if !res.Graph.Reaches(CanonicalSymbolID("app", "made23")) {
		t.Fatal("returned functions must stay reachable")
	}
}

func TestResolverIndexGroupsDoNotShareCapacity(t *testing.T) {
	document := mixedIndexDocument().doc
	byScope := groupCallsByScope(document.Calls)
	for scope, calls := range byScope {
		if cap(calls) != len(calls) {
			t.Fatalf("calls for %q have cap %d > len %d; an append would overwrite the next scope", scope, cap(calls), len(calls))
		}
	}
	children := indexChildren(document.Symbols)
	for parent, byName := range children {
		for name, ids := range byName {
			if cap(ids) != len(ids) {
				t.Fatalf("children %q/%q have cap %d > len %d; an append would overwrite the next group", parent, name, cap(ids), len(ids))
			}
		}
	}
}

func TestResolverIndexKeepsCallOrderWithinAScope(t *testing.T) {
	calls := []Call{
		{ID: "c1", CallerID: "b"}, {ID: "c2", CallerID: "a"}, {ID: "c3", CallerID: "b"},
		{ID: "c4", CallerID: "c"}, {ID: "c5", CallerID: "a"}, {ID: "c6", CallerID: "b"},
	}
	byScope := groupCallsByScope(calls)
	order := func(scope string) []string {
		var ids []string
		for _, call := range byScope[scope] {
			ids = append(ids, call.ID)
		}
		return ids
	}
	for scope, want := range map[string][]string{"a": {"c2", "c5"}, "b": {"c1", "c3", "c6"}, "c": {"c4"}} {
		if got := order(scope); !reflect.DeepEqual(got, want) {
			t.Errorf("scope %q order = %v, want %v", scope, got, want)
		}
	}
}

// BenchmarkResolverIndexSites measures each index site alone, the append grouping against the
// shared-backing grouping, on the two large documents and on a sparse one with a single fact per group.
func BenchmarkResolverIndexSites(b *testing.B) {
	callbacks, _ := callbackScaleDocument(4096)
	returned, _ := returnedCallableScaleDocument(4096)
	sparse := newDoc()
	sparseModule := sparse.module("app")
	for i := 0; i < 64; i++ {
		fn := sparse.fn("app", "f"+itoa(i), "f"+itoa(i), sparseModule, SymbolFunction)
		sparse.call("app", fn, name("f0"), false)
	}
	for _, fixture := range []struct {
		label    string
		document Document
	}{{"callbacks_8192", callbacks.doc}, {"returned_4096", returned.doc}, {"sparse_64", sparse.doc}} {
		b.Run(fixture.label+"/children/append", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = referenceChildren(fixture.document.Symbols)
			}
		})
		b.Run(fixture.label+"/children/shared", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = indexChildren(fixture.document.Symbols)
			}
		})
		b.Run(fixture.label+"/calls/append", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = referenceCallsByScope(fixture.document.Calls)
			}
		})
		b.Run(fixture.label+"/calls/shared", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = groupCallsByScope(fixture.document.Calls)
			}
		})
	}
}

// allocatedBytes reports the bytes fn allocates, read from the runtime's cumulative counter. The counter
// does not move with garbage collection, so the figure depends only on the work fn does.
func allocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// The counting pass and the single sort are part of each site's cost. Doubling the facts must at most
// double what each site allocates (with slack for map bucket growth), so neither extra pass hides a
// superlinear term the existing work counters do not see.
func TestResolverIndexSitesScaleWithFacts(t *testing.T) {
	for _, fixture := range []struct {
		name         string
		small, large Document
	}{
		{"callbacks", mustDoc(callbackScaleDocument(512)), mustDoc(callbackScaleDocument(1024))},
		{"returned", mustDoc(returnedCallableScaleDocument(512)), mustDoc(returnedCallableScaleDocument(1024))},
	} {
		for _, site := range []struct {
			name string
			run  func(Document)
		}{
			{"children", func(d Document) { _ = indexChildren(d.Symbols) }},
			{"calls", func(d Document) { _ = groupCallsByScope(d.Calls) }},
		} {
			small := allocatedBytes(func() { site.run(fixture.small) })
			large := allocatedBytes(func() { site.run(fixture.large) })
			if small == 0 {
				t.Fatalf("%s %s: no allocation measured", fixture.name, site.name)
			}
			if ratio := float64(large) / float64(small); ratio < 1.5 || ratio > 2.6 {
				t.Errorf("%s %s: bytes grew %.2fx (%d -> %d) when facts doubled; want about 2x", fixture.name, site.name, ratio, small, large)
			}
		}
	}
}

func mustDoc[T any](fixture *docBuilder, _ T) Document { return fixture.doc }

// Same-name siblings declared out of ID order must still come back sorted by ID, as the old per-group
// sort.Strings gave them; the order of declaration must not leak into the index.
func TestResolverIndexSortsSameNameSiblingsByID(t *testing.T) {
	symbols := []Symbol{
		{ID: "m", ParentID: "p", Name: "x"}, {ID: "c", ParentID: "q", Name: "x"},
		{ID: "z", ParentID: "p", Name: "x"}, {ID: "a", ParentID: "p", Name: "x"},
		{ID: "k", ParentID: "p", Name: "y"}, {ID: "b", ParentID: "q", Name: "x"},
		{ID: "e", ParentID: "p", Name: "y"}, {ID: "root"},
	}
	got, want := indexChildren(symbols), referenceChildren(symbols)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("children index differs:\n got %v\nwant %v", got, want)
	}
	if ids := got["p"]["x"]; !reflect.DeepEqual(ids, []string{"a", "m", "z"}) {
		t.Fatalf("p/x = %v, want [a m z]", ids)
	}
}
