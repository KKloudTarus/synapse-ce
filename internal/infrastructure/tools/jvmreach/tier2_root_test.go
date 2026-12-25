package jvmreach

import (
	"archive/zip"
	"bytes"
	"context"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
)

const (
	rootLibPURL  = "pkg:maven/com.lib/api@1.0"
	mainDesc     = "([Ljava/lang/String;)V"
	rootAppOwner = "com/demo/App"
	bridgeOwner  = "com/lib/Bridge"
	apiOwner     = "com/lib/Api"
)

type fixtureClass struct {
	name    string
	methods []fixtureMethod
}

// writeRootFixture lays out loose application classes and one Maven jar. reversed swaps the walk
// order of the classes and the entry order inside the jar.
func writeRootFixture(t *testing.T, reversed bool, app, lib []fixtureClass) string {
	t.Helper()
	position := func(i, n int) int {
		if reversed {
			return n - 1 - i
		}
		return i
	}
	root := filepath.Join(t.TempDir(), "target")
	for i, c := range app {
		dir := strconv.Itoa(position(i, len(app)))
		writeFixtureFile(t, filepath.Join(root, "classes", dir, "C.class"), buildFixtureClass(c.name, c.methods))
	}
	var jar bytes.Buffer
	zw := zip.NewWriter(&jar)
	add := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("META-INF/maven/com.lib/api/pom.properties", []byte("groupId=com.lib\nartifactId=api\nversion=1.0\n"))
	for i := range lib {
		c := lib[position(i, len(lib))]
		add(c.name+".class", buildFixtureClass(c.name, c.methods))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(root, "dependency", "api-1.0.jar"), jar.Bytes())
	return root
}

// rootPaths analyzes root and returns the witness of every reported symbol.
func rootPaths(t *testing.T, root string, symbols ...string) map[string][]string {
	t.Helper()
	subjects := make([]string, len(symbols))
	for i, s := range symbols {
		subjects[i] = rootLibPURL + tier2SubjectSeparator + s
	}
	analysis, err := NewTier2(false).Analyze(context.Background(), root, subjects)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, r := range analysis.Results {
		_, symbol, _ := splitTier2Subject(r.Symbol)
		got[symbol] = r.Path
	}
	return got
}

func rootFixtureLib() []fixtureClass {
	const public = accPublic | accStatic
	return []fixtureClass{
		{bridgeOwner, []fixtureMethod{{"route", "()V", public, []fixtureCall{{apiOwner, "deep", "()V"}}}}},
		{apiOwner, []fixtureMethod{
			{"deep", "()V", public, []fixtureCall{{bridgeOwner, "route", "()V"}}}, // library cycle
			{"solo", "()V", public, nil},
			{"load", "(I)V", public, nil},
			{"load", "(J)V", public, nil},
			{"never", "()V", public, nil},
		}},
	}
}

func TestTier2PrefersExecutableRoot(t *testing.T) {
	const (
		public  = accPublic | accStatic
		main    = "com.demo.App.main([Ljava/lang/String;)V [" + rootApplicationMain + "]"
		forward = "com.demo.App.forward()V"
		route   = "com.lib.Bridge.route()V"
		worker  = "com.demo.Worker.run()V [" + rootApplicationMethod + "]"
		tags    = " [maven com.lib:api] ["
	)
	app := []fixtureClass{
		{rootAppOwner, []fixtureMethod{
			{"main", mainDesc, public, []fixtureCall{{rootAppOwner, "forward", "()V"}}},
			{"forward", "()V", public, []fixtureCall{
				{rootAppOwner, "main", mainDesc}, // application cycle
				{bridgeOwner, "route", "()V"},
				{apiOwner, "load", "(J)V"},
			}},
		}},
		{"com/demo/Worker", []fixtureMethod{{"run", "()V", accPublic, []fixtureCall{
			{apiOwner, "deep", "()V"}, {apiOwner, "solo", "()V"}, {apiOwner, "load", "(I)V"},
		}}}},
	}
	want := map[string][]string{
		"com.lib.Bridge.route()V": {main, forward, route + tags + identityExact + "]"},
		// Worker.run reaches deep directly; the longer witness from main still wins.
		"com.lib.Api.deep()V": {main, forward, route, "com.lib.Api.deep()V" + tags + identityExact + "]"},
		"com.lib.Api.solo()V": {worker, "com.lib.Api.solo()V" + tags + identityExact + "]"},
		// Only load(J)V has a witness from main, so the name-only subject reports it.
		"com.lib.Api.load":     {main, forward, "com.lib.Api.load(J)V" + tags + identityNameOnlyNoDescriptor + "]"},
		"com.lib.Api.load(I)V": {worker, "com.lib.Api.load(I)V" + tags + identityExact + "]"},
	}
	for run := 0; run < 10; run++ {
		reversed := run%2 == 1
		got := rootPaths(t, writeRootFixture(t, reversed, app, rootFixtureLib()),
			"com.lib.Bridge.route()V", "com.lib.Api.deep()V", "com.lib.Api.solo()V",
			"com.lib.Api.load", "com.lib.Api.load(I)V", "com.lib.Api.never()V")
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("reversed=%v:\n got %q\nwant %q", reversed, got, want)
		}
	}
}

func TestTier2WithoutExecutableRootKeepsAssumedEntry(t *testing.T) {
	const public = accPublic | accStatic
	app := []fixtureClass{{rootAppOwner, []fixtureMethod{
		{"start", "()V", public, []fixtureCall{{rootAppOwner, "forward", "()V"}}},
		{"forward", "()V", public, []fixtureCall{{bridgeOwner, "route", "()V"}}},
	}}}
	got := rootPaths(t, writeRootFixture(t, false, app, rootFixtureLib()), "com.lib.Api.deep()V")
	want := map[string][]string{"com.lib.Api.deep()V": {
		"com.demo.App.forward()V [" + rootApplicationMethod + "]",
		"com.lib.Bridge.route()V",
		"com.lib.Api.deep()V [maven com.lib:api] [" + identityExact + "]",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

// An application method in the middle of a cut witness is not its root.
func TestTier2TruncatedWitnessDoesNotNameARoot(t *testing.T) {
	const public = accPublic | accStatic
	methods := []fixtureMethod{{"main", mainDesc, public, []fixtureCall{{rootAppOwner, "f0", "()V"}}}}
	for i := 0; i < maxTier2PathFrames; i++ {
		next := fixtureCall{rootAppOwner, "f" + strconv.Itoa(i+1), "()V"}
		if i == maxTier2PathFrames-1 {
			next = fixtureCall{apiOwner, "solo", "()V"}
		}
		methods = append(methods, fixtureMethod{"f" + strconv.Itoa(i), "()V", public, []fixtureCall{next}})
	}
	root := writeRootFixture(t, false, []fixtureClass{{rootAppOwner, methods}}, rootFixtureLib())
	path := rootPaths(t, root, "com.lib.Api.solo()V")["com.lib.Api.solo()V"]
	if len(path) != maxTier2PathFrames || path[0] != "com.demo.App.f1()V ["+rootNotRecorded+"]" {
		t.Fatalf("got %d frames starting at %q", len(path), path[:min(1, len(path))])
	}
}

// A witness from main passes through more application methods. One with a long descriptor must not
// make the claim invalid, because the coordinator then records no verdict.
func TestTier2LongDescriptorKeepsClaimValid(t *testing.T) {
	const public = accPublic | accStatic
	longDesc := "(" + strings.Repeat("Lcom/demo/service/ConfigurationProvider;", 10) + ")V"
	app := []fixtureClass{{rootAppOwner, []fixtureMethod{
		{"main", mainDesc, public, []fixtureCall{{rootAppOwner, "wire", longDesc}}},
		{"wire", longDesc, public, []fixtureCall{{rootAppOwner, "forward", "()V"}}},
		{"forward", "()V", public, []fixtureCall{{apiOwner, "solo", "()V"}}},
	}}}
	path := rootPaths(t, writeRootFixture(t, false, app, rootFixtureLib()), "com.lib.Api.solo()V")["com.lib.Api.solo()V"]
	if len(path) != 4 || !strings.HasPrefix(path[1], "com.demo.App.wire(") || !strings.HasSuffix(path[1], "...") {
		t.Fatalf("path = %q", path)
	}
	claim := judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier2, Path: path, Confidence: 100}
	if err := claim.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestReachableMethodsGroupsKeepReachedSet(t *testing.T) {
	edges := map[string][]string{
		"main": {"a"}, "a": {"b", "main"}, "b": {"c"}, "c": {"b"},
		"run": {"b", "d"}, "d": {"run"}, "dead": {"c"},
	}
	single, _, err := reachableMethods(context.Background(), edges, []string{"run", "a", "main"})
	if err != nil {
		t.Fatal(err)
	}
	grouped, prev, err := reachableMethods(context.Background(), edges, []string{"main"}, []string{"run", "a"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(grouped, single) {
		t.Fatalf("reached = %v, want %v", grouped, single)
	}
	if want := map[string]string{"a": "main", "b": "a", "c": "b", "d": "run"}; !reflect.DeepEqual(prev, want) {
		t.Fatalf("prev = %v, want %v", prev, want)
	}
}
