package jvmreach

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
)

// testdata/runtime holds classes compiled from the sources next to them with
// javac -g:none --release 17. Running App initializes exactly the classes expected here.
func TestTier2FollowsWhatMainRuns(t *testing.T) {
	root := filepath.Join(t.TempDir(), "target")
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
	files, err := filepath.Glob("testdata/runtime/*.class")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		switch name := filepath.Base(file); name {
		case "Api.class", "Base.class", "Mid.class":
			add("com/lib/"+name, data)
		default:
			writeFixtureFile(t, filepath.Join(root, "classes", "com", "lib", name), data)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, filepath.Join(root, "dependency", "api-1.0.jar"), jar.Bytes())

	want := map[string]string{
		"lambda": rootApplicationMain, "reference": rootApplicationMain, "constructor": rootApplicationMain,
		"created": rootApplicationMain, "called": rootApplicationMain, "read": rootApplicationMain,
		"written": rootApplicationMain, "parent": rootApplicationMain, "withBody": rootApplicationMain,
		"inherited": rootApplicationMain, "bodyA": rootApplicationMain,
		"mainInit": rootMainInitializer,
		// Not run: a subclass whose inherited field is read, the element type of a new array, a
		// superinterface without method bodies, and a private lambda body of the same name in a subclass.
		"child": rootApplicationMethod, "array": rootApplicationMethod,
		"withoutBody": rootApplicationMethod, "bodyB": rootApplicationMethod,
		"overridden": "", // a more specific interface replaces the default method
	}
	var symbols []string
	for name := range want {
		symbols = append(symbols, "com.lib.Api."+name+"()V")
	}
	got := rootPaths(t, root, symbols...)
	for name, category := range want {
		path := got["com.lib.Api."+name+"()V"]
		if category == "" {
			if path != nil {
				t.Errorf("%s: got %q, want no result", name, path)
			}
		} else if len(path) == 0 || !strings.HasSuffix(path[0], " ["+category+"]") {
			t.Errorf("%s: got %q, want a path from %q", name, path, category)
		}
	}
}

func TestVirtualDispatchInheritedInterfaceMethod(t *testing.T) {
	const body, abstract = accPublic, accPublic | accAbstract
	type model struct {
		name, super string
		access      uint16
		interfaces  []string
		run         int // access of run()V, or -1
	}
	iface := func(name string, run int, supers ...string) model {
		return model{name, "java/lang/Object", accInterface | accAbstract, supers, run}
	}
	class := func(name, super string, run int, supers ...string) model {
		return model{name, super, accPublic, supers, run}
	}
	base := iface("Base", body)
	for _, tc := range []struct {
		name    string
		classes []model
		want    string
	}{
		{"inherited", []model{base, class("C", "java/lang/Object", -1, "Base")}, "Base"},
		{"through a superclass and an interface", []model{base, iface("Mid", -1, "Base"), class("P", "java/lang/Object", -1, "Mid"), class("C", "P", -1)}, "Base"},
		{"class method wins", []model{base, class("P", "java/lang/Object", body), class("C", "P", -1, "Base")}, "P"},
		{"most specific wins", []model{base, iface("Mid", body, "Base"), class("C", "java/lang/Object", -1, "Base", "Mid")}, "Mid"},
		{"made abstract again", []model{base, iface("Mid", abstract, "Base"), class("C", "java/lang/Object", -1, "Base", "Mid")}, ""},
		{"static", []model{iface("Base", accPublic|accStatic), class("C", "java/lang/Object", -1, "Base")}, ""},
		{"private", []model{iface("Base", accPrivate), class("C", "java/lang/Object", -1, "Base")}, ""},
		{"conflict", []model{base, iface("Other", body), class("C", "java/lang/Object", -1, "Base", "Other")}, ""},
		{"JDK interface", []model{base, class("C", "java/lang/Object", -1, "java/io/Serializable", "Base")}, "Base"},
		{"missing superclass", []model{base, class("C", "java/util/ArrayList", -1, "Base")}, ""},
		{"missing interface", []model{base, class("C", "java/lang/Object", -1, "Base", "absent/Mid")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newMethodGraph()
			for _, m := range tc.classes {
				cls := &classModel{access: m.access, name: m.name, super: m.super, interfaces: m.interfaces, methods: map[string]*methodModel{}}
				if m.run >= 0 {
					cls.methods[methodSig("run", "()V")] = &methodModel{owner: m.name, name: "run", desc: "()V", access: uint16(m.run)}
				}
				g.classes[m.name] = cls
			}
			got, err := g.resolveCall(context.Background(), callSite{opcode: 0xb6, owner: "C", name: "run", desc: "()V", receiverUnknown: true}, false)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if tc.want != "" {
				want = []string{fullMethodKey(tc.want, "run", "()V")}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}

// Each class of a chain initializes every class above it, so the lists grow with the square of the depth.
func TestClassInitializerCacheIsBounded(t *testing.T) {
	const depth = 1100
	g := newMethodGraph()
	for i := range depth {
		name := fmt.Sprintf("C%d", i)
		g.classes[name] = &classModel{name: name, super: fmt.Sprintf("C%d", i-1), methods: map[string]*methodModel{
			methodSig("<clinit>", "()V"): {},
		}}
	}
	cached := 0
	for i := range depth {
		name := fmt.Sprintf("C%d", i)
		inits, err := g.classInitializers(context.Background(), name)
		if err != nil || len(inits) != i+1 {
			t.Fatalf("%s: %d initializers, error %v", name, len(inits), err)
		}
		cached += len(g.initializers[name])
	}
	if cached > maxTier2Edges {
		t.Fatalf("cache holds %d initializers", cached)
	}
}

func TestSubjectIndexMatchesMethodScan(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	pick := func(items ...string) string { return items[rng.Intn(len(items))] }
	matches := 0
	for range 300 {
		g := newMethodGraph()
		for range rng.Intn(60) {
			owner := pick("", "a/", "a/b/", "c/") + pick("T", "U", "T$U", "a", "$", "T-x")
			key := fullMethodKey(owner, pick("m", "n", "<init>", "lambda$m$0", "T", "m#n"), pick("()V", "(I)V"))
			g.coordByMethod[key] = pick("g:one", "g:two")
		}
		index, err := g.indexSubjectMethods(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for range 40 {
			want := canonicalJVMSymbol(pick("", "a.", "a.b.", "x.") + pick("T.", "U.", "T$U.", "a.") + pick("m", "n", "<init>", "0", "T", "m(I)V"))
			var scanned []string
			for method, coord := range g.coordByMethod {
				if coord == "g:one" && symbolcanon.TailMatch(want, canonicalMethodKey(method), 2) {
					scanned = append(scanned, method)
				}
			}
			got := slices.Clone(index[tailKey("g:one", want)])
			slices.Sort(got)
			slices.Sort(scanned)
			if !slices.Equal(got, scanned) {
				t.Fatalf("subject %q: got %q, want %q", want.Segments, got, scanned)
			}
			matches += len(got)
		}
	}
	if matches < 1000 {
		t.Fatalf("only %d matches compared", matches)
	}
}

// Allocations measure the work without a clock: comparing each subject with each library method
// allocates in proportion to their product.
func TestTier2SubjectWorkBound(t *testing.T) {
	const count = 1000
	call := fixtureCall{apiOwner, "m0", "()V"}
	app := []fixtureClass{{rootAppOwner, []fixtureMethod{{"main", mainDesc, accPublic | accStatic, []fixtureCall{call}}}}}
	lib := []fixtureClass{{name: apiOwner}}
	subjects := make([]string, count)
	for i := range count {
		name := fmt.Sprintf("m%d", i)
		lib[0].methods = append(lib[0].methods, fixtureMethod{name, "()V", accPublic | accStatic, nil})
		subjects[i] = rootLibPURL + tier2SubjectSeparator + "com.lib.Api." + name
	}
	root := writeRootFixture(t, false, app, lib)
	allocs := testing.AllocsPerRun(1, func() {
		analysis, err := NewTier2(false).Analyze(context.Background(), root, subjects)
		if err != nil || len(analysis.Results) != 1 {
			t.Fatalf("got %+v, error %v", analysis, err)
		}
	})
	t.Logf("%v allocations", allocs)
	if limit := float64(100 * 2 * count); allocs > limit {
		t.Fatalf("%v allocations for %d subjects and %d methods, want at most %v", allocs, count, count, limit)
	}
}

// Many members can share one long name, so a copy per member multiplies the size of the class.
func TestStaticFieldsShareConstantPoolText(t *testing.T) {
	const fields, nameBytes = 4000, 30_000
	utf8 := func(b []byte, s string) []byte { return append(appendTier2U2(append(b, tagUtf8), len(s)), s...) }
	data := appendTier2U2(appendTier2U4(appendTier2U4(nil, classMagic), 61), fields+5)
	data = utf8(data, "a/C")                          // 1
	data = appendTier2U2(append(data, tagClass), 1)   // 2
	data = utf8(data, strings.Repeat("a", nameBytes)) // 3
	data = utf8(data, "absent/I")                     // 4
	for i := range fields {
		if i == 0 {
			data = appendTier2U2(append(data, tagClass), 4) // 5
			continue
		}
		data = utf8(data, fmt.Sprint(i))
	}
	for _, v := range []int{accPublic, 2, 0, 3, 5, 5, 5, fields - 1} { // three times the same interface
		data = appendTier2U2(data, v)
	}
	for i := 1; i < fields; i++ {
		for _, v := range []int{accStatic, 3, i + 5, 0} {
			data = appendTier2U2(data, v)
		}
	}
	data = appendTier2U4(data, 0) // methods, attributes
	var before, after runtime.MemStats
	budget := maxTier2MethodsTotal
	runtime.ReadMemStats(&before)
	cls, err := parseTier2Class(context.Background(), data, "", false, false, &budget)
	runtime.ReadMemStats(&after)
	if err != nil || len(cls.staticFields) != fields-1 {
		t.Fatalf("class = %v, error %v", cls != nil, err)
	}
	if !slices.Equal(cls.interfaces, []string{"absent/I"}) {
		t.Errorf("%d interfaces, want one", len(cls.interfaces))
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 10<<20 {
		t.Errorf("%d bytes allocated for a class of %d bytes", used, len(data))
	}
}

func TestStaticFieldOwnerWorkBound(t *testing.T) {
	const classes, calls = 300, 640
	g := newMethodGraph()
	for i := range classes {
		name := fmt.Sprintf("C%d", i)
		g.classes[name] = &classModel{name: name, super: fmt.Sprintf("C%d", i+1), interfaces: []string{"absent/I"}}
	}
	access := callSite{opcode: 0xb2, owner: "C0", name: "x", desc: "I"}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.initializedClass(canceled, access); err != context.Canceled {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	ctx := &countingContext{Context: context.Background()}
	for range calls {
		if owner, err := g.initializedClass(ctx, access); owner != "" || err != nil {
			t.Fatalf("owner %q, error %v", owner, err)
		}
	}
	if ctx.checks == 0 || ctx.checks > 2*(classes+calls) {
		t.Fatalf("%d checks for %d classes and %d calls", ctx.checks, classes, calls)
	}
}

func TestPointsToKeepsHierarchyForUnknownReceiverMethod(t *testing.T) {
	run := func(owner string) map[string]*methodModel {
		return map[string]*methodModel{methodSig("run", "()V"): {owner: owner, name: "run", desc: "()V", access: accPublic}}
	}
	g := newMethodGraph()
	g.classes["I"] = &classModel{name: "I", super: "java/lang/Object", access: accInterface, methods: run("I")}
	g.classes["J"] = &classModel{name: "J", super: "java/lang/Object", access: accInterface, interfaces: []string{"I"}, methods: run("J")}
	g.classes["X"] = &classModel{name: "X", super: "java/lang/Object", interfaces: []string{"I"}}
	g.classes["Y"] = &classModel{name: "Y", super: "java/lang/Exception", interfaces: []string{"J"}}
	g.classes["Z"] = &classModel{name: "Z", super: "java/lang/Object", interfaces: []string{"I"}, methods: run("Z")}
	for _, tc := range []struct {
		receivers, want []string
		callsOnly       bool
	}{
		{receivers: []string{"X"}, want: []string{"I"}},
		{receivers: []string{"X", "Y"}, want: []string{"I", "J", "Z"}},
		{receivers: []string{"X", "not/scanned/W"}, want: []string{"I", "J", "Z"}},
		{receivers: []string{"X", "java/lang/String"}, want: []string{"I"}},
		{receivers: []string{"Z", "Y", "not/scanned/W"}, want: []string{"Z"}, callsOnly: true},
	} {
		g.callsOnly, g.subtypes, g.dispatch, g.dispatchSize = tc.callsOnly, nil, nil, 0
		got, err := g.resolveCall(context.Background(), callSite{opcode: 0xb9, owner: "I", name: "run", desc: "()V", receiverTypes: tc.receivers}, true)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, owner := range tc.want {
			want = append(want, fullMethodKey(owner, "run", "()V"))
		}
		if !slices.Equal(got, want) {
			t.Errorf("receivers %v: got %q, want %q", tc.receivers, got, want)
		}
	}
}

// A static initializer can be the root and the target, so one frame carries all three tags.
func TestTier2LongCoordinateKeepsClaimValid(t *testing.T) {
	for _, size := range []int{100, 117, 118, 135, 400} {
		checkLongCoordinate(t, strings.Repeat("g", size))
	}
}

func checkLongCoordinate(t *testing.T, group string) {
	t.Helper()
	const owner, method = "com/lib/BaseMain", "com.lib.BaseMain.<clinit>()V"
	root := filepath.Join(t.TempDir(), "target")
	app := buildFixtureClass(rootAppOwner, []fixtureMethod{{"main", mainDesc, accPublic | accStatic, nil}})
	app = bytes.ReplaceAll(app, []byte("java/lang/Object"), []byte(owner)) // a superclass of equal length
	writeFixtureFile(t, filepath.Join(root, "classes", "App.class"), app)
	base := fixtureClass{owner, []fixtureMethod{{"<clinit>", "()V", accStatic, nil}}}
	writeFixtureFile(t, filepath.Join(root, "dependency", "api.jar"), fixtureJar(t, []string{group + ":api"}, base))
	analysis, err := NewTier2(false).Analyze(context.Background(), root, []string{"pkg:maven/" + group + "/api@1.0" + tier2SubjectSeparator + method})
	if err != nil || len(analysis.Results) != 1 {
		t.Fatalf("got %+v, error %v", analysis, err)
	}
	path := analysis.Results[0].Path
	head, tail := method+" ["+rootMainInitializer+"] [maven ", "] ["+identityExact+"]"
	if len(path) != 1 || !strings.HasPrefix(path[0], head+"ggg") || !strings.HasSuffix(path[0], tail) {
		t.Fatalf("path = %q", path)
	}
	whole := head + group + ":api" + tail
	if fits := len(whole) <= maxTier2FrameBytes; fits != (path[0] == whole) || !fits && len(path[0]) != maxTier2FrameBytes {
		t.Fatalf("group of %d bytes: %d bytes of %d: %q", len(group), len(path[0]), len(whole), path[0])
	}
	claim := judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier2, Path: path, Confidence: 100}
	if err := claim.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestEdgeLimitKeepsDirectCalls(t *testing.T) {
	const depth, callers = 600, 1000
	build := func(call callSite) *methodGraph {
		g := newMethodGraph()
		for i := range depth {
			name := fmt.Sprintf("C%d", i)
			g.classes[name] = &classModel{name: name, super: fmt.Sprintf("C%d", i+1), methods: map[string]*methodModel{
				methodSig("<clinit>", "()V"): {owner: name, name: "<clinit>", desc: "()V"},
				methodSig("run", "()V"):      {owner: name, name: "run", desc: "()V"},
			}}
		}
		app := &classModel{name: "App", methods: map[string]*methodModel{}}
		for i := range callers {
			name := fmt.Sprintf("m%d", i)
			app.methods[methodSig(name, "()V")] = &methodModel{owner: "App", name: name, desc: "()V", calls: []callSite{call, {opcode: 0xb7, owner: "C0", name: "run", desc: "()V"}}}
		}
		g.classes["App"] = app
		return g
	}
	g := build(callSite{opcode: 0xbb, owner: "C0"})
	if err := g.buildEdges(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{}
	for i := range callers {
		want[fullMethodKey("App", fmt.Sprintf("m%d", i), "()V")] = []string{fullMethodKey("C0", "run", "()V")}
	}
	for from, targets := range g.edges {
		if len(targets) == 0 {
			delete(g.edges, from)
		}
	}
	if !reflect.DeepEqual(g.edges, want) {
		t.Fatalf("%d methods with edges, want only the direct call of %d methods", len(g.edges), callers)
	}
	owner := fmt.Sprintf("C%d", depth-1)
	if err := build(callSite{opcode: 0xb6, owner: owner, name: "run", desc: "()V", receiverUnknown: true}).buildEdges(context.Background(), false); err != errEdgeLimit {
		t.Fatalf("error = %v, want the edge limit", err)
	}
}
