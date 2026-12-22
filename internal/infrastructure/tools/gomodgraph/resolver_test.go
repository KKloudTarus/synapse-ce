package gomodgraph

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeRunner struct {
	specs  []ports.ToolSpec
	list   string
	result ports.ToolResult
	err    error
}

func (f *fakeRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	f.specs = append(f.specs, spec)
	if spec.Args[2] == "list" && f.list != "" {
		return ports.ToolResult{Stdout: []byte(f.list)}, nil
	}
	return f.result, f.err
}

// go mod graph output: the main module (no @version) + selected deps + an UNSELECTED older version of c
// (MVS lists every version it considered). Only edges between SBOM components must survive.
const modGraph = `app golang.org/x/text@v0.3.8
app github.com/pkg/errors@v0.9.1
golang.org/x/text@v0.3.8 golang.org/x/tools@v0.1.0
golang.org/x/text@v0.3.0 golang.org/x/tools@v0.1.0
`

func docWith(purls ...string) *sbom.SBOM {
	var comps []sbom.Component
	for _, p := range purls {
		comps = append(comps, sbom.Component{PURL: p})
	}
	return &sbom.SBOM{Components: comps}
}

func moduleDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module app\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestResolveEdges(t *testing.T) {
	doc := docWith(
		"pkg:golang/golang.org/x/text@v0.3.8",
		"pkg:golang/github.com/pkg/errors@v0.9.1",
		"pkg:golang/golang.org/x/tools@v0.1.0",
		"pkg:npm/lodash@4.17.21", // a non-go component must be ignored
	)
	fr := &fakeRunner{list: "app\ngolang.org/x/text v0.3.8\ngithub.com/pkg/errors v0.9.1\ngolang.org/x/tools v0.1.0\n", result: ports.ToolResult{Stdout: []byte(modGraph)}}
	dir := moduleDir(t)
	n, err := New("go").WithRunner(fr).ResolveEdges(context.Background(), dir, doc)
	if err != nil {
		t.Fatalf("ResolveEdges: %v", err)
	}
	// Edges: app→text + app→errors are dropped (app, the main module, is not an SBOM component);
	// text@v0.3.8→tools@v0.1.0 survives; text@v0.3.0→tools is dropped (v0.3.0 not a component, MVS-unselected).
	if n != 1 {
		t.Fatalf("want 1 edge added, got %d (deps: %+v)", n, doc.Dependencies)
	}
	want := []sbom.Dependency{{
		Ref:             "pkg:golang/golang.org/x/text@v0.3.8",
		DependsOn:       []string{"pkg:golang/golang.org/x/tools@v0.1.0"},
		RequestedRanges: map[string]string{"pkg:golang/golang.org/x/tools@v0.1.0": "v0.1.0"},
	}}
	if !reflect.DeepEqual(doc.Dependencies, want) {
		t.Errorf("edges mismatch:\n got %+v\nwant %+v", doc.Dependencies, want)
	}
	if len(fr.specs) != 2 {
		t.Fatalf("expected list and graph, got %v", fr.specs)
	}
	for i, s := range fr.specs {
		wantArgs := [][]string{{"-C", dir, "list", "-m", "-mod=readonly", "-f", "{{.Path}} {{.Version}}{{if .Replace}}\t{{.Replace.Path}}\t{{.Replace.Version}}{{end}}", "all"}, {"-C", dir, "mod", "graph"}}
		if !slices.Equal(s.Args, wantArgs[i]) || !slices.Equal(s.ReadOnlyPaths, []string{dir}) || s.Workdir != "" || s.EgressPolicy != nil || s.HostNetwork {
			t.Errorf("unexpected confinement: %+v", s)
		}
		for _, setting := range []string{"GOPROXY=off", "GONOPROXY=none", "GOSUMDB=off", "GOVCS=*:off", "GOTOOLCHAIN=local", "GOWORK=off", "GOENV=off", "GOFLAGS=", "GOEXPERIMENT=", "GO111MODULE=on", "GOFIPS140=", "GOARM64=", "GOWASM="} {
			if !slices.Contains(s.Env, setting) {
				t.Errorf("%s missing from %v", setting, s.Env)
			}
		}
	}
}

func TestResolveEdgesNoGoComponentsNoOp(t *testing.T) {
	// A non-Go SBOM must NOT run the tool (no go components to resolve against).
	fr := &fakeRunner{err: errors.New("should not be called")}
	n, err := New("").WithRunner(fr).ResolveEdges(context.Background(), "/work/m", docWith("pkg:npm/x@1.0.0"))
	if err != nil || n != 0 {
		t.Fatalf("a non-Go SBOM must no-op cleanly, got n=%d err=%v", n, err)
	}
	if len(fr.specs) > 0 {
		t.Error("the tool must NOT be run when there are no go components")
	}
}

func TestResolveEdgesToolErrorBestEffort(t *testing.T) {
	doc := docWith("pkg:golang/x@v1.0.0")
	fr := &fakeRunner{result: ports.ToolResult{ExitCode: 1, Stderr: []byte("no required module provides package")}}
	n, err := New("").WithRunner(fr).ResolveEdges(context.Background(), moduleDir(t), doc)
	if err == nil {
		t.Error("a non-zero exit must surface an error (the caller logs+ignores it best-effort)")
	}
	if n != 0 || len(doc.Dependencies) != 0 {
		t.Errorf("a failed run must add no edges, got n=%d deps=%+v", n, doc.Dependencies)
	}
}

func TestResolveEdgesNilDoc(t *testing.T) {
	if n, err := New("").ResolveEdges(context.Background(), "/x", nil); n != 0 || err != nil {
		t.Errorf("nil doc must no-op, got n=%d err=%v", n, err)
	}
}

func TestMergeEdgesFoldsExistingRef(t *testing.T) {
	// An edge whose source already has a Dependency (from another parser) must FOLD in, not duplicate the Ref.
	doc := docWith("pkg:golang/a@v1", "pkg:golang/b@v1", "pkg:golang/c@v1")
	doc.Dependencies = []sbom.Dependency{{Ref: "pkg:golang/a@v1", DependsOn: []string{"pkg:golang/b@v1"}}}
	fr := &fakeRunner{list: "app\na v1\nb v1\nc v1\n", result: ports.ToolResult{Stdout: []byte("a@v1 b@v1\na@v1 c@v1\n")}}
	n, err := New("").WithRunner(fr).ResolveEdges(context.Background(), moduleDir(t), doc)
	if err != nil {
		t.Fatalf("ResolveEdges: %v", err)
	}
	// a→b already present (not re-added); a→c is new. One Dependency entry for a, two targets.
	if n != 1 || len(doc.Dependencies) != 1 {
		t.Fatalf("want 1 new edge folded into the single a Ref, got n=%d deps=%+v", n, doc.Dependencies)
	}
	if got := doc.Dependencies[0].DependsOn; !reflect.DeepEqual(got, []string{"pkg:golang/b@v1", "pkg:golang/c@v1"}) {
		t.Errorf("a must depend on b+c (deduped, b not re-added), got %v", got)
	}
}

func TestResolutionFailsWithoutPublishingPartialOutput(t *testing.T) {
	const list = "app\na v1.0.0\nb v1.0.0\n"
	for name, fr := range map[string]*fakeRunner{
		"invalid list":    {list: "app\na v1.0.0\na v1.1.0\n"},
		"empty replace":   {list: "app\na v1.0.0\t\tv1.0.0\n"},
		"invalid replace": {list: "app\na v1.0.0\texample.org/b\tnotaversion\n"},
		"extra field":     {list: "app\na v1.0.0\texample.org/b\tv1.0.0\textra\n"},
		"invalid graph":   {list: list, result: ports.ToolResult{Stdout: []byte("a@v1.0.0 b@v1.0.0\ninvalid")}},
		"failed graph":    {list: list, result: ports.ToolResult{ExitCode: 1, Stderr: []byte("private output")}},
		"truncated graph": {list: list, result: ports.ToolResult{Stdout: []byte("a@v1.0.0 b@v1.0.0\n"), Truncated: true}},
		"truncated list":  {result: ports.ToolResult{Stdout: []byte(list), Truncated: true}},
		"timeout":         {result: ports.ToolResult{TimedOut: true}},
	} {
		t.Run(name, func(t *testing.T) {
			doc := docWith("pkg:golang/a@v1.0.0")
			n, err := New("").WithRunner(fr).ResolveEdges(t.Context(), moduleDir(t), doc)
			if err == nil || strings.Contains(err.Error(), "private output") || n != 0 || len(doc.Dependencies) != 0 || len(doc.Components) != 1 || doc.Components[0].GoModule != nil || doc.GoModuleGraph != sbom.GoGraphIncomplete {
				t.Fatalf("partial result published: %d, %v, %+v", n, err, doc)
			}
		})
	}
}

func TestRaisedRootRequirementMergesAlreadyCatalogedSelection(t *testing.T) {
	dir := moduleDir(t)
	root := sbom.Component{Name: "shared", Version: "v1.0.0", PURL: "pkg:golang/shared@v1.0.0", Location: filepath.Join(dir, "go.mod"), GoModule: &sbom.GoModule{Requirement: "v1.0.0", Indirect: true}}
	nested := sbom.Component{Name: "shared", Version: "v1.1.0", PURL: "pkg:golang/shared@v1.1.0", Location: filepath.Join(dir, "nested", "go.mod"), GoModule: &sbom.GoModule{Requirement: "v1.1.0"}}
	for _, components := range [][]sbom.Component{{root, nested}, {nested, root}} {
		doc := &sbom.SBOM{Components: components}
		fr := &fakeRunner{list: "app\nshared v1.1.0\nparent v1.0.0\n", result: ports.ToolResult{Stdout: []byte("app shared@v1.0.0\napp parent@v1.0.0\nparent@v1.0.0 shared@v1.1.0\n")}}
		n, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc)
		if err != nil || n != 1 || len(doc.Components) != 2 || doc.Components[0].PURL != nested.PURL || doc.Components[0].Location != root.Location || *doc.Components[0].GoModule != (sbom.GoModule{Requirement: root.Version, Indirect: true, Selected: true}) {
			t.Fatalf("raised requirement failed: %v, %d, %+v", err, n, doc)
		}
	}
}

func TestNoRootManifestDoesNotUseParentModule(t *testing.T) {
	dir := filepath.Join(moduleDir(t), "nested")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	doc := docWith("pkg:golang/a@v1.0.0")
	n, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc)
	if err != nil || n != 0 || len(fr.specs) != 0 || doc.GoModuleGraph != "" {
		t.Fatalf("unrelated Go component triggered resolution: %d %v %+v", n, err, doc)
	}
}
