package gomodgraph

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestNestedRequirementIsNotARootDeclaration(t *testing.T) {
	dir := moduleDir(t)
	nested := filepath.Join(dir, "api")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(nested, "go.mod")
	if err := os.WriteFile(path, []byte("module api\n\nrequire example.org/shared v1.0.0 // indirect\n"), 0600); err != nil {
		t.Fatal(err)
	}
	reg, err := ownsbom.New(ownsbom.GoMod{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), dir)
	if err != nil || len(doc.Components) != 1 || !doc.Components[0].GoModule.Indirect {
		t.Fatalf("missing nested declaration %+v %v", doc, err)
	}
	r := &fakeRunner{list: "app\nexample.org/parent v1.0.0\nexample.org/shared v1.0.0\n", result: ports.ToolResult{Stdout: []byte("example.org/parent@v1.0.0 example.org/shared@v1.0.0\n")}}
	if n, err := New("").WithRunner(r).ResolveEdges(context.Background(), dir, doc); err != nil || n != 1 {
		t.Fatalf("selected links %d %v", n, err)
	}
	c := doc.Components[0]
	if c.Location != path || c.Version != "v1.0.0" || !c.GoModule.Selected || c.GoModule.Requirement != "" || c.GoModule.Indirect {
		t.Fatalf("nested declaration attributed to root %+v %+v", c, c.GoModule)
	}
}

func TestRootRequirementWinsOverNestedCopy(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"api", "."} {
		parent := filepath.Join(dir, sub)
		if err := os.MkdirAll(parent, 0700); err != nil {
			t.Fatal(err)
		}
		body := "module app\n\nrequire example.org/shared v1.0.0"
		if sub != "." {
			body += " // indirect"
		}
		if err := os.WriteFile(filepath.Join(parent, "go.mod"), []byte(body+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	reg, err := ownsbom.New(ownsbom.GoMod{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || doc.Components[0].Location != filepath.Join(dir, "go.mod") || doc.Components[0].GoModule.Indirect {
		t.Fatalf("lost root declaration %+v", doc.Components)
	}
	r := &fakeRunner{list: "app\nexample.org/shared v1.1.0\n", result: ports.ToolResult{Stdout: []byte("app example.org/shared@v1.0.0\n")}}
	if _, err := New("").WithRunner(r).ResolveEdges(context.Background(), dir, doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || doc.Components[0].Version != "v1.1.0" || !doc.Components[0].GoModule.Selected || doc.Components[0].GoModule.Requirement != "v1.0.0" {
		t.Fatalf("selected module or requirement mismatch %+v", doc.Components)
	}
}
