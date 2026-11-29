package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// forbidden names reach the oracle, or a file the caller did not name: the oracle types and decoder,
// direct file access, and the ways to find the source tree or the binary from inside the process.
var forbidden = map[string]bool{
	"DecodeOracle": true, "Oracle": true, "OracleCase": true,
	"Open": true, "OpenFile": true, "ReadFile": true, "ReadDir": true, "DirFS": true,
	"Caller": true, "Callers": true, "Getwd": true, "Executable": true,
}

// reachable returns the functions of files reachable from root through calls to package-level functions
// declared in those files.
func reachable(t *testing.T, files []string, root string) map[string]*ast.FuncDecl {
	t.Helper()
	decls := map[string]*ast.FuncDecl{}
	fset := token.NewFileSet()
	for _, path := range files {
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil {
				decls[fn.Name.Name] = fn
			}
		}
	}
	out := map[string]*ast.FuncDecl{}
	var visit func(string)
	visit = func(name string) {
		fn, ok := decls[name]
		if !ok || out[name] != nil {
			return
		}
		out[name] = fn
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				switch f := call.Fun.(type) {
				case *ast.Ident:
					visit(f.Name)
				case *ast.IndexExpr:
					if id, ok := f.X.(*ast.Ident); ok {
						visit(id.Name)
					}
				}
			}
			return true
		})
	}
	visit(root)
	if len(out) == 0 {
		t.Fatalf("%s not found", root)
	}
	return out
}

// TestTheObservePathNeverNamesTheOracle is the static half of the access-denial control (#1640 WP D):
// the runtime test changes the oracle where the corpus keeps it, which cannot reach an oracle compiled
// in or found through the source tree. Here the observe command and the bridge's Observation, with every
// package function they call, mention no oracle type or decoder, open no file other than through the
// CLI's flag-driven open helper, and cannot locate the source tree or the binary; and no go:embed
// directive in the SCA benchmark packages embeds the oracle.
func TestTheObservePathNeverNamesTheOracle(t *testing.T) {
	check := func(fns map[string]*ast.FuncDecl, allowedOpen string) {
		for name, fn := range fns {
			if name == allowedOpen {
				continue // the CLI's open helper reads only the paths the caller passed as flags
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if forbidden[x.Sel.Name] {
						t.Errorf("%s uses %s", name, x.Sel.Name)
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING && strings.Contains(strings.ToLower(x.Value), "oracle") {
						t.Errorf("%s names the oracle in %s", name, x.Value)
					}
				}
				return true
			})
		}
	}
	check(reachable(t, []string{"main.go"}, "cmdObserveSCABench"), "open")
	bridge, err := filepath.Glob("../../internal/usecase/benchcore/scabridge/*.go")
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	for _, path := range bridge {
		if !strings.HasSuffix(path, "_test.go") {
			sources = append(sources, path)
		}
	}
	check(reachable(t, sources, "Observation"), "")

	for _, dir := range []string{"../../internal/usecase/scabench", "../../internal/usecase/benchcore", "../../internal/usecase/benchcore/scabridge"} {
		paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//go:embed") && strings.Contains(strings.ToLower(line), "oracle") {
					t.Errorf("%s embeds the oracle: %s", path, line)
				}
			}
		}
	}
}
