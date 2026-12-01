package docs_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
)

// The background ownership inventory (docs/guide/background-ownership.md, #1559) is the documented truth
// for which role owns each queue consumer, singleton, replica loop and startup barrier. These guards keep
// it in step with the code: a new job kind needs a consumer row with the right owner, and a new loop site
// in a composition root needs a topology marker that names a row or states why it is exempt.

const ownershipDoc = "guide/background-ownership.md"

var (
	jobKindConstName = regexp.MustCompile(`(^|[A-Z][A-Za-z]*)JobKind$`)
	topologyMarker   = regexp.MustCompile(`^\s*// topology: (id=([a-z:_.-]+)|exempt=(.+))$`)
)

type ownershipRow struct {
	id, class, target string
}

// readLF reads a file with CRLF line endings turned into LF, so a Windows checkout (core.autocrlf=true)
// parses as the LF checkout does (#1787).
func readLF(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// ownershipRows parses the two inventory tables.
func ownershipRows(t *testing.T) map[string]ownershipRow {
	t.Helper()
	return ownershipRowsIn(t, ownershipDoc)
}

func ownershipRowsIn(t *testing.T, doc string) map[string]ownershipRow {
	t.Helper()
	rows := map[string]ownershipRow{}
	for line := range strings.SplitSeq(readLF(t, doc), "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| id ") || strings.HasPrefix(line, "| ---") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 4 {
			t.Fatalf("%s: row has %d cells: %q", doc, len(cells), line)
		}
		row := ownershipRow{id: strings.TrimSpace(cells[0]), class: strings.TrimSpace(cells[1]), target: strings.TrimSpace(cells[3])}
		if _, dup := rows[row.id]; dup {
			t.Fatalf("%s: row %q is listed twice", doc, row.id)
		}
		rows[row.id] = row
	}
	if len(rows) == 0 {
		t.Fatalf("%s: no inventory rows parsed", doc)
	}
	return rows
}

// TestBackgroundOwnershipEveryRowHasOneTargetOwner: the point of the inventory is one final owner per row.
func TestBackgroundOwnershipEveryRowHasOneTargetOwner(t *testing.T) {
	for id, row := range ownershipRows(t) {
		switch row.target {
		case "api", "control", "execution":
		default:
			t.Errorf("%s: row %q target owner %q is not exactly one of api, control, execution", ownershipDoc, id, row.target)
		}
	}
}

// TestBackgroundOwnershipDocCoversEveryJobKind: each job kind constant has a consumer row whose target
// owner is the role that claims it.
func TestBackgroundOwnershipDocCoversEveryJobKind(t *testing.T) {
	rows := ownershipRows(t)
	kinds := declaredJobKinds(t)
	for kind, where := range kinds {
		row, ok := rows["consumer:"+kind]
		if !ok {
			t.Errorf("%s declares job kind %q but %s has no row consumer:%s", where, kind, ownershipDoc, kind)
			continue
		}
		want := "control"
		if workerroles.IsExecution(kind) {
			want = "execution"
		}
		if row.target != want {
			t.Errorf("row consumer:%s names target %q; workerroles says %q", kind, row.target, want)
		}
	}
	for id := range rows {
		if kind, ok := strings.CutPrefix(id, "consumer:"); ok && !strings.HasSuffix(kind, "-inline") {
			if _, declared := kinds[kind]; !declared {
				t.Errorf("row %q names a job kind no constant declares; remove the row or restore the kind", id)
			}
		}
	}
}

// TestBackgroundOwnershipDocCoversEveryLoopSite: every go statement, RunOnce barrier and maintenance
// registration in the composition roots carries a topology marker, and every marker id is a row.
func TestBackgroundOwnershipDocCoversEveryLoopSite(t *testing.T) {
	rows := ownershipRows(t)
	root := repoRoot(t)
	referenced := map[string]bool{}
	for _, dir := range []string{"cmd/synapse-api", "cmd/synapse-worker"} {
		files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			for _, site := range loopSites(t, file) {
				marker := markerAbove(site.lines, site.line)
				switch {
				case marker == "":
					t.Errorf("%s:%d: %s has no `// topology:` marker above it", rel(root, file), site.line, site.what)
				case strings.HasPrefix(marker, "exempt="):
				default:
					id := strings.TrimPrefix(marker, "id=")
					if _, ok := rows[id]; !ok {
						t.Errorf("%s:%d: marker names %q, which is not a row in %s", rel(root, file), site.line, id, ownershipDoc)
					}
					referenced[id] = true
				}
			}
		}
	}
	for id, row := range rows {
		switch row.class {
		case "consumer":
			continue // covered by the job kind test
		}
		if !referenced[id] {
			t.Errorf("%s: row %q (%s) has no marker in cmd/synapse-api or cmd/synapse-worker; the loop moved or the row is stale", ownershipDoc, id, row.class)
		}
	}
}

type loopSite struct {
	line  int
	what  string
	lines []string
}

// loopSites finds the statements that start background work: go statements, RunOnce barriers, and
// appends of a function (not a spread) to a maintenance list.
func loopSites(t *testing.T, file string) []loopSite {
	t.Helper()
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(readLF(t, file), "\n")
	var sites []loopSite
	add := func(pos token.Pos, what string) {
		sites = append(sites, loopSite{line: fset.Position(pos).Line, what: what, lines: lines})
	}
	tasks := taskSliceNames(parsed)
	isTaskSlice := func(e ast.Expr) bool {
		name := exprName(e)
		if strings.Contains(name, "aintenance") {
			return true
		}
		if i := strings.LastIndexByte(name, '.'); i >= 0 {
			name = name[i+1:]
		}
		return tasks[name]
	}
	ast.Inspect(parsed, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.GoStmt:
			add(node.Pos(), "go statement")
		case *ast.CompositeLit:
			// A task slice literal registers each element; each needs its own marker.
			if isTaskFuncSlice(node.Type) {
				for _, elt := range node.Elts {
					add(elt.Pos(), "task slice element")
				}
			}
		case *ast.CallExpr:
			switch fn := node.Fun.(type) {
			case *ast.SelectorExpr:
				if fn.Sel.Name == "RunOnce" {
					add(node.Pos(), "RunOnce barrier")
				}
			case *ast.Ident:
				if fn.Name != "append" || len(node.Args) < 2 {
					break
				}
				if !isTaskSlice(node.Args[0]) && !registersTask(node) {
					break
				}
				if node.Ellipsis != token.NoPos {
					add(node.Pos(), "task slice spread")
					break
				}
				if len(node.Args) > 2 {
					t.Errorf("%s:%d: append registers %d tasks under one marker; register one task per append so each has its own row", file, fset.Position(node.Pos()).Line, len(node.Args)-1)
				}
				add(node.Pos(), "maintenance registration")
			}
		}
		return true
	})
	return sites
}

// registersTask reports whether an append adds background work: the slice is a maintenance list, or an
// appended value is a function literal or a method value named Run, whatever the slice is called.
func registersTask(call *ast.CallExpr) bool {
	if strings.Contains(exprName(call.Args[0]), "aintenance") {
		return true
	}
	for _, arg := range call.Args[1:] {
		switch v := arg.(type) {
		case *ast.FuncLit:
			return true
		case *ast.SelectorExpr:
			if v.Sel.Name == "Run" {
				return true
			}
		}
	}
	return false
}

// isTaskFuncSlice matches the type []func(context.Context), the shape every background task list has.
func isTaskFuncSlice(e ast.Expr) bool {
	array, ok := e.(*ast.ArrayType)
	if !ok || array.Len != nil {
		return false
	}
	fn, ok := array.Elt.(*ast.FuncType)
	if !ok || fn.Results != nil || fn.Params == nil || len(fn.Params.List) != 1 {
		return false
	}
	return exprName(fn.Params.List[0].Type) == "context.Context"
}

// taskSliceNames collects the variables and struct fields declared as []func(context.Context), whatever
// they are called, so an append to any of them is a registration.
func taskSliceNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if node.Type != nil && isTaskFuncSlice(node.Type) {
				for _, name := range node.Names {
					names[name.Name] = true
				}
			}
		case *ast.Field:
			if isTaskFuncSlice(node.Type) {
				for _, name := range node.Names {
					names[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					break
				}
				if lit, ok := rhs.(*ast.CompositeLit); ok && isTaskFuncSlice(lit.Type) {
					if id, ok := node.Lhs[i].(*ast.Ident); ok {
						names[id.Name] = true
					}
				}
				if call, ok := rhs.(*ast.CallExpr); ok && exprName(call.Fun) == "append" && len(call.Args) > 0 {
					if lit, ok := call.Args[0].(*ast.CompositeLit); ok && isTaskFuncSlice(lit.Type) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok {
							names[id.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return names
}

func exprName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprName(v.X) + "." + v.Sel.Name
	default:
		return ""
	}
}

// markerAbove returns the topology marker in the comment lines directly above line (1-based), or "".
func markerAbove(lines []string, line int) string {
	for i := line - 2; i >= 0; i-- {
		text := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(text, "//") {
			return ""
		}
		if m := topologyMarker.FindStringSubmatch(lines[i]); m != nil {
			if m[2] != "" {
				return "id=" + m[2]
			}
			return "exempt=" + m[3]
		}
	}
	return ""
}

func rel(root, file string) string {
	r, err := filepath.Rel(root, file)
	if err != nil {
		return file
	}
	return r
}

// declaredJobKinds maps every *JobKind string constant under internal/usecase and internal/domain to the
// file that declares it.
func declaredJobKinds(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, dir := range []string{"internal/usecase", "internal/domain"} {
		if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				gen, ok := decl.(*ast.GenDecl)
				if !ok || gen.Tok != token.CONST {
					continue
				}
				for _, spec := range gen.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if !jobKindConstName.MatchString(name.Name) || i >= len(vs.Values) {
							continue
						}
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							value, err := strconv.Unquote(lit.Value)
							if err != nil {
								return err
							}
							out[value] = rel(root, path)
						}
					}
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(out) == 0 {
		t.Fatal("no job kind constants found")
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return out
}

// crlfCopy writes file to dir with every LF turned into CRLF, as a core.autocrlf=true checkout stores it.
func crlfCopy(t *testing.T, dir, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, filepath.Base(file))
	if err := os.WriteFile(out, []byte(strings.ReplaceAll(string(raw), "\n", "\r\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return out
}

// A CRLF checkout of the composition roots and the inventory parses to the same markers and rows (#1787).
func TestBackgroundOwnershipParsesACRLFCheckout(t *testing.T) {
	root := repoRoot(t)
	dir := t.TempDir()
	for _, file := range []string{filepath.Join(root, "cmd/synapse-worker/main.go"), filepath.Join(root, "cmd/synapse-api/main.go")} {
		want := loopSites(t, file)
		got := loopSites(t, crlfCopy(t, dir, file))
		if len(got) != len(want) || len(want) == 0 {
			t.Fatalf("%s: %d loop sites in the CRLF copy, %d in the checkout", rel(root, file), len(got), len(want))
		}
		ids := 0
		for i := range want {
			wantMarker, gotMarker := markerAbove(want[i].lines, want[i].line), markerAbove(got[i].lines, got[i].line)
			if gotMarker != wantMarker {
				t.Errorf("%s:%d: CRLF marker %q, LF marker %q", rel(root, file), want[i].line, gotMarker, wantMarker)
			}
			if strings.HasPrefix(wantMarker, "id=") {
				ids++
			}
		}
		if ids == 0 {
			t.Fatalf("%s: no id= markers to compare", rel(root, file))
		}
	}
	want := ownershipRows(t)
	got := ownershipRowsIn(t, crlfCopy(t, dir, ownershipDoc))
	if !maps.Equal(got, want) {
		t.Fatalf("CRLF inventory parsed to %d rows that differ from the %d LF rows", len(got), len(want))
	}
}
