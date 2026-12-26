package deploy

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestASTImagesShipLicenseAndNotice: synapse-ast links third-party C grammars, so every image stage
// that ships it carries LICENSE and NOTICE next to the font license, as the release archives do.
func TestASTImagesShipLicenseAndNotice(t *testing.T) {
	const dir = "/usr/share/licenses/synapse-ce/"
	shipping := 0
	for _, file := range []string{"Dockerfile", "../Dockerfile.cli"} {
		for name, stage := range parseStages(t, file) {
			ships := false
			copied := map[string]bool{}
			for _, instruction := range stage.instructions {
				fields := strings.Fields(instruction)
				if len(fields) < 3 || fields[0] != "COPY" {
					continue
				}
				dest := fields[len(fields)-1]
				if strings.HasSuffix(dest, "/synapse-ast") {
					ships = true
				}
				if !strings.HasPrefix(fields[1], "--") {
					copied[fields[1]+" "+dest] = true
				}
			}
			if !ships {
				continue
			}
			shipping++
			for _, want := range []string{"LICENSE " + dir + "LICENSE", "NOTICE " + dir + "NOTICE", "internal/infrastructure/report/assets/LiberationSans-LICENSE.txt " + dir + "LiberationSans-LICENSE.txt"} {
				if !copied[want] {
					t.Errorf("%s stage %q ships synapse-ast but lacks COPY %s", file, name, want)
				}
			}
		}
	}
	if shipping < 3 {
		t.Fatalf("found %d stages that ship synapse-ast, want at least 3 (production, full, cli)", shipping)
	}
}

// grammarNames maps each go-tree-sitter grammar package to the name NOTICE gives it.
var grammarNames = map[string]string{
	"c": "C", "cpp": "C++", "csharp": "C#", "css": "CSS", "golang": "Go", "html": "HTML",
	"java": "Java", "javascript": "JavaScript", "kotlin": "Kotlin", "php": "PHP", "python": "Python",
	"ruby": "Ruby", "rust": "Rust", "scala": "Scala", "swift": "Swift",
	"typescript/tsx": "TSX", "typescript/typescript": "TypeScript",
}

// TestNoticeNamesEveryLinkedGrammar: every grammar imported by non-test code is named in NOTICE.
func TestNoticeNamesEveryLinkedGrammar(t *testing.T) {
	notice, err := os.ReadFile("../NOTICE")
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(notice), "The synapse-ast program contains")
	list, _, _ = strings.Cut(list, "grammars")
	if !ok {
		t.Fatal("NOTICE does not say which grammars synapse-ast contains")
	}
	named := map[string]bool{}
	for _, part := range strings.FieldsFunc(strings.ReplaceAll(list, " and ", ","), func(r rune) bool { return r == ',' || r == '\n' }) {
		named[strings.TrimSpace(part)] = true
	}
	const prefix = "github.com/smacker/go-tree-sitter/"
	found := 0
	for _, root := range []string{"../cmd/synapse-ast", "../internal/infrastructure/tools"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				pkg, ok := strings.CutPrefix(p, prefix)
				if !ok {
					continue
				}
				found++
				name, known := grammarNames[pkg]
				if !known {
					t.Errorf("%s imports grammar %s; add its NOTICE name to grammarNames", path, pkg)
				} else if !named[name] {
					t.Errorf("NOTICE does not name the %s grammar that %s links", name, path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Fatal("no go-tree-sitter grammar imports found; the walk is broken")
	}
}
