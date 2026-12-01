package pgtestdb

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestDatabaseAdministrationUsesTheMaintenanceDatabase is the regression guard for issue #1812. Every
// Go test file that issues CREATE DATABASE or DROP DATABASE must open its administrative connection
// with MaintenanceDSN. A file that opens it on SYNAPSE_TEST_DB_DSN instead holds a transaction in the
// shared database for as long as the statement waits for a checkpoint, and a concurrent first
// migration of that database then fails migration 0179's CREATE INDEX CONCURRENTLY with SQLSTATE 55P03.
func TestDatabaseAdministrationUsesTheMaintenanceDatabase(t *testing.T) {
	root := moduleRoot(t)
	var offenders []string
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "web", "testdata", "vendor", "bin":
				return filepath.SkipDir
			}
			if path != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir // .git, and agent worktrees under .claude
			}
			if path != root {
				if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
					return filepath.SkipDir // a nested module is not this module
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") || filepath.Dir(path) == filepath.Join(root, "internal", "testutil", "pgtestdb") {
			return nil
		}
		issues, usesHelper, err := inspectTestFile(path)
		if err != nil {
			return err
		}
		if issues {
			scanned++
			if !usesHelper {
				rel, _ := filepath.Rel(root, path)
				offenders = append(offenders, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("found no test file that creates or drops a database; the guard is scanning the wrong tree")
	}
	if len(offenders) > 0 {
		t.Fatalf("these test files run CREATE/DROP DATABASE without pgtestdb.MaintenanceDSN (issue #1812):\n%s", strings.Join(offenders, "\n"))
	}
}

// databaseDDL matches CREATE DATABASE and DROP DATABASE with any whitespace between the words.
var databaseDDL = regexp.MustCompile(`(?i)\b(CREATE|DROP)\s+DATABASE\b`)

// inspectTestFile reports whether a string literal in the file issues CREATE DATABASE or DROP
// DATABASE, and whether the file calls pgtestdb.MaintenanceDSN. Comments are ignored. The check is
// per file: it does not prove that the call feeds the connection that runs the statement, so a
// file that also opens a second administrative connection on the shared DSN passes. Review covers
// that case.
func inspectTestFile(path string) (issues, usesHelper bool, err error) {
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		return false, false, err
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.BasicLit:
			if node.Kind != token.STRING {
				return true
			}
			value, unquoteErr := strconv.Unquote(node.Value)
			if unquoteErr != nil {
				return true
			}
			if databaseDDL.MatchString(value) {
				issues = true
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "pgtestdb" && sel.Sel.Name == "MaintenanceDSN" {
					usesHelper = true
				}
			}
		}
		return true
	})
	return issues, usesHelper, nil
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// TestInspectTestFileFlagsSharedDatabaseDDL shows the guard fails on the pattern that caused #1812
// and accepts the fixed form.
func TestInspectTestFileFlagsSharedDatabaseDDL(t *testing.T) {
	for _, tc := range []struct {
		name, source       string
		issues, usesHelper bool
	}{
		{name: "DDL on the shared DSN", source: "admin, _ := pgx.Connect(ctx, dsn)\n_, _ = admin.Exec(ctx, \"DROP  DATABASE \"+name)", issues: true},
		{name: "DDL split across lines", source: "_, _ = admin.Exec(ctx, `CREATE\n\tDATABASE x`)", issues: true},
		{name: "DDL on the maintenance DSN", source: "admin, _ := pgx.Connect(ctx, pgtestdb.MaintenanceDSN(t, dsn))\n_, _ = admin.Exec(ctx, \"CREATE DATABASE \"+name)", issues: true, usesHelper: true},
		{name: "a reference that is not a call", source: "_ = pgtestdb.MaintenanceDSN\n_, _ = admin.Exec(ctx, \"DROP DATABASE x\")", issues: true},
		{name: "DDL only in a comment", source: "// DROP DATABASE x\n_ = 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x_test.go")
			body := "package x\n\nfunc f() {\n" + tc.source + "\n}\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			issues, usesHelper, err := inspectTestFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if issues != tc.issues || usesHelper != tc.usesHelper {
				t.Fatalf("inspectTestFile = issues %v, usesHelper %v; want %v, %v", issues, usesHelper, tc.issues, tc.usesHelper)
			}
		})
	}
}
