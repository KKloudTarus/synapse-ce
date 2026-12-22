//go:build cgo

package astwalk

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCNullDereferenceNeedsTheVariableSetToNull checks that the null-dereference rule fires only when
// the dereferenced variable itself is set to a null pointer. Writing zero through the pointer, into a
// member, or into another variable whose name ends with the same letters must not count.
func TestCNullDereferenceNeedsTheVariableSetToNull(t *testing.T) {
	const key = "c:null-pointer-dereference"
	cases := []struct {
		name string
		src  string
		want bool
	}{
		{"write zero through pointer", "void reset(int *flag) { *flag = 0; }\n", false},
		{"write one through pointer", "void reset(int *flag) { *flag = 1; }\n", false},
		{"write NULL through pointer to pointer", "void clear(char **p) { *p = NULL; }\n", false},
		{"member set to zero", "struct s { int *p; };\nint use(struct s *s, int *p) { s->p = 0; return *p; }\n", false},
		{"member set to NULL then deref other", "struct node { struct node *next; };\nint walk(struct node *n) { n->next = NULL; return n->next == 0; }\n", false},
		{"longer name ending with the same letters", "int use(int *p) { int *gap = 0; (void)gap; return *p; }\n", false},
		{"compound assignment is not a null store", "int use(int *p, int n) { p += 0; return *p + n; }\n", false},
		{"declared null then dereferenced", "int f(void) { int *p = 0; return *p; }\n", true},
		{"declared NULL then dereferenced", "int f(void) { int *p = NULL; return *p; }\n", true},
		{"assigned NULL then dereferenced", "int f(int *p) { p = NULL; return *p; }\n", true},
		{"assigned cast zero then dereferenced", "int f(int *p) { p = (void*)0; return *p; }\n", true},
		{"parenthesized NULL", "int f(void) { int *p = (NULL); return *p; }\n", true},
		{"declared NULL then member access", "struct s { int v; };\nint f(void) { struct s *q = NULL; return q->v; }\n", true},
		{"guarded dereference", "int f(int *p) { p = NULL; if (p != NULL) { return *p; } return 0; }\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "#include <stddef.h>\n" + tc.src
			if got := cHasRule(cFixtureFindings(t, src), key); got != tc.want {
				t.Fatalf("%s reported = %v, want %v\n%s", key, got, tc.want, src)
			}
		})
	}
}

// TestCNullDereferenceThroughQualityFor runs the issue's file through QualityFor, the entry point the
// code-quality helper uses: only the function that sets its own pointer to NULL is reported.
func TestCNullDereferenceThroughQualityFor(t *testing.T) {
	dir := t.TempDir()
	src := `#include <stddef.h>
void reset_zero(int *flag) { *flag = 0; }
void reset_one(int *flag) { *flag = 1; }
int broken(void) {
    int *p = NULL;
    return *p;
}
`
	if err := os.WriteFile(filepath.Join(dir, "reset.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := QualityFor(context.Background(), dir)
	if err != nil {
		t.Fatalf("QualityFor: %v", err)
	}
	var lines []int
	for _, f := range got.Findings {
		if f.Rule == "c:null-pointer-dereference" {
			lines = append(lines, f.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 6 {
		t.Fatalf("c:null-pointer-dereference lines = %v, want exactly [6] (the dereference in broken)", lines)
	}
}

// TestCNullDereferenceScanStaysLinear keeps the rule from walking the whole function again for every
// dereference. That took minutes for a 24 KB function; one walk per function takes a second or two.
func TestCNullDereferenceScanStaysLinear(t *testing.T) {
	src := "struct s { int v; };\nint f(struct s *q) {\n  int *p = 0;\n  int x = *p;\n" +
		strings.Repeat("  q->v = 1;\n", 8000) + "  return x;\n}\n"
	done := make(chan []QualityFinding, 1)
	go func() {
		root := parseRoot(context.Background(), specs["C"], []byte(src))
		done <- cFindings(context.Background(), root, []byte(src), "f.c")
	}()
	select {
	case got := <-done:
		if !cHasRule(got, "c:null-pointer-dereference") {
			t.Fatal("the dereference of p was not reported")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the scan did not finish in time: the null-dereference rule is probably quadratic again")
	}
}
