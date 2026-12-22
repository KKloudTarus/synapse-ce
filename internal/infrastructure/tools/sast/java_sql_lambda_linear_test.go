package sast

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Scanned files are untrusted, so reading declarations must not grow with the square of the file size.
// Linear work on these inputs takes seconds at most and quadratic work takes far longer than the limit, which
// is wide so that a slow machine does not reach it.
func TestJavaStringConstantsStaysLinear(t *testing.T) {
	repeat := func(unit string, size int) string { return strings.Repeat(unit, size/len(unit)) }
	cases := []struct {
		name      string
		constants int
		body      string
	}{
		{"arrows on one line, twenty constants", 20, repeat("a-> ", 64<<10)},
		{"arrows on one line", 1, repeat("a-> ", 1<<20)},
		{"arrows after a closing parenthesis", 1, repeat("a)-> ", 1<<20)},
		{"arrows after an open parenthesis", 1, repeat("(a-> ", 1<<20)},
		{"nested parameter lists", 1, repeat("(", 1<<19) + repeat("a)-> ", 1<<19)},
		{"one parameter list", 1, "f((" + repeat("a, ", 1<<20) + "a) -> 1);"},
		{"switch labels", 1, repeat("case Name n when eq(a, n) -> 1;\n", 1<<20)},
		{"names without a declaration", 1, repeat("a ", 1<<20)},
		{"text blocks", 1, repeat("f(\"\"\"\n hi\"\"\"\", x -> 1);\n", 1<<20)},
		{"quotes", 1, repeat("\"", 1<<20)},
		{"backslashes", 1, repeat("\\", 1<<20)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var src strings.Builder
			for i := range tc.constants {
				fmt.Fprintf(&src, "    private static final String TABLE%d = \"users\";\n", i)
			}
			src.WriteString(tc.body)
			lines := strings.Split(src.String(), "\n")
			done := make(chan int, 1)
			go func() { done <- len(javaStringConstants(lines)) }()
			select {
			case got := <-done:
				if got != tc.constants {
					t.Fatalf("%d constants recognised, want %d", got, tc.constants)
				}
			case <-time.After(time.Minute):
				t.Fatal("reading the file did not finish in a minute")
			}
		})
	}
}

// A constant named in the label or guard of a switch rule is not a declaration, so a constant-only query
// stays unreported. Lambdas inside the rule still count.
func TestJavaSQLSwitchRuleArrowIsNotALambda(t *testing.T) {
	quiet := []struct {
		name string
		body string
	}{
		{"pattern guard naming the constant", `public class Repo {
    private static final String table = "users";

    int kind(Object o) {
        return switch (o) {
            case Name n when eq(table, n) -> 1;
            default -> 0;
        };
    }

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"constant as a case label", `public class Repo {
    private static final String TABLE = "users";

    int kind(String s) {
        return switch (s) {
            case TABLE -> 1;
            default -> 0;
        };
    }

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
	}
	for _, tc := range quiet {
		t.Run(tc.name, func(t *testing.T) {
			if got := javaSQLFindings(t, tc.body); len(got) != 0 {
				t.Fatalf("a query built only from a constant was reported: %v", got)
			}
		})
	}
	reported := []struct {
		name string
		body string
	}{
		{"lambda in the body of a switch rule", `public class Repo {
    private static final String table = "users";

    void run(Object o, Statement stmt, java.util.Map<String, String> rows) {
        switch (o) {
            case Name n -> rows.forEach((table, id) -> stmt.executeQuery("SELECT name FROM " + table));
            default -> {}
        }
    }
}
`},
		{"switch rule that returns a lambda", `public class Repo {
    private static final String table = "users";

    Fn pick(Object o, Statement stmt) {
        return switch (o) {
            case Name n -> table -> stmt.executeQuery("SELECT name FROM " + table);
            default -> null;
        };
    }
}
`},
		{"lambda inside a pattern guard", `public class Repo {
    private static final String table = "users";

    int kind(Object o, Statement stmt, java.util.List<String> names) {
        return switch (o) {
            case Name n when names.stream().anyMatch(table -> run(stmt.executeQuery("SELECT name FROM " + table))) -> 1;
            default -> 0;
        };
    }
}
`},
	}
	for _, tc := range reported {
		t.Run(tc.name, func(t *testing.T) {
			if got := javaSQLFindings(t, tc.body); len(got) == 0 {
				t.Fatal("a query built from a lambda parameter that shadows a constant was not reported")
			}
		})
	}
}

func TestJavaLambdaParamNames(t *testing.T) {
	cases := []struct {
		name string
		code string
		want []string
	}{
		{"untyped list", "return (table, id) -> 1;", []string{"table", "id"}},
		{"bare parameter", "names.forEach(table -> use(table));", []string{"table"}},
		{"switch rule with guard", "switch (o) { case Name n when eq(table, n) -> 1; default -> 0; }", nil},
		{"switch rule returning a lambda", "switch (o) { case Name n -> row -> row; }", []string{"row"}},
		{"lambda in a guard", "switch (o) { case Name n when xs.stream().anyMatch(v -> v) -> 1; }", []string{"v"}},
		{"old-style label then lambda", "switch (o) { case 1: run(x -> x); }", []string{"x"}},
		{"statement starting with a case-like name", "caseName -> 1;", []string{"caseName"}},
		{"split across lines", "return (table,\n        id) -> 1;", []string{"table", "id"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := javaLambdaParamNames(strings.Split(tc.code, "\n"))
			if len(got) != len(tc.want) {
				t.Fatalf("names = %v, want %v", got, tc.want)
			}
			for _, w := range tc.want {
				if !got[w] {
					t.Fatalf("names = %v, want %v", got, tc.want)
				}
			}
		})
	}
}
