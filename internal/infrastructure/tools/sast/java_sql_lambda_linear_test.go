package sast

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// javaLambdaBudget is a generous wall-clock bound for inputs that took a minute or more when every
// arrow and every constant re-read the file from its start; the linear pass takes milliseconds.
const javaLambdaBudget = 2 * time.Second

// adversarialArrows is 64 KiB of `a-> `, one long statement with an arrow every four bytes.
func adversarialArrows(size int) []string {
	return strings.Split(strings.Repeat("a-> ", size/4), "\n")
}

// mappingMethods is about size bytes of ordinary methods that each pass a one-parameter lambda,
// below five string constants and a constant-only query.
func mappingMethods(size int) []string {
	var b strings.Builder
	b.WriteString("public class Repo {\n")
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, "    private static final String C%d = \"v%d\";\n", i, i)
	}
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, "    List<String> m%d(List<Row> rows) {\n        return rows.stream().map(row -> row.name(%d)).toList();\n    }\n", i, i)
	}
	b.WriteString("    ResultSet q(Statement stmt) throws Exception {\n        return stmt.executeQuery(\"SELECT \" + C0 + C1 + C2 + C3 + C4);\n    }\n}\n")
	return strings.Split(b.String(), "\n")
}

// The two inputs from the review: each arrow and each constant used to scan the file from its start,
// so 64 KiB of `a-> ` with one constant took 62.6 s and 100 KiB of mapping methods with five constants
// took 77 s. The file is now read once per scan.
func TestJavaLambdaParameterScanStaysLinear(t *testing.T) {
	t.Run("adversarial arrows", func(t *testing.T) {
		lines := append([]string{`    private static final String TABLE = "users";`}, adversarialArrows(64<<10)...)
		start := time.Now()
		consts := javaStringConstants(lines)
		if elapsed := time.Since(start); elapsed > javaLambdaBudget {
			t.Fatalf("64 KiB of arrows took %s, want under %s", elapsed, javaLambdaBudget)
		}
		if !consts["TABLE"] {
			t.Fatalf("TABLE was dropped although no lambda declares it: %v", consts)
		}
	})
	t.Run("mapping methods with five constants", func(t *testing.T) {
		lines := mappingMethods(100 << 10)
		start := time.Now()
		consts := javaStringConstants(lines)
		if elapsed := time.Since(start); elapsed > javaLambdaBudget {
			t.Fatalf("100 KiB of mapping methods took %s, want under %s", elapsed, javaLambdaBudget)
		}
		if len(consts) != 5 {
			t.Fatalf("constants = %v, want C0 to C4", consts)
		}
	})
	t.Run("work grows linearly with the input", func(t *testing.T) {
		small, large := adversarialArrows(128<<10), adversarialArrows(1<<20)
		start := time.Now()
		javaLambdaParamNames(small)
		smallTook := time.Since(start)
		start = time.Now()
		names := javaLambdaParamNames(large)
		largeTook := time.Since(start)
		if !names["a"] {
			t.Fatalf("names = %v, want a", names)
		}
		// Eight times the input: a linear pass takes about eight times as long, a quadratic one about
		// sixty-four. Allow 24x for timer noise on a loaded host.
		if smallTook > 0 && largeTook > 24*smallTook+50*time.Millisecond {
			t.Fatalf("1 MiB took %s against %s for 128 KiB: not linear", largeTook, smallTook)
		}
	})
}

// The arrow of a switch rule declares nothing, so a constant named in its label or guard keeps
// protecting a constant-only query. Lambdas inside the rule still count.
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
