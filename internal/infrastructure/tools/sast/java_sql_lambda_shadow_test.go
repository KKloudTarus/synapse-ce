package sast

import (
	"slices"
	"strings"
	"testing"
)

// A lambda parameter named like a string constant shadows it inside the lambda body, so a query built
// from that name carries the lambda's argument, not the constant. Every position in the parameter
// list must count, typed or not, on one line or across several.
func TestJavaSQLLambdaParameterShadowingConstantStaysInjection(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"first of two untyped parameters", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (table, id) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"middle of three untyped parameters", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (owner, table, id) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"last of two untyped parameters", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (id, table) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"first of two typed parameters", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (Name table, int id) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"final typed parameter beside a generic type", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (final java.util.Map<String, Integer> counts, final Name table) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"untyped list split across lines", `public class Repo {
    private static final String table = "users";

    Fn all(Statement stmt) {
        return (table,
                id) -> stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"lambda passed as an argument", `public class Repo {
    private static final String table = "users";

    void all(Statement stmt, java.util.Map<String, String> rows) {
        rows.forEach((table, id) -> stmt.executeQuery("SELECT name FROM " + table));
    }
}
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := javaSQLFindings(t, tc.body); len(got) == 0 {
				t.Fatal("a query built from a lambda parameter that shadows a constant was not reported")
			}
		})
	}
}

// Lambdas whose parameters do not reuse the constant's name leave a constant-only query unreported,
// and an arrow or a name inside a string literal or comment is not a lambda parameter.
func TestJavaSQLConstantQueryBesideUnrelatedLambdasStaysQuiet(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"unrelated untyped lambda", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn, java.util.Map<String, String> rows) throws Exception {
        rows.forEach((key, value) -> log(key, value));
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
		{"arrow and name inside a literal and a comment", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn) throws Exception {
        log("(TABLE, id) -> ignored");
        // (TABLE, id) -> also ignored
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := javaSQLFindings(t, tc.body); len(got) != 0 {
				t.Fatalf("a query built only from a constant was reported: %v", got)
			}
		})
	}
}

// javaRepoWithTable is a class with a constant named table and the given members.
func javaRepoWithTable(members string) string {
	return "public class Repo {\n    private static final String table = \"users\";\n\n" + members + "\n}\n"
}

// A pattern declares its name: a query built from that name carries the matched value, not the constant.
func TestJavaSQLPatternShadowingConstantStaysInjection(t *testing.T) {
	const query = `stmt.executeQuery("SELECT name FROM " + table)`
	for name, rule := range map[string]string{
		"type pattern":                    `case Name table -> ` + query + `;`,
		"final type pattern":              `case final Name table -> ` + query + `;`,
		"generic type pattern":            `case Box<Name> table -> ` + query + `;`,
		"generic type without a space":    `case Box<Name>table -> ` + query + `;`,
		"array type pattern":              `case Name[] table -> ` + query + `;`,
		"type name outside ASCII":         `case Mã table -> ` + query + `;`,
		"record pattern":                  `case Pair(Name table, int id) -> ` + query + `;`,
		"last name of a record pattern":   `case Pair(int id, var table) -> ` + query + `;`,
		"nested record pattern":           `case Pair(Pair(Name table, int a), int b) -> ` + query + `;`,
		"block body":                      "case Name table -> {\n yield " + query + ";\n }",
		"guarded type pattern":            `case Name table when ready(stmt) -> ` + query + `;`,
		"guarded by the declared name":    `case Name table when ok(table) -> ` + query + `;`,
		"instanceof pattern in a guard":   `case Row r when r.id() instanceof Name table -> ` + query + `;`,
		"type and name on separate lines": "case Name\n table -> " + query + ";",
		"comment between type and name":   `case Name/* row */table -> ` + query + `;`,
		"old-style label":                 "case Name table:\n yield " + query + ";",
		"guarded old-style label":         "case Name table when ready(stmt):\n yield " + query + ";",
	} {
		t.Run(name, func(t *testing.T) {
			src := javaRepoWithTable("    Object all(Statement stmt, Object o) throws Exception {\n        return switch (o) {\n            " +
				rule + "\n            default -> null;\n        };\n    }")
			if got := javaSQLFindings(t, src); len(got) == 0 {
				t.Fatal("a query built from a pattern variable that shadows a constant was not reported")
			}
		})
	}
	t.Run("instanceof pattern in a condition", func(t *testing.T) {
		src := javaRepoWithTable("    boolean all(Statement stmt, Object o) throws Exception {\n        return o instanceof Name table && " + query + ".next();\n    }")
		if got := javaSQLFindings(t, src); len(got) == 0 {
			t.Fatal("a query built from a pattern variable that shadows a constant was not reported")
		}
	})
}

// A switch label or guard that only uses the constant declares nothing.
func TestJavaSQLConstantUsedInSwitchLabelStaysQuiet(t *testing.T) {
	for name, rule := range map[string]string{
		"constant label":                 `case table -> 1;`,
		"last of several labels":         `case "a", table -> 1;`,
		"label on its own line":          "case\n table -> 1;",
		"label returning the constant":   "case \"a\" -> {\n yield table;\n }",
		"old-style label":                `case table: yield 1;`,
		"guard argument":                 `case Name n when eq(table, n) -> 1;`,
		"last guard argument":            `case Name n when eq(n, table) -> 1;`,
		"negated guard":                  `case Name n when !(eq(table, n)) -> 1;`,
		"guard with a block lambda":      `case Name n when any(() -> { return true; }, table) -> 1;`,
		"guard calling the constant":     `case Name n when table.equals(n.id()) -> 1;`,
		"guard on a record pattern":      `case Pair(Name a, int b) when eq(a, table) -> 1;`,
		"constant returned by a lambda":  "case Name n -> f(x ->\n table);",
		"escaped backslash in a literal": `case "\\u0022" -> 1;`,
	} {
		t.Run(name, func(t *testing.T) {
			src := javaRepoWithTable("    int kind(Object o) {\n        return switch (o) {\n            " + rule +
				"\n            default -> 0;\n        };\n    }\n\n    ResultSet all(Statement stmt) throws Exception {\n" +
				"        return stmt.executeQuery(\"SELECT name FROM \" + table);\n    }")
			if got := javaSQLFindings(t, src); len(got) != 0 {
				t.Fatalf("a query built only from a constant was reported: %v", got)
			}
		})
	}
}

// Text that is easy to misread as a comment or a literal must not hide a declaration after it.
func TestJavaSQLDeclarationAfterUnusualTextStaysInjection(t *testing.T) {
	// On its own line: a query line that holds an escape itself is always reported.
	const query = "\n            stmt.executeQuery(\"SELECT name FROM \" + table)"
	for name, members := range map[string]string{
		"comment closed by a unicode escape":    "    Fn all(Statement stmt) { /* rows \\u002a/ return (table, id) -> " + query + "; }",
		"comment closed by a repeated-u escape": "    Fn all(Statement stmt) { /* rows *\\uu002f return (table, id) -> " + query + "; }",
		"method after an escaped comment end":   "    /* rows \\u002a/\n    ResultSet all(Statement stmt, Name\n            table) throws Exception {\n        return " + query + ";\n    }",
		"line comment ended by an escape":       "    Fn all(Statement stmt) {\n        // rows \\u000a return (table, id) -> " + query + ";\n    }",
		"literal closed by a unicode escape":    "    Fn all(Statement stmt) { log(\"rows\\u0022); return (table, id) -> " + query + "; }",
		"name spelled with a unicode escape":    "    Fn all(Statement stmt) {\n        return (t\\u0061ble, id) -> " + query + ";\n    }",
		"line comment ended by a return":        "    Fn all(Statement stmt) { // rows\r return (table, id) -> " + query + "; }",
		"text block that ends in four quotes":   "    Fn all(Statement stmt) {\n        log(\"\"\"\n            hi\"\"\"\"); return (table, id) -> " + query + ";\n    }",
		"parameter list longer than a kilobyte": "    Fn all(Statement stmt) {\n        return (table, " + strings.Repeat("parameter, ", 200) + "id) -> " + query + ";\n    }",
		"form feed before the arrow":            "    Fn all(Statement stmt) {\n        return table\f-> " + query + ";\n    }",
		"comment inside a parameter list":       "    Fn all(Statement stmt) {\n        return/* rows */table -> " + query + ";\n    }",
	} {
		t.Run(name, func(t *testing.T) {
			if got := javaSQLFindings(t, javaRepoWithTable(members)); len(got) == 0 {
				t.Fatal("a query built from a name that shadows a constant was not reported")
			}
		})
	}
}

func TestJavaLambdaParams(t *testing.T) {
	cases := []struct {
		head string
		want []string
	}{
		{"return (table, id)", []string{"table", "id"}},
		{"return (owner, table, id) ", []string{"owner", "table", "id"}},
		{"names.forEach(table", []string{"table"}},
		{"return (Name table, int id)", []string{"table", "id"}},
		{"return (final java.util.Map<String, Integer> counts, final Name table)", []string{"counts", "table"}},
		{"return (String[] parts, int... ids)", []string{"parts", "ids"}},
		{"return (table,\n        id)", []string{"table", "id"}},
		{"rows.forEach((table, id)", []string{"table", "id"}},
		{"return ()", nil},
		{"return (", nil},
	}
	for _, tc := range cases {
		if got := javaLambdaParams(tc.head); !slices.Equal(got, tc.want) {
			t.Errorf("javaLambdaParams(%q) = %q, want %q", tc.head, got, tc.want)
		}
	}
}
