package sast

import (
	"slices"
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
