package sast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// javaSQLFindings scans one Java file through the real analyzer and returns the CWE-89 rule ids it reports.
func javaSQLFindings(t *testing.T, body string) []string {
	t.Helper()
	root := t.TempDir()
	src := "import java.sql.Connection;\nimport java.sql.ResultSet;\nimport java.sql.Statement;\nimport javax.servlet.http.HttpServletRequest;\n\n" + body
	if err := os.WriteFile(filepath.Join(root, "Repo.java"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range report.Findings {
		if f.CWE == "CWE-89" {
			ids = append(ids, f.RuleID)
		}
	}
	return ids
}

func TestJavaSQLBuiltFromConstantsIsNotInjection(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"static final constant", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
		{"final static order and literal tail", `public class Repo {
    final static String TABLE = "users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE + " ORDER BY name");
    }
}
`},
		{"constant built from constants", `public class Repo {
    private static final String SCHEMA = "app";
    private static final String TABLE = SCHEMA + ".users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
		{"literals only", `public class Repo {
    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name " + "FROM users");
    }
}
`},
		{"local assigned from constant", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT name FROM " + TABLE;
        return stmt.executeQuery(sql);
    }
}
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := javaSQLFindings(t, tc.body); len(got) != 0 {
				t.Fatalf("CWE-89 findings = %v, want none for a query built from compile-time constants", got)
			}
		})
	}
}

func TestJavaSQLBuiltFromInputStaysInjection(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"request parameter", `public class Repo {
    public ResultSet find(Connection conn, HttpServletRequest request) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM users WHERE id = " + id);
    }
}
`},
		{"method parameter", `public class Repo {
    public ResultSet find(Connection conn, String id) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM users WHERE id = " + id);
    }
}
`},
		{"non-final field", `public class Repo {
    private static String table = "users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + table);
    }
}
`},
		{"method call result", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE + " WHERE id = " + nextId());
    }
}
`},
		{"parameter shadows the constant", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet all(Connection conn, String TABLE) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
		{"constant initialised from a call", `public class Repo {
    private static final String TABLE = System.getenv("TABLE");

    public ResultSet all(Connection conn) throws Exception {
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT name FROM " + TABLE);
    }
}
`},
		{"local extended with input", `public class Repo {
    private static final String TABLE = "users";

    public ResultSet find(Connection conn, String id) throws Exception {
        Statement stmt = conn.createStatement();
        String sql = "SELECT name FROM " + TABLE;
        sql += " WHERE id = " + id;
        return stmt.executeQuery(sql);
    }
}
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := javaSQLFindings(t, tc.body)
			if len(got) == 0 {
				t.Fatal("no CWE-89 finding, want the concatenated query reported")
			}
			if !strings.Contains(strings.Join(got, ","), "sql") {
				t.Fatalf("CWE-89 findings = %v, want a SQL rule", got)
			}
		})
	}
}

func TestJavaConstantExpr(t *testing.T) {
	consts := map[string]bool{"TABLE": true, "SCHEMA": true}
	cases := []struct {
		expr string
		want bool
	}{
		{`"SELECT name FROM " + TABLE`, true},
		{`("SELECT " + "x") + TABLE`, true},
		{`"a\" + b" + TABLE`, true},
		{`"SELECT " + id`, false},
		{`"SELECT " + Other.TABLE`, false},
		{`"SELECT " + TABLE.trim()`, false},
		{`"SELECT " +`, false},
		{`+ "SELECT"`, false},
		{`"unterminated + TABLE`, false},
		{``, false},
	}
	for _, tc := range cases {
		if got := javaConstantExpr(tc.expr, consts); got != tc.want {
			t.Errorf("javaConstantExpr(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}
