package sast

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/sastbench"
)

// panelReplayCase is one labelled unit of the sanitized fixture: a file, the property (CWE) it is labelled
// for, the reviewer's label, and the source. Each file holds exactly one candidate site, so the file is the
// scoring unit.
type panelReplayCase struct {
	file     string
	property string
	label    string
	source   string
}

// panelReplayFixture is a small sanitized Python and Java panel. The negatives include three inputs a
// reviewer labels safe that rules have reported (see panelReplayToleratedNegatives): a shell string built with
// shlex.quote, an MD5 digest declared usedforsecurity=False, and a SQL string built from a compile-time
// constant. The Python LDAP case is
// a property the engine declares it does not evaluate for Python, so it replays as unsupported.
var panelReplayFixture = []panelReplayCase{
	{"python/cmd_unsafe.py", "CWE-78", sastbench.LabelPositive, "import os\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    os.system(\"ls \" + directory)\n"},
	{"python/cmd_safe.py", "CWE-78", sastbench.LabelNegative, "import subprocess\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    subprocess.run([\"ls\", \"--\", directory], check=True)\n"},
	{"python/cmd_quoted.py", "CWE-78", sastbench.LabelNegative, "import os\nimport shlex\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    os.system(\"ls \" + shlex.quote(directory))\n"},
	{"python/hash_unsafe.py", "CWE-327", sastbench.LabelPositive, "import hashlib\n\n\ndef fingerprint(data):\n    return hashlib.md5(data).hexdigest()\n"},
	{"python/hash_safe.py", "CWE-327", sastbench.LabelNegative, "import hashlib\n\n\ndef fingerprint(data):\n    return hashlib.sha256(data).hexdigest()\n"},
	{"python/hash_nonsecurity.py", "CWE-327", sastbench.LabelNegative, "import hashlib\n\n\ndef cache_key(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n"},
	{"python/sql_unsafe.py", "CWE-89", sastbench.LabelPositive, "from flask import request\n\n\ndef lookup(cursor):\n    user_id = request.args.get(\"id\")\n    cursor.execute(\"SELECT name FROM users WHERE id = \" + user_id)\n"},
	{"python/sql_safe.py", "CWE-89", sastbench.LabelNegative, "from flask import request\n\n\ndef lookup(cursor):\n    user_id = request.args.get(\"id\")\n    cursor.execute(\"SELECT name FROM users WHERE id = %s\", (user_id,))\n"},
	{"python/ldap_unsafe.py", "CWE-90", sastbench.LabelPositive, "import ldap\nfrom flask import request\n\n\ndef find(conn):\n    user = request.args.get(\"user\")\n    return conn.search_s(\"dc=example,dc=org\", ldap.SCOPE_SUBTREE, \"(uid=\" + user + \")\")\n"},

	{"java/CmdUnsafe.java", "CWE-78", sastbench.LabelPositive, "import javax.servlet.http.HttpServletRequest;\n\npublic class CmdUnsafe {\n    public Process run(HttpServletRequest request) throws Exception {\n        String dir = request.getParameter(\"dir\");\n        return Runtime.getRuntime().exec(\"sh -c ls \" + dir);\n    }\n}\n"},
	{"java/CmdSafe.java", "CWE-78", sastbench.LabelNegative, "public class CmdSafe {\n    public Process run() throws Exception {\n        return new ProcessBuilder(\"ls\", \"/var/log\").start();\n    }\n}\n"},
	{"java/HashUnsafe.java", "CWE-327", sastbench.LabelPositive, "import java.security.MessageDigest;\n\npublic class HashUnsafe {\n    public byte[] fingerprint(byte[] data) throws Exception {\n        return MessageDigest.getInstance(\"MD5\").digest(data);\n    }\n}\n"},
	{"java/HashSafe.java", "CWE-327", sastbench.LabelNegative, "import java.security.MessageDigest;\n\npublic class HashSafe {\n    public byte[] fingerprint(byte[] data) throws Exception {\n        return MessageDigest.getInstance(\"SHA-256\").digest(data);\n    }\n}\n"},
	{"java/SqlUnsafe.java", "CWE-89", sastbench.LabelPositive, "import java.sql.Connection;\nimport java.sql.ResultSet;\nimport java.sql.Statement;\nimport javax.servlet.http.HttpServletRequest;\n\npublic class SqlUnsafe {\n    public ResultSet lookup(Connection conn, HttpServletRequest request) throws Exception {\n        String id = request.getParameter(\"id\");\n        Statement stmt = conn.createStatement();\n        return stmt.executeQuery(\"SELECT name FROM users WHERE id = \" + id);\n    }\n}\n"},
	{"java/SqlSafe.java", "CWE-89", sastbench.LabelNegative, "import java.sql.Connection;\nimport java.sql.PreparedStatement;\nimport java.sql.ResultSet;\nimport javax.servlet.http.HttpServletRequest;\n\npublic class SqlSafe {\n    public ResultSet lookup(Connection conn, HttpServletRequest request) throws Exception {\n        String id = request.getParameter(\"id\");\n        PreparedStatement stmt = conn.prepareStatement(\"SELECT name FROM users WHERE id = ?\");\n        stmt.setString(1, id);\n        return stmt.executeQuery();\n    }\n}\n"},
	{"java/SqlConstant.java", "CWE-89", sastbench.LabelNegative, "import java.sql.Connection;\nimport java.sql.ResultSet;\nimport java.sql.Statement;\n\npublic class SqlConstant {\n    private static final String TABLE = \"users\";\n\n    public ResultSet all(Connection conn) throws Exception {\n        Statement stmt = conn.createStatement();\n        return stmt.executeQuery(\"SELECT name FROM \" + TABLE);\n    }\n}\n"},
}

// buildPanelReplay runs the owned engine over the fixture and turns its report into one panel per language.
// A case whose property the engine's language coverage does not list replays as unsupported, because that is
// the engine's own declaration; otherwise it is flagged when a security finding with that CWE lands in the
// case's file.
func buildPanelReplay(t *testing.T, report ports.SASTSourceReport) sastbench.PanelReplay {
	t.Helper()
	evaluated := map[string]map[string]bool{}
	for _, lang := range report.Languages {
		if lang.Status != ports.SASTLanguageEvaluated {
			continue
		}
		props := map[string]bool{}
		for _, p := range lang.Properties {
			props[p] = true
		}
		evaluated[lang.Language] = props
	}
	flagged := map[[2]string]bool{}
	for _, f := range report.Findings {
		if f.RuleQuality == "security" && f.CWE != "" {
			flagged[[2]string{filepath.ToSlash(f.File), f.CWE}] = true
		}
	}
	panels := map[string]*sastbench.Panel{}
	var order []string
	for _, c := range panelReplayFixture {
		lang := path.Dir(c.file)
		p := panels[lang]
		if p == nil {
			p = &sastbench.Panel{Language: lang, LabelSource: "hand-labelled sanitized fixture in panel_replay_test.go"}
			panels[lang] = p
			order = append(order, lang)
		}
		p.Cases = append(p.Cases, sastbench.AdjudicatedCase{ID: c.file, Property: c.property, Label: c.label})
		decision := sastbench.DecisionNotFlagged
		switch {
		case !evaluated[lang][c.property]:
			decision = sastbench.DecisionUnsupported
		case flagged[[2]string{c.file, c.property}]:
			decision = sastbench.DecisionFlagged
		}
		p.Decisions = append(p.Decisions, sastbench.PanelDecision{CaseID: c.file, Decision: decision})
	}
	replay := sastbench.PanelReplay{Schema: sastbench.PanelReplaySchemaVersion}
	for _, lang := range order {
		replay.Panels = append(replay.Panels, *panels[lang])
	}
	return replay
}

// panelReplayToleratedNegatives are the three safe inputs a reviewer labels negative that rules have reported:
// a shell string whose only dynamic part goes through shlex.quote, an MD5 digest declared
// usedforsecurity=False, and a SQL string concatenated only from a static final String constant. Rule
// precision work may stop reporting each one independently, so the test accepts either engine decision on
// these three and derives the expected FP and TN from the decision the engine actually made. Every other case
// must get its exact expected decision.
var panelReplayToleratedNegatives = map[string]bool{
	"python/cmd_quoted.py":       true,
	"python/hash_nonsecurity.py": true,
	"java/SqlConstant.java":      true,
}

// panelReplayExpectedDecision is the decision the engine must make on a case outside the tolerated set:
// labelled positives are flagged, labelled negatives are not, and the Python LDAP positive is unsupported.
func panelReplayExpectedDecision(c panelReplayCase) string {
	switch {
	case c.file == "python/ldap_unsafe.py":
		return sastbench.DecisionUnsupported
	case c.label == sastbench.LabelPositive:
		return sastbench.DecisionFlagged
	default:
		return sastbench.DecisionNotFlagged
	}
}

// TestPanelReplayFromEngineDecisions confirms engine behaviour on the sanitized fixture through the
// per-language replay. Each case's decision is checked exactly except the three tolerated negatives, and the
// per-panel totals are derived from those three decisions, so the replay arithmetic is still checked exactly
// whichever of them the engine reports.
func TestPanelReplayFromEngineDecisions(t *testing.T) {
	root := t.TempDir()
	for _, c := range panelReplayFixture {
		full := filepath.Join(root, filepath.FromSlash(c.file))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c.source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if report.Truncated {
		t.Fatal("the fixture scan was truncated; the replay would be a lower bound")
	}

	replay := buildPanelReplay(t, report)
	decisions := map[string]string{}
	for _, p := range replay.Panels {
		for _, d := range p.Decisions {
			decisions[d.CaseID] = d.Decision
		}
	}
	toleratedFP := map[string]int{}
	for _, c := range panelReplayFixture {
		got := decisions[c.file]
		if panelReplayToleratedNegatives[c.file] {
			switch got {
			case sastbench.DecisionFlagged:
				toleratedFP[path.Dir(c.file)]++
			case sastbench.DecisionNotFlagged:
			default:
				t.Errorf("%s decision = %q, want flagged or not_flagged", c.file, got)
			}
			continue
		}
		if want := panelReplayExpectedDecision(c); got != want {
			t.Errorf("%s decision = %q, want %q", c.file, got, want)
		}
	}

	scores, err := sastbench.ReplayPanels(replay)
	if err != nil {
		t.Fatal(err)
	}
	if len(scores) != 2 || scores[0].Language != "java" || scores[1].Language != "python" {
		t.Fatalf("panels = %+v, want java and python scored separately", scores)
	}

	type want struct{ cases, pos, neg, tp, fp, fn, tn, unsupported, missing int }
	check := func(lang string, got sastbench.PanelCounts, w want) {
		t.Helper()
		if got.Cases != w.cases || got.Positives != w.pos || got.Negatives != w.neg || got.TP != w.tp || got.FP != w.fp ||
			got.FN != w.fn || got.TN != w.tn || got.Unsupported != w.unsupported || got.Missing != w.missing {
			t.Errorf("%s totals = %+v, want %+v", lang, got, w)
		}
		if got.RecallDenom != w.pos || got.PrecisionDenom != w.tp+w.fp {
			t.Errorf("%s denominators recall=%d precision=%d, want %d and %d", lang, got.RecallDenom, got.PrecisionDenom, w.pos, w.tp+w.fp)
		}
	}
	// Java has one tolerated negative (the constant-built SQL string) beside three exact negatives.
	javaFP := toleratedFP["java"]
	check("java", scores[0].Totals, want{cases: 7, pos: 3, neg: 4, tp: 3, fp: javaFP, fn: 0, tn: 4 - javaFP})
	// Python has two tolerated negatives (the quoted shell string and the non-security MD5) beside three exact
	// negatives, and the LDAP positive is unsupported, so it stays in the recall denominator without becoming
	// a TP or an FN.
	pyFP := toleratedFP["python"]
	check("python", scores[1].Totals, want{cases: 9, pos: 4, neg: 5, tp: 3, fp: pyFP, fn: 0, tn: 5 - pyFP, unsupported: 1})

	if r := scores[1].Totals.Recall; r == nil || *r != 0.75 {
		t.Errorf("python recall = %v, want 0.75 (3 of 4 labelled positives)", r)
	}
	for _, p := range scores[1].Properties {
		if p.Property == "CWE-90" && (p.Unsupported != 1 || p.Precision != nil || p.Recall == nil || *p.Recall != 0) {
			t.Errorf("python CWE-90 cell = %+v, want one unsupported positive, undefined precision, recall 0", p.PanelCounts)
		}
	}

	// Reordering the engine's findings must not change the replay.
	reversed := report
	reversed.Findings = append([]ports.SASTRawFinding(nil), report.Findings...)
	for i, j := 0, len(reversed.Findings)-1; i < j; i, j = i+1, j-1 {
		reversed.Findings[i], reversed.Findings[j] = reversed.Findings[j], reversed.Findings[i]
	}
	again, err := sastbench.ReplayPanels(buildPanelReplay(t, reversed))
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(scores) || again[0].Totals.TP != scores[0].Totals.TP || again[1].Totals.FP != scores[1].Totals.FP {
		t.Fatalf("replay changed with finding order: %+v vs %+v", again, scores)
	}
}
