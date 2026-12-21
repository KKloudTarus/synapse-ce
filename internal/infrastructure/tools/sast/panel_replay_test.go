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
// for, the reviewer's label, the decision the engine is pinned to make, and the source. Each file holds
// exactly one candidate site, so the file is the scoring unit.
type panelReplayCase struct {
	file     string
	property string
	label    string
	want     string
	source   string
}

// panelReplayFixture is a small sanitized Python and Java panel. The label is the reviewer's frozen verdict
// and never follows the engine; want pins the engine's current decision, so a rule change that flips any case
// fails the test and names it. The negatives include safe inputs that rules have reported; each one a rule
// still reports is marked as a known false positive.
var panelReplayFixture = []panelReplayCase{
	{"python/cmd_unsafe.py", "CWE-78", sastbench.LabelPositive, sastbench.DecisionFlagged, "import os\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    os.system(\"ls \" + directory)\n"},
	{"python/cmd_safe.py", "CWE-78", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import subprocess\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    subprocess.run([\"ls\", \"--\", directory], check=True)\n"},
	// Known false positive, shlex.quote makes the only dynamic argument safe. The generic command sink skips it,
	// but the python-os-system hotspot reports every os.system call. Only when no rule does, want becomes
	// DecisionNotFlagged.
	{"python/cmd_quoted.py", "CWE-78", sastbench.LabelNegative, sastbench.DecisionFlagged, "import os\nimport shlex\nfrom flask import request\n\n\ndef listing():\n    directory = request.args.get(\"dir\")\n    os.system(\"ls \" + shlex.quote(directory))\n"},
	// Argument injection through a quoted operand. shlex.quote keeps the shell from splitting the value, but
	// git still parses a value such as `--upload-pack=...` as an option, so the quoted operand after `clone`
	// is reported as CWE-88, as is each non-constant element of shlex.join.
	{"python/argopt_unsafe.py", "CWE-88", sastbench.LabelPositive, sastbench.DecisionFlagged, "import os\nimport shlex\nfrom flask import request\n\n\ndef clone():\n    url = request.args.get(\"url\")\n    os.system(\"git clone \" + shlex.quote(url))\n"},
	{"python/argopt_join_unsafe.py", "CWE-88", sastbench.LabelPositive, sastbench.DecisionFlagged, "import shlex\nimport subprocess\nfrom flask import request\n\n\ndef clone():\n    url = request.args.get(\"url\")\n    subprocess.run(shlex.join([\"git\", \"clone\", url]), shell=True, check=True)\n"},
	// `--` ends option parsing, so the same quoted operand can only be a repository argument.
	{"python/argopt_safe.py", "CWE-88", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import shlex\nimport subprocess\nfrom flask import request\n\n\ndef clone():\n    url = request.args.get(\"url\")\n    subprocess.run(\"git clone -- \" + shlex.quote(url), shell=True, check=True)\n"},
	{"python/hash_unsafe.py", "CWE-327", sastbench.LabelPositive, sastbench.DecisionFlagged, "import hashlib\n\n\ndef fingerprint(data):\n    return hashlib.md5(data).hexdigest()\n"},
	{"python/hash_safe.py", "CWE-327", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import hashlib\n\n\ndef fingerprint(data):\n    return hashlib.sha256(data).hexdigest()\n"},
	{"python/hash_nonsecurity.py", "CWE-327", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import hashlib\n\n\ndef cache_key(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n"},
	{"python/sql_unsafe.py", "CWE-89", sastbench.LabelPositive, sastbench.DecisionFlagged, "from flask import request\n\n\ndef lookup(cursor):\n    user_id = request.args.get(\"id\")\n    cursor.execute(\"SELECT name FROM users WHERE id = \" + user_id)\n"},
	{"python/sql_safe.py", "CWE-89", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "from flask import request\n\n\ndef lookup(cursor):\n    user_id = request.args.get(\"id\")\n    cursor.execute(\"SELECT name FROM users WHERE id = %s\", (user_id,))\n"},
	{"python/ldap_unsafe.py", "CWE-90", sastbench.LabelPositive, sastbench.DecisionFlagged, "import ldap\nfrom flask import request\n\n\ndef find(conn):\n    user = request.args.get(\"user\")\n    return conn.search_s(\"dc=example,dc=org\", ldap.SCOPE_SUBTREE, \"(uid=\" + user + \")\")\n"},
	{"python/ldap_safe.py", "CWE-90", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import ldap\nfrom ldap.filter import escape_filter_chars\nfrom flask import request\n\n\ndef find(conn):\n    user = escape_filter_chars(request.args.get(\"user\"))\n    return conn.search_s(\"dc=example,dc=org\", ldap.SCOPE_SUBTREE, \"(uid=%s)\" % user)\n"},
	// No security rule that runs on Python covers CWE-117, so the engine declares this case unsupported.
	{"python/log_unsafe.py", "CWE-117", sastbench.LabelPositive, sastbench.DecisionUnsupported, "import logging\nfrom flask import request\n\n\ndef audit():\n    user = request.args.get(\"user\")\n    logging.info(\"login \" + user)\n"},

	{"java/CmdUnsafe.java", "CWE-78", sastbench.LabelPositive, sastbench.DecisionFlagged, "import javax.servlet.http.HttpServletRequest;\n\npublic class CmdUnsafe {\n    public Process run(HttpServletRequest request) throws Exception {\n        String dir = request.getParameter(\"dir\");\n        return Runtime.getRuntime().exec(\"sh -c ls \" + dir);\n    }\n}\n"},
	{"java/CmdSafe.java", "CWE-78", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "public class CmdSafe {\n    public Process run() throws Exception {\n        return new ProcessBuilder(\"ls\", \"/var/log\").start();\n    }\n}\n"},
	{"java/HashUnsafe.java", "CWE-327", sastbench.LabelPositive, sastbench.DecisionFlagged, "import java.security.MessageDigest;\n\npublic class HashUnsafe {\n    public byte[] fingerprint(byte[] data) throws Exception {\n        return MessageDigest.getInstance(\"MD5\").digest(data);\n    }\n}\n"},
	{"java/HashSafe.java", "CWE-327", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import java.security.MessageDigest;\n\npublic class HashSafe {\n    public byte[] fingerprint(byte[] data) throws Exception {\n        return MessageDigest.getInstance(\"SHA-256\").digest(data);\n    }\n}\n"},
	{"java/SqlUnsafe.java", "CWE-89", sastbench.LabelPositive, sastbench.DecisionFlagged, "import java.sql.Connection;\nimport java.sql.ResultSet;\nimport java.sql.Statement;\nimport javax.servlet.http.HttpServletRequest;\n\npublic class SqlUnsafe {\n    public ResultSet lookup(Connection conn, HttpServletRequest request) throws Exception {\n        String id = request.getParameter(\"id\");\n        Statement stmt = conn.createStatement();\n        return stmt.executeQuery(\"SELECT name FROM users WHERE id = \" + id);\n    }\n}\n"},
	{"java/SqlSafe.java", "CWE-89", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import java.sql.Connection;\nimport java.sql.PreparedStatement;\nimport java.sql.ResultSet;\nimport javax.servlet.http.HttpServletRequest;\n\npublic class SqlSafe {\n    public ResultSet lookup(Connection conn, HttpServletRequest request) throws Exception {\n        String id = request.getParameter(\"id\");\n        PreparedStatement stmt = conn.prepareStatement(\"SELECT name FROM users WHERE id = ?\");\n        stmt.setString(1, id);\n        return stmt.executeQuery();\n    }\n}\n"},
	{"java/SqlConstant.java", "CWE-89", sastbench.LabelNegative, sastbench.DecisionNotFlagged, "import java.sql.Connection;\nimport java.sql.ResultSet;\nimport java.sql.Statement;\n\npublic class SqlConstant {\n    private static final String TABLE = \"users\";\n\n    public ResultSet all(Connection conn) throws Exception {\n        Statement stmt = conn.createStatement();\n        return stmt.executeQuery(\"SELECT name FROM \" + TABLE);\n    }\n}\n"},
}

// buildPanelReplay runs the owned engine over the fixture and turns its report into one panel per language.
// A case is flagged when a security finding with its CWE lands in its file. Otherwise it is unsupported when
// no security rule that runs on an evaluated language covers its property: the coverage report lists only
// language-specific properties, and generic rules run on every language, so their CWEs are added here.
func buildPanelReplay(t *testing.T, report ports.SASTSourceReport) sastbench.PanelReplay {
	t.Helper()
	generic := map[string]bool{}
	a := New()
	for i := range a.rules {
		if r := &a.rules[i]; r.exts == nil && isSecurityRule(r) && r.cwe != "" {
			generic[r.cwe] = true
		}
	}
	evaluated := map[string]map[string]bool{}
	for _, lang := range report.Languages {
		if lang.Status != ports.SASTLanguageEvaluated {
			continue
		}
		props := map[string]bool{}
		for cwe := range generic {
			props[cwe] = true
		}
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
		case flagged[[2]string{c.file, c.property}]:
			decision = sastbench.DecisionFlagged
		case !evaluated[lang][c.property]:
			decision = sastbench.DecisionUnsupported
		}
		p.Decisions = append(p.Decisions, sastbench.PanelDecision{CaseID: c.file, Decision: decision})
	}
	replay := sastbench.PanelReplay{Schema: sastbench.PanelReplaySchemaVersion}
	for _, lang := range order {
		replay.Panels = append(replay.Panels, *panels[lang])
	}
	return replay
}

// TestPanelReplayFromEngineDecisions confirms engine behaviour on the sanitized fixture through the
// per-language replay. Every case's decision must equal its pinned want, and each panel's totals must equal
// the counts the fixture's labels and wants imply, so a rule change that flips one decision fails here and
// changing that case's want is the whole update.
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
	type want struct{ cases, pos, neg, tp, fp, fn, tn, unsupported, missing int }
	wants := map[string]*want{}
	for _, c := range panelReplayFixture {
		if got := decisions[c.file]; got != c.want {
			t.Errorf("%s (%s, labelled %s): engine decision %q, pinned %q; if a rule change intends this, update want for this case in panelReplayFixture",
				c.file, c.property, c.label, got, c.want)
		}
		lang := path.Dir(c.file)
		w := wants[lang]
		if w == nil {
			w = &want{}
			wants[lang] = w
		}
		w.cases++
		positive := c.label == sastbench.LabelPositive
		if positive {
			w.pos++
		} else {
			w.neg++
		}
		switch {
		case c.want == sastbench.DecisionUnsupported:
			w.unsupported++
		case positive && c.want == sastbench.DecisionFlagged:
			w.tp++
		case positive:
			w.fn++
		case c.want == sastbench.DecisionFlagged:
			w.fp++
		default:
			w.tn++
		}
	}

	scores, err := sastbench.ReplayPanels(replay)
	if err != nil {
		t.Fatal(err)
	}
	if len(scores) != 2 || scores[0].Language != "java" || scores[1].Language != "python" {
		t.Fatalf("panels = %+v, want java and python scored separately", scores)
	}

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
	check("java", scores[0].Totals, *wants["java"])
	check("python", scores[1].Totals, *wants["python"])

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

// TestBuildPanelReplayFindingOutranksCoverage checks the decision order on a report the engine cannot produce
// today: a finding proves its property was evaluated, so a case with a matching finding replays as flagged even
// when no rule that runs on its language lists the property.
func TestBuildPanelReplayFindingOutranksCoverage(t *testing.T) {
	report := ports.SASTSourceReport{
		Languages: []ports.SASTLanguageCoverage{{Language: "python", Status: ports.SASTLanguageEvaluated}},
		Findings:  []ports.SASTRawFinding{{File: "python/log_unsafe.py", CWE: "CWE-117", RuleQuality: "security"}},
	}
	for _, p := range buildPanelReplay(t, report).Panels {
		for _, d := range p.Decisions {
			if d.CaseID == "python/log_unsafe.py" && d.Decision != sastbench.DecisionFlagged {
				t.Fatalf("python/log_unsafe.py decision = %q, want %q: a matching finding outranks declared coverage", d.Decision, sastbench.DecisionFlagged)
			}
		}
	}
}
