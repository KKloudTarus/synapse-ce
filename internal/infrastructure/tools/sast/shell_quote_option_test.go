package sast

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestQuotedOptionInjection(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		// Noncompliant: the quoted value stands alone where the program still reads options.
		{"quoted operand after a subcommand", `os.system("git clone " + shlex.quote(url))`, true},
		{"shlex.join list", `os.system(shlex.join(["git", "clone", url]))`, true},
		{"shlex.join tuple with shell=True", `subprocess.run(shlex.join(("git", "clone", url)), shell=True)`, true},
		{"percent format", `subprocess.run("git clone %s" % shlex.quote(url), shell=True)`, true},
		{"f-string placeholder", `os.system(f"git clone {shlex.quote(url)}")`, true},
		{"pipes.quote", `os.system("git clone " + pipes.quote(url))`, true},
		{"first of two operands", `os.system("cp " + shlex.quote(src) + " /srv/out")`, true},
		{"operand after a redirection", `os.system("git clone >log.txt " + shlex.quote(url))`, true},

		// Compliant: option parsing is over, the value cannot start with a dash, or it is an option's value.
		{"double dash before the operand", `os.system("git clone -- " + shlex.quote(url))`, false},
		{"fixed ./ prefix", `os.system("git clone ./" + shlex.quote(url))`, false},
		{"fixed absolute prefix", `os.system("cat /srv/data/" + shlex.quote(name))`, false},
		{"value of the option before it", `os.system("tar -f " + shlex.quote(p))`, false},
		{"value attached to an option", `os.system("git clone --origin=" + shlex.quote(name))`, false},
		{"shlex.join with double dash", `os.system(shlex.join(["git", "clone", "--", url]))`, false},
		{"constant quoted literal", `os.system("git clone " + shlex.quote("https://example.com/r.git"))`, false},
		{"constant shlex.join", `os.system(shlex.join(["git", "clone", "https://example.com/r.git"]))`, false},
		{"redirection target", `os.system("echo hi > " + shlex.quote(path))`, false},
		{"quoted command word", `os.system(shlex.quote(prog) + " --version")`, false},
		{"starred element of unknown length", `os.system(shlex.join(["git", "clone", *rest]))`, false},
		{"sliced quote result", `os.system("git clone " + shlex.quote(url)[1:])`, false},
		{"comment", `# os.system("git clone " + shlex.quote(url))`, false},
		{"no quoting call", `os.system("git clone " + url)`, false},

		// Left to generic-command-injection-sink, which reports these as CWE-78.
		{"unquoted operand on the same line", `os.system("ls " + shlex.quote(d) + " " + other)`, false},
		{"interpreter runs the quoted value", `os.system("sh -c " + shlex.quote(cmd))`, false},
		{"runner runs the quoted value", `os.system("sudo " + shlex.quote(cmd))`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := quotedOptionInjection(tc.line); got != tc.want {
				t.Fatalf("quotedOptionInjection(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}

// TestQuotedOptionInjectionThroughAnalyzer runs the real analyzer on a Python file and checks which lines
// carry a CWE-88 finding, and that none of them also carries the CWE-78 command-injection finding.
func TestQuotedOptionInjectionThroughAnalyzer(t *testing.T) {
	src := "import os\nimport shlex\nimport subprocess\nfrom flask import request\n\n\ndef clone():\n" +
		"    url = request.args.get(\"url\")\n" +
		"    os.system(\"git clone \" + shlex.quote(url))\n" + // 9: reported
		"    subprocess.run(shlex.join([\"git\", \"clone\", url]), shell=True)\n" + // 10: reported
		"    os.system(\"git clone -- \" + shlex.quote(url))\n" + // 11: not reported
		"    os.system(\"tar -f \" + shlex.quote(url))\n" + // 12: not reported
		"    os.system(\"git clone ./\" + shlex.quote(url))\n" // 13: not reported
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "clone.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	cwe88 := map[int]bool{}
	cwe78 := map[int]bool{}
	for _, f := range report.Findings {
		switch f.RuleID {
		case "python-quoted-option-injection":
			if f.CWE != "CWE-88" {
				t.Fatalf("finding CWE = %q, want CWE-88", f.CWE)
			}
			cwe88[f.Line] = true
		case "generic-command-injection-sink":
			cwe78[f.Line] = true
		}
	}
	for line, want := range map[int]bool{9: true, 10: true, 11: false, 12: false, 13: false} {
		if cwe88[line] != want {
			t.Errorf("line %d: CWE-88 reported = %v, want %v (findings on lines %v)", line, cwe88[line], want, cwe88)
		}
		if cwe78[line] {
			t.Errorf("line %d: generic-command-injection-sink also reported a fully quoted command", line)
		}
	}
}

// TestShellJoinElementsJudgedByPosition checks that the command-injection skip reads a shlex.join list
// element by element: a joined command whose program is plain is skipped there and left to the
// argument-injection rule, and a joined command that starts an interpreter or a runner is still reported.
func TestShellJoinElementsJudgedByPosition(t *testing.T) {
	cases := []struct {
		line string
		skip bool
	}{
		{`subprocess.run(shlex.join(["git", "clone", url]), shell=True)`, true},
		{`subprocess.run(shlex.join(["git", "clone", "--", url]), shell=True)`, true},
		{`subprocess.run(shlex.join(["sh", "-c", cmd]), shell=True)`, false},
		{`subprocess.run(shlex.join(["sudo", prog, "--version"]), shell=True)`, false},
		{`subprocess.run(shlex.join([prog, "--version"]), shell=True)`, false},
		{`subprocess.run(shlex.join(["git", "status"]), shell=True)`, false}, // constant: the shell=True report stays
		{`subprocess.run(shlex.join(args), shell=True)`, false},
	}
	for _, tc := range cases {
		if got := skipShellQuotedCommand(tc.line); got != tc.skip {
			t.Errorf("skipShellQuotedCommand(%q) = %v, want %v", tc.line, got, tc.skip)
		}
	}
}
