package sast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkipShellQuotedCommand(t *testing.T) {
	cases := []struct {
		name string
		line string
		skip bool
	}{
		{"concat quote", `os.system("ls " + shlex.quote(d))`, true},
		{"concat quote of request field", `os.system("ls " + shlex.quote(request.args["d"]))`, true},
		{"two quoted operands", `os.system("cp " + shlex.quote(a) + " " + shlex.quote(b))`, true},
		{"shlex join", `os.system("tar czf out.tgz " + shlex.join(files))`, true},
		{"pipes quote", `os.system("ls " + pipes.quote(d))`, true},
		{"percent format", `os.system("ls %s" % shlex.quote(d))`, true},
		{"f-string quoted placeholder", `os.system(f"ls {shlex.quote(request.args['d'])}")`, true},
		{"subprocess shell true quoted", `subprocess.run("ls " + shlex.quote(d), shell=True)`, true},
		{"literal containing operators", `os.system("a+b %d " + shlex.quote(d))`, true},
		{"quoted then unquoted", `os.system("ls " + shlex.quote(a) + " " + b)`, false},
		{"unquoted then quoted", `os.system("ls " + b + shlex.quote(a))`, false},
		{"quote wraps only part", `os.system(shlex.quote(a) + b)`, false},
		{"f-string with raw placeholder", `os.system(f"ls {shlex.quote(a)} {b}")`, false},
		{"f-string with expression around quote", `os.system(f"ls {shlex.quote(a) + b}")`, false},
		{"request marker outside quote", `os.system("ls " + shlex.quote(a) + request.args["b"])`, false},
		{"percent tuple with raw value", `os.system("ls %s %s" % (shlex.quote(a), b))`, false},
		{"unquoted concat", `os.system("ls " + d)`, false},
		{"constant shell true without quoting", `subprocess.run("ls -l", shell=True)`, false},
		{"unterminated quote call", `os.system("ls " + shlex.quote(d`, false},
		{"comment line", `# os.system("ls " + d)`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := skipShellQuotedCommand(tc.line); got != tc.skip {
				t.Fatalf("skipShellQuotedCommand(%q) = %v, want %v", tc.line, got, tc.skip)
			}
			// A skip must only ever drop a line the rule matched: a line it does not match needs no
			// skip, and the control rows must all match.
			if !tc.skip && !commentOnlyLine(tc.line) && !genericCommandInjectionRe.MatchString(tc.line) && !strings.Contains(tc.name, "unterminated") {
				t.Fatalf("control %q is not matched by the rule at all", tc.line)
			}
		})
	}
}

// TestShellQuotedCommandThroughTheAnalyzer runs the real analyzer on one Python file and checks
// which lines generic-command-injection-sink reports.
func TestShellQuotedCommandThroughTheAnalyzer(t *testing.T) {
	root := t.TempDir()
	src := strings.Join([]string{
		"import os, pipes, shlex, subprocess",
		"from flask import request",
		"",
		"def quoted():",
		`    os.system("ls " + shlex.quote(request.args["d"]))`,
		`    os.system(f"ls {shlex.quote(request.args['d'])}")`,
		`    subprocess.run("tar czf out.tgz " + shlex.join(request.args.getlist("f")), shell=True)`,
		"",
		"def mixed():",
		`    os.system("ls " + shlex.quote(request.args["a"]) + " " + request.args["b"])`,
		"",
		"def raw():",
		`    os.system("ls " + request.args["d"])`,
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]bool{}
	for _, f := range report.Findings {
		if f.RuleID == "generic-command-injection-sink" {
			got[f.Line] = true
		}
	}
	want := map[int]bool{10: true, 13: true}
	for line := range want {
		if !got[line] {
			t.Errorf("line %d: want generic-command-injection-sink, got none (findings on lines %v)", line, got)
		}
	}
	for line := range got {
		if !want[line] {
			t.Errorf("line %d: generic-command-injection-sink reported a fully quoted command", line)
		}
	}
}
