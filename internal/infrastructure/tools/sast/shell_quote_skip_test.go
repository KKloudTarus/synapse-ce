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
		{"quoted operand inside double quotes", `os.system('echo "' + shlex.quote(d) + '"')`, false},
		{"quoted operand inside single quotes", `os.system("echo '" + shlex.quote(d) + "'")`, false},
		{"f-string quoted placeholder inside single quotes", `os.system(f"echo '{shlex.quote(d)}'")`, false},
		{"escaped quote in the command text", `os.system("echo \"" + shlex.quote(d) + "\"")`, false},
		{"quoted operand in command substitution", `os.system("echo $(" + shlex.quote(d) + ")")`, false},
		{"quoted operand as sh -c code", `os.system("sh -c " + shlex.quote(d))`, false},
		{"quoted operand run by ssh", `os.system("ssh host " + shlex.quote(d))`, false},
		{"quoted operand run by sudo", `os.system("sudo " + shlex.join(argv))`, false},
		{"joined argv as the whole command", `os.system(shlex.join(request.args.getlist("cmd")))`, false},
		{"quoted operand as the command word", `os.system(shlex.quote(prog) + " --help")`, false},
		{"quoted operand after a command separator", `os.system("cd /tmp && " + shlex.quote(prog))`, false},
		{"quoted value sliced", `os.system("ls " + shlex.quote(d)[1:-1])`, false},
		{"shell true variable command with quote in a comment", `subprocess.run(user_cmd, shell=True)  # see shlex.quote(x)`, false},
		{"shell true variable command with quote in another argument", `subprocess.run(cmd, shell=True, env={"A": shlex.quote(a)})`, false},
		{"option then quoted operand", `os.system("grep -r -- pattern " + shlex.quote(d))`, true},
		{"bash login shell code", `subprocess.Popen("bash -lc " + shlex.quote(request.args["c"]), shell=True)`, false},
		{"sh with combined -ec", `os.system("sh -ec " + shlex.quote(c))`, false},
		{"bash script path", `os.system("bash " + shlex.quote(script))`, false},
		{"perl -e program", `os.system("perl -e " + shlex.quote(code))`, false},
		{"node -e program in an f-string", `os.system(f"node -e {shlex.quote(code)}")`, false},
		{"ruby -e program with percent format", `os.system("ruby -e %s" % shlex.quote(code))`, false},
		{"versioned python interpreter", `os.system("/usr/bin/python3.12 " + shlex.quote(path))`, false},
		{"awk program", `os.system("awk " + shlex.quote(prog) + " data.txt")`, false},
		{"find -exec command", `os.system("find . -exec " + shlex.quote(cmd) + " {} +")`, false},
		{"rsync remote shell", `os.system("rsync -e " + shlex.quote(rsh) + " src dst")`, false},
		{"rsync --rsh value", `os.system("rsync --rsh=" + shlex.quote(rsh) + " src dst")`, false},
		{"doas runner", `os.system("doas " + shlex.quote(prog))`, false},
		{"env assignment before the quoted command word", `os.system("FOO=1 " + shlex.quote(prog))`, false},
		{"redirection before the quoted command word", `os.system(">/tmp/log " + shlex.quote(prog))`, false},
		{"bare redirection before the quoted command word", `os.system("2> /tmp/err " + shlex.quote(prog))`, false},
		{"env assignment then plain command", `os.system("LC_ALL=C ls -l " + shlex.quote(d))`, true},
		{"redirected plain command", `os.system("ls " + shlex.quote(d) + " > /tmp/out")`, true},
		{"percent format with one directive", `subprocess.call("wc -l %s" % shlex.quote(d), shell=True)`, true},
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
		"def reparsed():",
		`    os.system("sh -c " + shlex.quote(request.args["c"]))`,
		`    os.system('echo "' + shlex.quote(request.args["d"]) + '"')`,
		`    subprocess.run(request.args["cmd"], shell=True)  # shlex.quote(x) elsewhere`,
		`    subprocess.Popen("bash -lc " + shlex.quote(request.args["c"]), shell=True)`,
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
	want := map[int]bool{10: true, 13: true, 16: true, 17: true, 18: true, 19: true}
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
