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
		{"command word after negation", `os.system("! " + shlex.quote(prog))`, false},
		{"command word as an if condition", `os.system("if " + shlex.quote(prog) + "; then echo ok; fi")`, false},
		{"command word as a while condition", `os.system("while " + shlex.quote(prog) + "; do sleep 1; done")`, false},
		{"command word in a brace group", `os.system("{ " + shlex.quote(prog) + "; }")`, false},
		{"command word after a duplicated descriptor", `os.system("2>&1 " + shlex.quote(prog))`, false},
		{"tar to-command", `os.system("tar xf a.tar --to-command=" + shlex.quote(cmd))`, false},
		{"tar compress program", `os.system("tar cf a.tar --use-compress-program=" + shlex.quote(cmd) + " dir")`, false},
		{"tar -I program", `os.system("tar -I " + shlex.quote(cmd) + " -cf a.tar dir")`, false},
		{"gdb -batch -ex", `os.system("gdb -batch -ex " + shlex.quote(cmd) + " ./app")`, false},
		{"tcpdump -z postrotate command", `os.system("tcpdump -w out.pcap -G 60 -z " + shlex.quote(cmd))`, false},
		{"flock runner", `os.system("flock /tmp/lock " + shlex.quote(prog))`, false},
		{"strace runner", `os.system("strace -f " + shlex.quote(prog))`, false},
		{"systemd-run runner", `os.system("systemd-run --user " + shlex.quote(prog))`, false},
		{"unshare runner", `os.system("unshare -r " + shlex.quote(prog))`, false},
		{"firejail runner", `os.system("firejail " + shlex.quote(prog))`, false},
		{"quoted line piped into crontab", `os.system("echo " + shlex.quote(line) + " | crontab -")`, false},
		{"quoted job piped into at", `os.system("echo " + shlex.quote(job) + " | at now")`, false},
		{"quoted text piped into a shell", `os.system("echo " + shlex.quote(d) + " | sh")`, false},
		{"quoted text piped into python", `os.system("printf %s " + shlex.quote(d) + " | python3")`, false},
		{"ping count option", `os.system("ping -c 1 " + shlex.quote(host))`, true},
		{"grep pattern option", `os.system("grep -e pattern " + shlex.quote(path))`, true},
		{"head byte count", `os.system("head -c 100 " + shlex.quote(path))`, true},
		{"wc byte count", `os.system("wc -c " + shlex.quote(path))`, true},
		{"find name and type", `os.system("find " + shlex.quote(root) + " -name core -type f")`, true},
		{"quoted file piped into sort", `os.system("cat " + shlex.quote(path) + " | sort")`, true},
		{"find in the current directory", `os.system("find . -name " + shlex.quote(name))`, true},
		{"copy into the current directory", `os.system("cp " + shlex.quote(path) + " .")`, true},
		{"grep the current directory", `os.system("grep -rn foo . --include " + shlex.quote(glob))`, true},
		{"source the quoted file", `os.system(". " + shlex.quote(path))`, false},
		{"piped into env sh", `os.system("echo " + shlex.quote(d) + " | env sh")`, false},
		{"piped into sudo bash", `os.system("echo " + shlex.quote(d) + " | sudo -u root bash")`, false},
		{"piped into env python by path", `os.system("echo " + shlex.quote(d) + " | /usr/bin/env python3")`, false},
		{"written to a shell process substitution", `os.system("echo " + shlex.quote(d) + " > >(sh)")`, false},
		{"shell reads a process substitution", `os.system("sh <(echo " + shlex.quote(d) + ")")`, false},
		{"source reads a process substitution", `os.system("source <(echo " + shlex.quote(d) + ")")`, false},
		{"coproc command word", `os.system("coproc " + shlex.quote(prog))`, false},
		{"quoted ssh command in GIT_SSH_COMMAND", `os.system("GIT_SSH_COMMAND=" + shlex.quote(cmd) + " git fetch")`, false},
		{"quoted library in LD_PRELOAD", `os.system("LD_PRELOAD=" + shlex.quote(lib) + " ls")`, false},
		{"quoted pager in PAGER", `os.system("PAGER=" + shlex.quote(pager) + " man ls")`, false},
		{"rsync clustered -e", `os.system("rsync -avze " + shlex.quote(rsh) + " src dst")`, false},
		{"scp clustered -o", `os.system("scp -Co " + shlex.quote(opt) + " f host:")`, false},
		{"exported GIT_SSH_COMMAND", `os.system("export GIT_SSH_COMMAND=" + shlex.quote(cmd) + "; git fetch")`, false},
		{"exported LD_PRELOAD", `os.system("export LD_PRELOAD=" + shlex.quote(lib))`, false},
		{"readonly BASH_ENV", `os.system("readonly BASH_ENV=" + shlex.quote(path))`, false},
		{"trap handler", `os.system("trap " + shlex.quote(handler) + " EXIT; ls")`, false},
		{"declare exported PAGER", `os.system("declare -x PAGER=" + shlex.quote(pager))`, false},
		{"typeset exported PAGER", `os.system("typeset -x PAGER=" + shlex.quote(pager))`, false},
		{"local value", `os.system("local x=" + shlex.quote(v))`, false},
		{"let expression", `os.system("let " + shlex.quote(expr))`, false},
		{"bash conditional expression", `os.system("[[ " + shlex.quote(n) + " -eq 1 ]]")`, false},
		{"alias body", `os.system("alias ls=" + shlex.quote(body))`, false},
		{"mapfile callback", `os.system("mapfile -C " + shlex.quote(cb) + " -c 1 arr < list.txt")`, false},
		{"readarray callback", `os.system("readarray -C " + shlex.quote(cb) + " -c 1 arr < list.txt")`, false},
		{"enable loadable builtin", `os.system("enable -f " + shlex.quote(lib) + " mybuiltin")`, false},
		{"test bracket file check", `os.system("[ -f " + shlex.quote(path) + " ]")`, true},
		{"test file check", `os.system("test -f " + shlex.quote(path))`, true},
		{"tar checkpoint action", `os.system("tar xf a.tar --checkpoint=1 --checkpoint-action=exec=" + shlex.quote(cmd))`, false},
		{"percent format with one directive", `subprocess.call("wc -l %s" % shlex.quote(d), shell=True)`, true},
		// Every operand quoted, in the forms Python offers for building the command text.
		{"percent tuple of quoted operands", `os.system("cp -- %s %s" % (shlex.quote(a), shlex.quote(b)))`, true},
		{"percent tuple with a trailing comma", `os.system("ls -- %s" % (shlex.quote(d),))`, true},
		{"percent with a parenthesized quoted operand", `os.system("ls -- %s" % (shlex.quote(d)))`, true},
		{"adjacent literals then a quoted operand", `os.system("ls " "-l -- " + shlex.quote(d))`, true},
		{"adjacent literals with mixed quotes", `os.system("ls " '-l -- ' + shlex.quote(d))`, true},
		{"parenthesized command text", `subprocess.run(("ls -- " + shlex.quote(d)), shell=True)`, true},
		{"percent tuple mixing quoted and raw", `os.system("cp -- %s %s" % (shlex.quote(a), b))`, false},
		{"percent tuple with more operands than directives", `os.system("ls -- %s" % (shlex.quote(a), shlex.quote(b)))`, false},
		{"percent tuple with another directive", `os.system("ls -- %s %d" % (shlex.quote(a), shlex.quote(b)))`, false},
		{"adjacent literals then a raw operand", `os.system("ls " "-l -- " + d)`, false},
		{"parenthesized command text with a raw operand", `subprocess.run(("ls -- " + d), shell=True)`, false},
		// executable= and env= choose the program or load code into it, so they are judged even when
		// the command text is fully quoted.
		{"variable executable beside a quoted command", `subprocess.run("ls -- " + shlex.quote(d), shell=True, executable=a)`, false},
		{"request executable beside a quoted command", `subprocess.Popen("ls -- " + shlex.quote(d), shell=True, executable=request.args["sh"])`, false},
		{"env with a variable LD_PRELOAD", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={"LD_PRELOAD": a})`, false},
		{"env from a variable", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env=user_env)`, false},
		{"env with a quoted value", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={"LD_PRELOAD": shlex.quote(a)})`, false},
		{"env spreading a variable", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={**os.environ, **extra})`, false},
		{"executable with spaces around the equals", `subprocess.run("ls -- " + shlex.quote(d), shell=True, executable = a)`, false},
		{"call continues on the next line", `subprocess.run("ls -- " + shlex.quote(d), shell=True,`, false},
		{"call continues after a comment with a parenthesis", `subprocess.run("ls -- " + shlex.quote(d), shell=True,  # list files :)`, false},
		{"comment after the closed call", `subprocess.run("ls -- " + shlex.quote(d), shell=True)  # list files :)`, true},
		{"hash inside the command text", `os.system("ls -- '#' " + shlex.quote(d))`, false},
		{"hash inside a constant argument", `subprocess.run("ls -- " + shlex.quote(d), shell=True, executable="/opt/c#/sh")`, true},
		{"unpacked keyword variable", `subprocess.run("ls -- " + shlex.quote(d), shell=True, **opts)`, false},
		{"unpacked executable", `subprocess.run("ls -- " + shlex.quote(d), shell=True, **{"executable": a})`, false},
		{"unpacked env call", `subprocess.run("ls -- " + shlex.quote(d), shell=True, **dict(env={"LD_PRELOAD": a}))`, false},
		{"unpacked positional arguments", `subprocess.Popen("ls -- " + shlex.quote(d), *rest, shell=True)`, false},
		{"a few levels of parentheses", `os.system((("ls -- " + shlex.quote(d))))`, true},
		{"more levels of parentheses than the limit", `os.system(` + strings.Repeat("(", 1500) + `"ls -- " + shlex.quote(d)` + strings.Repeat(")", 1500) + `)`, false},
		{"long chain of literals", `os.system("ls -- " + ` + strings.Repeat(`"" + `, 600) + `shlex.quote(d))`, true},
		{"constant executable", `subprocess.run("ls -- " + shlex.quote(d), shell=True, executable="/bin/bash")`, true},
		{"constant env dict", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={"LANG": "C", "TZ": "UTC"})`, true},
		{"empty env dict", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={})`, true},
		{"env none and executable none", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env=None, executable=None)`, true},
		{"process environment", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env=os.environ.copy())`, true},
		{"process environment plus a constant", `subprocess.run("ls -- " + shlex.quote(d), shell=True, env={**os.environ, "LANG": "C"})`, true},
		{"other keywords are not judged", `subprocess.run("ls -- " + shlex.quote(d), shell=True, cwd=workdir, timeout=t)`, true},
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
		"def chosen_program():",
		`    a = request.args["a"]`,
		`    d = request.args["d"]`,
		`    subprocess.run("ls -- " + shlex.quote(d), shell=True, executable=a)`,
		`    subprocess.run("ls -- " + shlex.quote(d), shell=True, env={"LD_PRELOAD": a})`,
		`    subprocess.run("ls -- " + shlex.quote(d), shell=True, executable="/bin/bash", env={"LANG": "C"})`,
		"",
		"def other_quoted_forms():",
		`    a, b, d = request.args["a"], request.args["b"], request.args["d"]`,
		`    os.system("cp -- %s %s" % (shlex.quote(a), shlex.quote(b)))`,
		`    os.system("ls " "-l -- " + shlex.quote(d))`,
		`    subprocess.run(("ls -- " + shlex.quote(d)), shell=True)`,
		`    os.system("cp -- %s %s" % (shlex.quote(a), b))`,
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
	// Lines 24 and 25 pick the program or preload a library from the request, line 26 uses constants;
	// lines 30 to 32 quote every operand, line 33 mixes a raw value into the tuple.
	want := map[int]bool{10: true, 13: true, 16: true, 17: true, 18: true, 19: true, 24: true, 25: true, 33: true}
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
