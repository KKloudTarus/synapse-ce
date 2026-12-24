package sast

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// splitCallHandler is a Flask handler that takes d and a from the request. The call under test is
// appended to it and opens on line splitCallLine.
const splitCallHandler = "from flask import request\n" +
	"import os\n" +
	"import shlex\n" +
	"import subprocess\n" +
	"\n" +
	"\n" +
	"def handler():\n" +
	"    d = request.args[\"d\"]\n" +
	"    a = request.args[\"a\"]\n"

const splitCallLine = 10

// splitCallFindings analyzes one file and returns the lines of the two command call rules' findings.
func splitCallFindings(t *testing.T, name, src string) (command, option []int) {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, name, src)
	hits, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	return findingLines(hits, "generic-command-injection-sink"), findingLines(hits, "python-quoted-option-injection")
}

// checkSplitCall requires a finding of a rule exactly on the line of the call when want is set, and none
// anywhere otherwise.
func checkSplitCall(t *testing.T, rule string, got []int, want bool) {
	t.Helper()
	if want && (len(got) != 1 || got[0] != splitCallLine) {
		t.Errorf("%s reported on lines %v, want only line %d (the call)", rule, got, splitCallLine)
	}
	if !want && len(got) != 0 {
		t.Errorf("%s reported on lines %v, want none", rule, got)
	}
}

// splitCallForms writes one call in the three shapes of the issue: on one line, with the first argument
// on the opening line and each further argument on its own line, and with every argument below the
// opening line, the way Black writes a call that does not fit on one line.
func splitCallForms(call string, args []string) []struct{ name, src string } {
	return []struct{ name, src string }{
		{"one line", "    " + call + "(" + strings.Join(args, ", ") + ")\n"},
		{"first argument on the opening line", "    " + call + "(" + strings.Join(args, ",\n        ") + ")\n"},
		{"arguments below the opening line", "    " + call + "(\n        " + strings.Join(args, ",\n        ") + ",\n    )\n"},
	}
}

// TestPythonCommandCallSplitOverLines checks that a Python command call gets the same result however its
// arguments are split over lines, also when executable= and env= stand on lines of their own, and that
// a finding is reported on the line of the call.
func TestPythonCommandCallSplitOverLines(t *testing.T) {
	cases := []struct {
		name    string
		call    string
		args    []string
		command bool // generic-command-injection-sink, CWE-78
		option  bool // python-quoted-option-injection, CWE-88
	}{
		{"request value concatenated", "subprocess.run", []string{`"ls -- " + d`, `shell=True`}, true, false},
		{"request value in an f-string", "subprocess.run", []string{`f"ls -- {d}"`, `shell=True`}, true, false},
		{"request value formatted with percent", "subprocess.run", []string{`"ls -- %s" % d`, `shell=True`}, true, false},
		{"request field read in the call", "os.system", []string{`request.args["cmd"]`}, true, false},
		{"os.system concatenation", "os.system", []string{`"ls -- " + d`}, true, false},
		{"Popen", "subprocess.Popen", []string{`"ls -- " + d`, `shell=True`, `stdout=subprocess.PIPE`}, true, false},
		{"call", "subprocess.call", []string{`"ls -- " + d`, `shell=True`}, true, false},
		{"check_output", "subprocess.check_output", []string{`"ls -- " + d`, `shell=True`, `text=True`}, true, false},
		{"quoted operand", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`}, false, false},
		{"quoted operand, constant executable and env", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `executable="/bin/bash"`, `env={"LANG": "C"}`}, false, false},
		{"quoted operand, process environment", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `env=os.environ.copy()`}, false, false},
		{"quoted operand, request executable", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `executable=a`}, true, false},
		{"quoted operand, request library in env", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `env={"LD_PRELOAD": a}`}, true, false},
		{"quoted operand, executable and env after other keywords", "subprocess.Popen", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `cwd="/srv"`, `env=None`, `executable=a`}, true, false},
		{"quoted operand, unpacked keywords", "subprocess.run", []string{`"ls -- " + shlex.quote(d)`, `shell=True`, `**opts`}, true, false},
		{"quoted operand read as an option", "subprocess.run", []string{`"git fetch " + shlex.quote(d)`, `shell=True`}, false, true},
		{"quoted operand read as an option, request executable", "subprocess.run", []string{`"git fetch " + shlex.quote(d)`, `shell=True`, `executable=a`}, true, false},
		{"constant argv list", "subprocess.run", []string{`["ls", "-l", "--", "/srv"]`, `check=True`}, false, false},
		{"constant command without a shell", "subprocess.run", []string{`"ls"`, `cwd="/srv"`, `check=True`}, false, false},
		{"constant argv list with a word that ends in f", "subprocess.run", []string{`["git", "diff", "--cached"]`, `check=True`}, false, false},
		{"constant argv list with a percent sign", "subprocess.run", []string{`["git", "for-each-ref", '--format=%(refname) + ${x}']`, `check=True`}, false, false},
		{"constant argv list with literal prefixes", "subprocess.run", []string{`[r"diff", b'pdf', u"\"elf"]`, `cwd=a`}, false, false},
		{"constant argv tuple of joined literals", "subprocess.run", []string{`("git", "di" "ff")`}, false, false},
		{"argv list with a request value", "subprocess.run", []string{`["git", "diff", request.args["d"]]`}, true, false},
		{"argv list with an f-string", "subprocess.run", []string{`["git", "diff", f"{d}"]`}, true, false},
		{"argv list with a raw f-string", "subprocess.run", []string{`["git", "diff", rf'{d}']`}, true, false},
		{"argv list with a concatenated value", "subprocess.run", []string{`["git", "diff", "-O" + d]`}, true, false},
		{"constant interpreter with a request value as input", "subprocess.run", []string{`["bash", "-f"]`, `input=f"ls {d}"`}, true, false},
		{"constant argv list, request executable", "subprocess.run", []string{`["git", "diff"]`, `executable=request.args["e"]`}, true, false},
		{"constant argv list, executable from a variable", "subprocess.run", []string{`["git", "diff"]`, `executable=a`}, true, false},
		{"constant argv list, library from a variable", "subprocess.run", []string{`["git", "diff"]`, `env={"LD_PRELOAD": a}`}, true, false},
		{"constant argv list, unpacked keywords", "subprocess.run", []string{`["git", "diff"]`, `**opts`}, true, false},
		{"constant argv list, unpacked arguments", "subprocess.run", []string{`["git", "diff"]`, `*opts`}, true, false},
		{"constant argv list, constant executable and env", "subprocess.run", []string{`["git", "diff"]`, `executable="/usr/bin/git"`, `env={**os.environ, "LANG": "C"}`}, false, false},
		{"constant argv list through a shell", "subprocess.run", []string{`["git diff"]`, `shell=True`}, true, false},
		// shell=True is the rule's own evidence, so a constant command run through a shell is reported on
		// one line (TestSkipShellQuotedCommand, "constant shell true without quoting"), and so in every form.
		{"constant command through a shell", "subprocess.run", []string{`"ls -l /srv"`, `shell=True`}, true, false},
	}
	for _, tc := range cases {
		for _, form := range splitCallForms(tc.call, tc.args) {
			t.Run(tc.name+"/"+form.name, func(t *testing.T) {
				command, option := splitCallFindings(t, "app.py", splitCallHandler+form.src)
				checkSplitCall(t, "generic-command-injection-sink", command, tc.command)
				checkSplitCall(t, "python-quoted-option-injection", option, tc.option)
			})
		}
	}
}

// TestPythonCommandCallSplitShapes covers the other ways a long call is written over lines: a keyword
// value that is itself spread over lines, literals joined across lines, an operator that starts a line,
// a comment after the opening parenthesis, and a call inside an assignment, a return or a with statement.
func TestPythonCommandCallSplitShapes(t *testing.T) {
	cases := []struct {
		name    string
		call    string // appended to the handler; the call opens on its first line
		command bool
	}{
		{"env dict spread over lines with a request value", `    subprocess.run(
        "ls -- " + shlex.quote(d),
        shell=True,
        env={
            "LD_PRELOAD": a,
        },
    )
`, true},
		{"env dict spread over lines with constants", `    subprocess.run(
        "ls -- " + shlex.quote(d),
        shell=True,
        env={
            "LANG": "C",
            "TZ": "UTC",
        },
    )
`, false},
		{"literals joined across lines then a quoted operand", `    subprocess.run(
        "ls -l "
        "-- " + shlex.quote(d),
        shell=True,
    )
`, false},
		{"literals joined across lines then a raw operand", `    subprocess.run(
        "ls -l "
        "-- " + d,
        shell=True,
    )
`, true},
		{"operator at the start of the next line", `    subprocess.run(
        "ls -- "
        + d,
        shell=True,
    )
`, true},
		{"backslash after the opening parenthesis, quoted operand", "    subprocess.run(\\\n        \"ls -- \" + shlex.quote(d),\\\n        shell=True)\n", false},
		{"backslash after the opening parenthesis, raw operand", "    subprocess.run(\\\n        \"ls -- \" + d,\\\n        shell=True)\n", true},
		{"constant call, then a request value in another call", `    subprocess.run(["git", "diff"]); os.system("ls " + d)
`, true},
		{"call built in a string for eval", `    os.system("true"); eval("os.system(" + d + ")")
`, true},
		{"value in a list next to constant words", `    subprocess.run(
        ["git", "diff", d],
    )
`, true},
		{"comment after the opening parenthesis", `    subprocess.run(  # list the directory
        "ls -- " + d,
        shell=True,
    )
`, true},
		{"hash inside a string is not a comment", `    subprocess.run(
        "echo #1 -- " + d,
        shell=True,
    )
`, true},
		{"escaped quote before a hash in a string", `    subprocess.run(
        "echo \"#1\" -- " + d,
        shell=True,
    )
`, true},
		{"call in an assignment", `    result = subprocess.run(
        "ls -- " + d,
        shell=True,
        capture_output=True,
    )
`, true},
		{"call in a return statement", `    return subprocess.check_output(
        "ls -- " + d,
        shell=True,
    ).decode()
`, true},
		{"call in a with statement", `    with subprocess.Popen(
        "ls -- " + d,
        shell=True,
    ) as proc:
        proc.wait()
`, true},
		{"open call after a closed one on the same line", `    os.system("true"); subprocess.run(
        "ls -- " + d,
        shell=True,
    )
`, true},
		{"blank and comment lines inside the call", `    subprocess.run(
        # the directory comes from the request

        "ls -- " + d,
        shell=True,
    )
`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			command, option := splitCallFindings(t, "app.py", splitCallHandler+tc.call)
			checkSplitCall(t, "generic-command-injection-sink", command, tc.command)
			checkSplitCall(t, "python-quoted-option-injection", option, false)
		})
	}
}

// TestPythonCommandCallSplitReadsOnlyTheCall checks what reading a call over its lines must leave alone:
// the statement after the call, comments, parentheses inside strings, a call named in a docstring, and
// command calls in another language.
func TestPythonCommandCallSplitReadsOnlyTheCall(t *testing.T) {
	cases := []struct {
		name, file, src string
	}{
		{"statement after a constant call", "app.py", splitCallHandler + `    subprocess.run(
        ["ls", "-l"],
        check=True,
    )
    total = "a" + d
`},
		{"statement after a call that closes on its line", "app.py", splitCallHandler + `    subprocess.run(["ls", "-l"], check=True)
    total = "a" + d
`},
		{"empty argument list", "app.py", splitCallHandler + `    subprocess.run(
    )
    total = "a" + d
`},
		{"comments inside a constant call", "app.py", splitCallHandler + `    subprocess.run(  # was "ls " + d
        ["ls", "-l"],  # 100% constant, unlike request.args
        check=True,
    )
`},
		{"comment with a parenthesis inside a quoted call", "app.py", splitCallHandler + `    subprocess.run(
        "ls -- " + shlex.quote(d),  # quoted (safe)
        shell=True,
    )
`},
		{"opening parenthesis inside a string of a nested call", "app.py", splitCallHandler + `    print(
        subprocess.run(
            ["echo", "(hi"],
            check=True,
        ),
        "a" + d,
    )
`},
		{"closing parenthesis inside a string of a quoted call", "app.py", splitCallHandler + `    subprocess.run(
        "ls -- " + shlex.quote(d),
        shell=True,
        cwd="/srv/a)b",
    )
`},
		{"call named in a docstring", "app.py", splitCallHandler + `    """Runs subprocess.run(
    with fixed arguments.
    """
    return "a" + d
`},
		{"call named in a string", "app.py", splitCallHandler + `    print("calling subprocess.run(")
    total = "a" + d
    print(total)
`},
		{"Java call split over lines", "Run.java", `class Run {
    void run(String[] argv) throws Exception {
        Runtime.getRuntime().exec(
            argv // was "ls " + dir
        );
    }
}
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			command, option := splitCallFindings(t, tc.file, tc.src)
			if len(command) != 0 || len(option) != 0 {
				t.Errorf("reported on lines %v (CWE-78) and %v (CWE-88), want none", command, option)
			}
		})
	}
}

// TestPythonCommandCallSplitUnreadableRest keeps a call whose rest cannot be read reported as before:
// when the call continues on a line too long to scan, or does not close at all, the opening line alone is
// judged, and a quoted command there is reported because its other arguments are not seen.
func TestPythonCommandCallSplitUnreadableRest(t *testing.T) {
	long := `"` + strings.Repeat("a", maxLineBytes) + `"`
	cases := []struct{ name, call string }{
		{"rest on a line too long to scan", `    subprocess.run("ls -- " + shlex.quote(d), shell=True,
        env={"BLOB": ` + long + `})
`},
		{"rest longer than a line that is scanned", `    subprocess.run("ls -- " + shlex.quote(d), shell=True,
        cwd=(
` + strings.Repeat(`        "`+strings.Repeat("a", maxLineBytes/4)+"\"\n", 5) + `        ))
`},
		{"call that never closes", `    subprocess.run("ls -- " + shlex.quote(d), shell=True,
        env={"LANG": "C"},
`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			command, _ := splitCallFindings(t, "app.py", splitCallHandler+tc.call)
			checkSplitCall(t, "generic-command-injection-sink", command, true)
		})
	}
}

// TestPythonCommandCallSplitKeepsTheDataFlowReading checks that a split call's finding reads the data flow
// of the call's arguments, as the one-line finding does. The finding's confidence comes from that reading,
// and `synapse-cli scan --min-confidence` filters on it, so a weaker reading would drop only the split form.
func TestPythonCommandCallSplitKeepsTheDataFlowReading(t *testing.T) {
	type reading struct{ flow, confidence string }
	got := map[string]reading{}
	for _, form := range splitCallForms("subprocess.run", []string{`"ls -- " + d`, `shell=True`}) {
		root := t.TempDir()
		writeFile(t, root, "app.py", splitCallHandler+form.src)
		hits, err := New().AnalyzeSource(context.Background(), root)
		if err != nil {
			t.Fatalf("analyze: %v", err)
		}
		for _, h := range hits {
			if h.RuleID == "generic-command-injection-sink" {
				got[form.name] = reading{h.DataFlowConfidence, h.Confidence}
			}
		}
	}
	one := got["one line"]
	if one.flow != "propagated" {
		t.Fatalf("one-line call: data flow %q, want propagated (d is read from the request two lines above)", one.flow)
	}
	for name, r := range got {
		if r != one {
			t.Errorf("%s: data flow %q, confidence %q; the one-line call has %q, %q", name, r.flow, r.confidence, one.flow, one.confidence)
		}
	}
	if len(got) != 3 {
		t.Errorf("findings for %d of the 3 forms: %v", len(got), got)
	}
}

// TestNotebookCommandCallSplitOverLines reads a notebook cell like a Python file: a call written over
// several lines of a code cell is reported on the cell line that opens it.
func TestNotebookCommandCallSplitOverLines(t *testing.T) {
	cell := "import subprocess\n" +
		"from flask import request\n" +
		"d = request.args[\"d\"]\n" +
		"subprocess.run(\n" +
		"    \"ls -- \" + d,\n" +
		"    shell=True,\n" +
		")\n"
	doc, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"kernelspec": map[string]any{"name": "python3", "language": "python"}},
		"cells":    []any{map[string]any{"cell_type": "code", "source": cell, "outputs": []any{}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "run.ipynb"), doc, 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	var got []string
	for _, h := range hits {
		if h.RuleID == "generic-command-injection-sink" {
			got = append(got, h.File+":"+strconv.Itoa(h.Line))
		}
	}
	if len(got) != 1 || got[0] != "run.ipynb#cell-1:4" {
		t.Fatalf("generic-command-injection-sink findings = %v, want [run.ipynb#cell-1:4]", got)
	}
}

// Scanned files are untrusted, so reading a call over its lines must not grow with the square of the file
// size: a file of calls that never close is read in linear time. Linear work on these inputs takes well
// under a second and quadratic work far longer than the limit, which is wide so that a slow machine does
// not reach it.
func TestPythonCommandCallTextStaysLinear(t *testing.T) {
	for _, line := range []string{"os.system(", "subprocess.run(  # (", `subprocess.run("ls " + d, (`} {
		t.Run(line, func(t *testing.T) {
			lines := make([]string, maxFileBytes/(len(line)+1))
			for i := range lines {
				lines[i] = line
			}
			done := make(chan int, 1)
			go func() {
				unchanged := 0
				for i := range lines {
					if pythonCommandCallText(lines, i) == line {
						unchanged++
					}
				}
				done <- unchanged
			}()
			select {
			case got := <-done:
				if got != len(lines) {
					t.Fatalf("%d of %d lines read as a joined call, want none: no call closes", len(lines)-got, len(lines))
				}
			case <-time.After(time.Minute):
				t.Fatal("reading the calls did not finish in a minute")
			}
		})
	}
}
