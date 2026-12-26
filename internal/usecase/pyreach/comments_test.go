package pyreach_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pyimports"
)

// A "#" inside a string starts no comment, and a comment ends with its line. An import after either one counts.
func TestACommentHidesNoImport(t *testing.T) {
	const doc = `"""`
	for name, tc := range map[string]struct {
		code               string
		reachable, verdict bool
	}{
		"string semicolon":             {"s = \"hello; import requests as example\"\n", false, true},
		"import after semicolon":       {"s = \"hello; world\"; import requests\n", true, true},
		"continued inline import":      {"if \"x\" \\\n: import requests\n", true, true},
		"f-string semicolon":           {"s = f\"hello; import requests as example\"\n", false, true},
		"f-string text":                {"s = f\"hello: import requests as example\"\n", false, true},
		"long f-string text":           {"s = f" + doc + "\nhello: import requests as example\n" + doc + "\n", false, true},
		"formatted condition":          {"if f\"{d[\"x\"]}\": import requests\n", true, true},
		"nested format":                {"f\"{a:{w:}{{'{':1}}}\"; import requests\n", true, true},
		"nested next line":             {"f\"{a:{w:}{{'{':1}}}\"\nimport requests\n", true, true},
		"nested no colon":              {"f\"{a:{w}{{'{':1}}}\"; import requests\n", true, true},
		"encoding after code":          {"x = 1\n# coding: cp932\nimport os\n", false, true},
		"first encoding wins":          {"# coding: utf-8\n# coding: cp932\nimport os\n", false, true},
		"encoding after blank":         {"\n# coding: cp932\nimport os\n", false, false},
		"no import":                    {"import os\n", false, true},
		"commented import":             {"import os  # import requests\n# import requests\n", false, true},
		"loader in a comment":          {"import os  # uses importlib\n", false, true},
		"loader in a docstring":        {doc + "Doc.\n# uses importlib\n" + doc + "\nimport os\n", false, true},
		"string":                       {"color = '#fff'; import requests\n", true, true},
		"double quotes":                {"color = \"#fff\"; import requests\n", true, true},
		"quote in the other quote":     {"a = \"'#\"; import requests\n", true, true},
		"escaped quote":                {"a = '\\'#'; import requests\n", true, true},
		"raw string":                   {"a = r'\\'#'; import requests\n", true, true},
		"triple quotes":                {"a = " + doc + "#" + doc + "; import requests\n", true, true},
		"end of a docstring":           {doc + "\n# " + doc + "; import requests\n", true, true},
		"quote in a docstring":         {doc + "don't\n" + doc + "\ncolor = '#'; import requests\n", true, true},
		"string over two lines":        {"a = 'x\\\n#'; import requests\n", true, true},
		"after an open quote":          {"a = 'x\nb = '#'; import requests\n", true, true},
		"comment with a backslash":     {"# see C:\\\nimport requests\n", true, true},
		"code with a comment":          {"x = 1  # \\\nimport requests\n", true, true},
		"continued import":             {"import \\\n  requests\n", true, true},
		"loader after a string":        {"if line[0] != '#': exec(line)\n", false, false},
		"loader in an f-string":        {"a = f\"{d[\"#\"]} {__import__(n)}\"\n", false, false},
		"loader in long f-string":      {"a = f" + doc + "\n# {__import__(n)}\n" + doc + "\n", false, false},
		"raw f-string":                 {"a = fR\"{d[\"#\"]} {__import__(n)}\"\n", false, false},
		"import after an f-string":     {"print(f\"x\"); import requests  # noqa\n", true, true},
		"imports after an f-string":    {"print(f\"x\"); import os, requests  # noqa\n", true, true},
		"import after a long f-string": {"a = f" + doc + "\nx" + doc + "; import requests  # noqa\n", true, true},
		"word before a quote":          {"x = 1 if\"a\"else 2; import requests  # c\n", true, true},
		"loader after an f-string":     {"from importlib import import_module\nx=f\"{1}\"; g = import_module  # c\ng(n)\n", false, false},
		"backslash after an f-string":  {"x = f\"{1}\"  # see C:\\\nimport requests\n", true, true},
		"field over two lines":         {"x = f\"{\nb}#\"; import requests\n", true, true},
		"comment in a field":           {"x = f\"{  # it's\nb}#\"; import requests\n", true, true},
		"triple quotes in a field":     {"x = f\"{" + doc + "a" + doc + "}\"\nc = \"#\"; import requests\n", true, true},
		"quotes in a field":            {"x = f\"{d[\"#\"]}\" + " + doc + "\n# " + doc + "; import requests\n", true, true},
		"quote in a field of a head":   {"if f\"{'\"'}\": import requests\n", true, true},
		"nested f-strings":             {"x = f\"{f\"{\"#\"}#\"}#\"; import requests\n", true, true},
		"loader in a later field":      {"x = f\"{\nb}#{__import__(n)}\"\n", false, false},
		"quote in a specification":     {"x = f\"{a:'>10}\"; y = '#'; import requests\n", true, true},
		"hash in a specification":      {"x = f\"{a:#x}\"; import requests\n", true, true},
		"field in a specification":     {"x = f\"{a:{'#'}>{w}}#\"; import requests\n", true, true},
		"slice in a field":             {"x = f\"{a[1:'#']}\"; import requests\n", true, true},
		"doubled braces":               {"x = f\"{{'#\"; import requests\n", true, true},
		"backslash before a field":     {"x = rf\"\\{'\"#'}\"; import requests\n", true, true},
		"template string":              {"x = t\"{d[\"#\"]}\"; import requests  # c\n", true, true},
		"bytes":                        {"x = rb'\\'; import requests  # '\n", false, true},
		"loader named after f-string":  {"import os\nx = f\"{1}\"  # uses importlib\n", false, true},
		"loader in a last line":        {doc + "Doc.\n# uses importlib" + doc + "\nimport os\n", false, true},
		"byte order mark":              {"\ufeffimport requests\n", true, true},
		"carriage returns":             {"import os\rimport requests\r", true, true},
		"carriage return and newline":  {"import \\\r\n  requests\r\n", true, true},
		"Latin-1":                      {"# -*- coding: latin-1 -*-\nimport os\n", false, true},
		"cp932":                        {"# coding: cp932\na = \"\x95\x5c\" + \"#\"; import requests\n", false, false},
		"cp932 below a shebang":        {"#!/usr/bin/python3\n# vim: set fileencoding=cp932 :\nimport os\n", false, false},
		"long argument":                {"__import__('os'" + strings.Repeat(" ", 5000) + ")\n", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			root := writePy(t, map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "app/x.py": tc.code})
			if reachable, verdict := analyzeRequests(t, root); reachable != tc.reachable || verdict != tc.verdict {
				t.Fatalf("reachable = %t, verdict = %t, want %t and %t", reachable, verdict, tc.reachable, tc.verdict)
			}
		})
	}
}

// Each line of a long continuation is read once, and a cancelled scan stops inside a file.
func TestContinuedLinesAreReadOnce(t *testing.T) {
	root := writePy(t, map[string]string{"x.py": strings.Repeat("a\\\n", 300_000) + "\nimport requests\n"})
	start := time.Now()
	graph, err := pyimports.New().ScanImports(t.Context(), root)
	if err != nil || len(graph.ImportedModules) != 1 || graph.CoverageDegraded {
		t.Fatalf("graph = %+v, %v", graph, err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("the scan took %v", took)
	}
	counted := &countedContext{Context: t.Context(), after: 1000}
	if _, err := pyimports.New().ScanImports(counted, root); !errors.Is(err, context.Canceled) || counted.calls > 1010 {
		t.Fatalf("the cancelled scan returned %v after %d checks", err, counted.calls)
	}
}

// countedContext is cancelled after a number of calls to Err, so a cancellation inside a file needs no clock.
type countedContext struct {
	context.Context
	calls, after int
}

func (c *countedContext) Err() error {
	c.calls++
	if c.calls > c.after {
		return context.Canceled
	}
	return nil
}

// The argument of a loader can hold further calls. Each of them is read up to a limit.
func TestNestedLoaderCallsTakeLinearTime(t *testing.T) {
	root := writePy(t, map[string]string{"x.py": strings.Repeat("__import__(", 90_000) + "\n"})
	start := time.Now()
	graph, err := pyimports.New().ScanImports(t.Context(), root)
	if err != nil || !graph.DynamicImports {
		t.Fatalf("graph = %+v, %v", graph, err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("the scan took %v", took)
	}
}
