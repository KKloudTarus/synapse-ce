package pyreach_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pyimports"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/pyreach"
)

// The only import of a package counts wherever first-party source can be. env/, build/ and hidden directories hold
// source, and an application can live inside its own virtual environment.
func TestSkippedDirectoriesHideNoImport(t *testing.T) {
	const use = "import requests\n"
	project := func(t *testing.T, files map[string]string) string {
		t.Helper()
		tree := map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\", \"pip\"]\n", "app/main.py": "import os\n"}
		for name, body := range files {
			tree[name] = body
		}
		return writePy(t, tree)
	}
	for name, tc := range map[string]struct {
		files     map[string]string
		reachable bool
	}{
		"env package":                {map[string]string{"env/x.py": use}, true},
		"hidden tools":               {map[string]string{".tools/x.py": use}, true},
		"hidden workflow script":     {map[string]string{".github/scripts/x.py": use}, true},
		"build package":              {map[string]string{"src/build/x.py": use}, true},
		"build script":               {map[string]string{"build/release.py": use}, true},
		"build/lib":                  {map[string]string{"build/release.py": "", "build/lib/x.py": use}, true},
		"dist package":               {map[string]string{"src/dist/x.py": use}, true},
		"source beside a venv":       {map[string]string{"backend/pyvenv.cfg": "", "backend/bin/activate": "", "backend/app/x.py": use}, true},
		"source beside conda":        {map[string]string{"svc/conda-meta/history": "", "svc/app/x.py": use}, true},
		"source in env":              {map[string]string{"env/bin/activate": "", "env/x.py": use}, true},
		"source in .egg":             {map[string]string{"plugins/foo.egg/x.py": use}, true},
		"own os.py":                  {map[string]string{"compat/os.py": "", "compat/x.py": use}, true},
		"own activate_this.py":       {map[string]string{"app/activate_this.py": use}, true},
		"venv":                       {map[string]string{".venv/pyvenv.cfg": "", ".venv/lib/python3.12/site-packages/x.py": use}, false},
		"virtualenv":                 {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": activation}, false},
		"uv":                         {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": "# Permission is hereby granted.\n#\n\n" + activation}, false},
		"coding line":                {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": "# -*- coding: utf-8 -*-\n" + olderActivation}, false},
		"virtualenv 20.25":           {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": strings.Replace(olderActivation, "}))", "})", 1)}, false},
		"older virtualenv":           {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": olderActivation}, false},
		"import in activate_this.py": {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": use}, true},
		"interpreter library":        {map[string]string{"env/lib/python3.12/os.py": "", "env/lib/python3.12/site.py": "", "env/bin/python3.12": "", "env/lib/python3.12/x.py": use}, false},
		"free-threaded library":      {map[string]string{"env/bin/python3.13t": "", "env/lib/python3.13t/os.py": "", "env/lib/python3.13t/site.py": "exec(line)\n", "env/lib/python3.13t/x.py": use}, false},
		"free-threaded script":       {map[string]string{"bin/tool3.13t": "#!/usr/bin/python3\n" + use}, true},
		"CGI script":                 {map[string]string{"cgi-bin/tool.cgi": "#!/usr/bin/env python3\n" + use}, true},
		"FastCGI script":             {map[string]string{"cgi-bin/tool.fcgi": "#!/usr/bin/env python3\n" + use}, true},
		"CGI script of a shell":      {map[string]string{"cgi-bin/tool.cgi": "#!/bin/sh\n" + use}, false},
		"WSGI file":                  {map[string]string{"app.wsgi": use}, true},
		"import after if":            {map[string]string{"app/x.py": "if True: import requests\n"}, true},
		"import after try":           {map[string]string{"app/x.py": "try:import requests\nexcept ImportError: pass\n"}, true},
		"import from after else":     {map[string]string{"app/x.py": "if a: pass\nelse: from requests import get\n"}, true},
		"import in a function":       {map[string]string{"app/x.py": "def f(a: int, b={1: 2}) -> dict: import requests; return b\n"}, true},
		"import after a long head":   {map[string]string{"app/x.py": "if (a and\n    b): import requests\n"}, true},
		"import after def on lines":  {map[string]string{"app/x.py": "def f(a,\n      b): from requests import get\n"}, true},
		"semicolon in the head":      {map[string]string{"app/x.py": "for p in s.split(';'): import requests\n"}, true},
		"import in the head":         {map[string]string{"app/x.py": "if s == 'usage: import x': import requests\n"}, true},
		"from in the head":           {map[string]string{"app/x.py": "if s.startswith('mail: from '): import requests\n"}, true},
		"import after a docstring":   {map[string]string{"app/x.py": "\"\"\"It's\n\"\"\"; x = 1\nif x: import os, requests as r; y = 2\n"}, true},
		"head on a docstring's line": {map[string]string{"app/x.py": "a = \"\"\"It's\nb\"\"\" if (c) else [\"\"\"\n\"\"\", lambda: 1][1:]\nwhile a: import requests\n"}, true},
		"import after async def":     {map[string]string{"app/x.py": "async def f(): import requests\n"}, true},
		"upper-case CGI script":      {map[string]string{"cgi-bin/TOOL.CGI": "#!C:\\Python39\\Python.exe\n" + use}, true},
		"import in a string":         {map[string]string{"app/x.py": "text = 'usage: import requests'\n"}, false},
		"embedded interpreter":       {map[string]string{"rt/python.exe": "", "rt/Lib/os.py": "", "rt/Lib/site.py": "", "rt/Lib/x.py": use}, false},
		"own tree named python3.12":  {map[string]string{"lib/python3.12/os.py": "", "lib/python3.12/site.py": "", "lib/python3.12/x.py": use}, true},
		"own tree named Lib":         {map[string]string{"app/Lib/os.py": "", "app/Lib/site.py": "", "app/Lib/x.py": use}, true},
		"src/python3.12":             {map[string]string{"bin/python3.12": "", "src/python3.12/os.py": "", "src/python3.12/site.py": "", "src/python3.12/x.py": use}, true},
		"bin without interpreter":    {map[string]string{"bin/run.sh": "", "lib/python3.12/os.py": "", "lib/python3.12/site.py": "", "lib/python3.12/x.py": use}, true},
		"MSYS2 interpreter":          {map[string]string{"rt/bin/python3.12.exe": "", "rt/lib/python3.12/os.py": "", "rt/lib/python3.12/site.py": "", "rt/lib/python3.12/x.py": use}, false},
		"older Windows virtualenv":   {map[string]string{"env/Scripts/python.exe": "", "env/Lib/os.py": "", "env/Lib/site.py": "", "env/Lib/x.py": use}, false},
		"buildout 5 egg":             {map[string]string{"eggs/v5/requests-2.egg/EGG-INFO/PKG-INFO": "", "eggs/v5/requests-2.egg/x.py": use}, false},
		"buildout 5 egg with ABI":    {map[string]string{"eggs/v5/cp313/requests-2.egg/EGG-INFO/PKG-INFO": "", "eggs/v5/cp313/requests-2.egg/x.py": use}, false},
		"egg without EGG-INFO":       {map[string]string{"eggs/foo.egg/x.py": use}, true},
		"own unpacked egg":           {map[string]string{"plugins/foo.egg/EGG-INFO/PKG-INFO": "", "plugins/foo.egg/x.py": use}, true},
		"own os.py and site.py":      {map[string]string{"rt/os.py": "", "rt/site.py": "", "rt/app/x.py": use}, true},
		"script beside conda-meta":   {map[string]string{"conda-meta/history": "", "app/tool": "#!/usr/bin/python3\n" + use}, true},
		"windowed script":            {map[string]string{"app/x.pyw": use}, true},
		"script":                     {map[string]string{"bin/tool": "#!/usr/bin/env python3\n" + use}, true},
		"pypy script":                {map[string]string{"tool": "#!/usr/bin/env pypy3\n" + use}, true},
		"uv script":                  {map[string]string{"tool": "#!/usr/bin/env -S uv run --script\n" + use}, true},
		"shell script":               {map[string]string{"bin/tool": "#!/bin/sh\n" + use}, false},
		"installed script":           {map[string]string{"env/pyvenv.cfg": "", "env/bin/activate": "", "env/bin/tool": "#!/x/env/bin/python\nfrom pip._internal.cli.main import main\n"}, false},
		"conda script":               {map[string]string{"env/conda-meta/history": "", "env/bin/tool": "#!/x/env/bin/python\nfrom pip._internal.cli.main import main\n"}, false},
		"script named requests":      {map[string]string{"requests": "#!/usr/bin/python3\n" + use}, true},
		"egg":                        {map[string]string{"eggs/requests-2.egg/EGG-INFO/PKG-INFO": "", "eggs/requests-2.egg/x.py": use}, false},
		"tool directories":           {map[string]string{".tox/py/x.py": use, ".git/x.py": use, "node_modules/x.py": use, ".aws-sam/build/x.py": use}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if reachable, verdict := analyzeRequests(t, project(t, tc.files)); !verdict || reachable != tc.reachable {
				t.Fatalf("reachable = %t, verdict = %t, want %t with a verdict", reachable, verdict, tc.reachable)
			}
		})
	}

	t.Run("directories above the scan root", func(t *testing.T) {
		above := t.TempDir()
		root := filepath.Join(above, "eggs")
		tree := project(t, map[string]string{
			"foo.egg/EGG-INFO/PKG-INFO": "", "foo.egg/x.py": use, "python3.12/os.py": "", "python3.12/site.py": "",
		})
		if err := os.Rename(tree, root); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(above, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(above, "bin", "python3.12"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if reachable, verdict := analyzeRequests(t, root); !verdict || !reachable {
			t.Fatalf("egg: reachable = %t, verdict = %t, want reachable", reachable, verdict)
		}
		if err := os.Rename(filepath.Join(root, "foo.egg", "x.py"), filepath.Join(root, "python3.12", "x.py")); err != nil {
			t.Fatal(err)
		}
		if reachable, verdict := analyzeRequests(t, root); !verdict || !reachable {
			t.Fatalf("library: reachable = %t, verdict = %t, want reachable", reachable, verdict)
		}
	})

	outside := t.TempDir()
	for name, tc := range map[string]struct {
		target  string
		verdict bool
	}{
		"app/plugins":             {outside, false},
		"app/x.py":                {"../pyproject.toml", false},
		"app/dangling":            {"absent", false},
		"app/cache":               {"../node_modules", false},
		"app/cached.py":           {"../node_modules/x.py", false},
		"app/NOTES.txt":           {"../pyproject.toml", true},
		"app/inside":              {"../tools", true},
		"app/again.py":            {"../tools/y.py", true},
		"app/root":                {"..", true},
		"app/chain.py":            {"../tools/link.py", true},
		"app/no-python.py":        {"../tools/NOTES", false},
		"app/through":             {"../tools/dir/sub", false},
		"app/around":              {"../tools/dir/../x", false},
		"app/environment":         {"../tools/venv", false},
		"app/lib.so":              {"../node_modules/lib.so", true},
		"app/below":               {"../tools/venv/y.py", false},
		"app/below-tool":          {"../tools/venv/bin/activate", false},
		"app/interpreter":         {"../env/bin/python3", false},
		"app/tool":                {"../node_modules/tool", false},
		"tools/npm":               {"../node_modules/npm/cli.js", true},
		"env/lib/python3.1":       {"python3.12", true},
		"app/command":             {"../tools/tool.txt", false},
		"app/command3.12":         {"../tools/tool.txt", false},
		"app/notes3.12":           {"../tools/NOTES.txt", true},
		"app/again3.12":           {"../env/bin/pip3.12", true},
		"app/linked3.12":          {"../tools/pip3.1", true},
		"env/bin/python_help.py":  {"../../tools/NOTES.txt", false},
		"env/bin/python3.12":      {filepath.Join(outside, "python3"), true},
		"env/bin/python3.13td":    {filepath.Join(outside, "python3"), true},
		"env/bin/python3-intel64": {filepath.Join(outside, "python3"), true},
		"env/bin/python3-config":  {filepath.Join(outside, "python3"), true},
		"app/fast.pyx":            {"../tools/NOTES.txt", false},
		"app/notebook.ipynb":      {"../tools/NOTES.txt", false},
		"app/notes":               {"../tools/NOTES.txt", true},
		"app/command-chain":       {"../tools/chain.txt", false},
		"env/bin/pip":             {"pip3.12", true},
		"conda/bin/pydoc":         {"pydoc3.12", true},
		"app/n.ipynb":             {"../node_modules/lib.so", false},
		"app/node_modules":        {outside, true},
		"app/.venv":               {outside, true},
		"env/lib64":               {"lib", true},
		"env/bin/python":          {filepath.Join(outside, "python3"), true},
		"tools/python-extensions": {outside, false},
	} {
		t.Run("link "+name, func(t *testing.T) {
			root := project(t, map[string]string{
				"tools/y.py": "import os\n", "env/bin/pip3.12": "#!/x/python\n", "conda/conda-meta/history": "", "conda/bin/pydoc3.12": "#!/x/python\n",
				"tools/NOTES": "", "tools/NOTES.txt": "notes\n", "tools/tool.txt": "#!/usr/bin/python3\n" + use, "app/sub/z.py": "", "node_modules/x.py": use, "node_modules/lib.so": "", "node_modules/tool": "#!/usr/bin/python3\n", "node_modules/npm/cli.js": "#!/usr/bin/env node\n",
				"env/lib/python3.12/os.py": "", "env/lib/python3.12/site.py": "", "env/bin/python3.12.exe": "",
				"env/pyvenv.cfg": "", "env/bin/activate": "", "env/lib/python3.12/site-packages/x.py": use,
			})
			for link, target := range map[string]string{"link.py": "y.py", "dir": "../app", "venv": "../env", "chain.txt": "tool.txt", "pip3.1": "../env/bin/pip3.12"} {
				if err := os.Symlink(target, filepath.Join(root, "tools", link)); err != nil {
					t.Skip("symlinks are not available")
				}
			}
			if err := os.Symlink(filepath.Join(outside, "python3"), filepath.Join(root, "env", "bin", "python3")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, filepath.Join(root, filepath.FromSlash(name))); err != nil {
				t.Skip("symlinks are not available")
			}
			if reachable, verdict := analyzeRequests(t, root); reachable || verdict != tc.verdict {
				t.Fatalf("reachable = %t, verdict = %t, want a verdict: %t", reachable, verdict, tc.verdict)
			}
		})
	}
}

// activation is what matters of the activate_this.py that virtualenv writes.
const activation = `"""Activate virtualenv for current interpreter:

import runpy runpy.run_path(this_file)

"""

import os
import site

# runpy.run_path returns these globals.
try:
    abs_file = os.path.abspath(__file__)
except NameError as exc:
    msg = "You must use import runpy; runpy.run_path(this_file)"
    raise AssertionError(msg) from exc
`

const olderActivation = `"""Activate virtualenv for current interpreter:

Use exec(open(this_file).read(), {'__file__': this_file}).
"""
import os

try:
    abs_file = os.path.abspath(__file__)
except NameError:
    raise AssertionError("You must use exec(open(this_file).read(), {'__file__': this_file}))")
`

// An own activate_this.py can load a package by a name that the scan does not know.
func TestADynamicImportInActivateThisAllowsNoVerdict(t *testing.T) {
	for name, code := range map[string]string{
		"call":               "import importlib, os\nimportlib.import_module(os.environ[\"PLUGIN\"])\n",
		"after activation":   activation + "runpy.run_path(os.environ[\"PLUGIN\"])\n",
		"escaped string":     "print(\"\\n\", eval(expr), \"y\")\n",
		"mark in a string":   "a = '#'; exec(code)\n",
		"quote in a string":  "a = '\"'; exec(code); b = '\"'\n",
		"quote in long text": "a = \"\"\"x\"y\"\"\"; exec(code); b = \"z\"\n",
		"mark in long text":  "a = \"\"\"\n# \"\"\"; exec(code)\n",
		"formatted string":   "a = f\"{__import__(name)}\"\n",
		"imported loader":    "from app.loading import import_module\nimport_module(name)\n",
		"loader in a loop":   "for l in s.split(\"\\n\"): exec(l, {\"a\": 1})\n",
		"code after a line":  "# x\nexec(code)\n\"\"\"Doc.\"\"\"\n",
		"code after the doc": "\"\"\"Doc.\"\"\"; exec(code)\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := writePy(t, map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "tools/activate": "", "tools/activate_this.py": code})
			if reachable, verdict := analyzeRequests(t, root); reachable || verdict {
				t.Fatalf("reachable = %t, verdict = %t, want no verdict", reachable, verdict)
			}
		})
	}
}

// A notebook or a Cython module can hold the only import, so without reading it there is no verdict.
func TestUnreadPythonAllowsNoVerdict(t *testing.T) {
	for _, name := range []string{"analysis.ipynb", "app/fast.pyx"} {
		t.Run(name, func(t *testing.T) {
			root := writePy(t, map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "app/main.py": "import os\n", name: "import requests\n"})
			if reachable, verdict := analyzeRequests(t, root); reachable || verdict {
				t.Fatalf("reachable = %t, verdict = %t, want no verdict", reachable, verdict)
			}
		})
	}
}

// analyzeRequests reports whether requests is reachable in root, and whether the analysis gives a verdict.
func analyzeRequests(t *testing.T, root string) (reachable, verdict bool) {
	t.Helper()
	analyzer, err := pyreach.New(pyimports.New(), func(ctx context.Context, dir string) (map[string]bool, bool) {
		return srcimports.DirectDependencies(ctx, dir, "pypi")
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := analyzer.Analyze(t.Context(), root, []string{"requests"})
	if err != nil {
		return false, false
	}
	if len(got.Results) == 0 {
		return false, false
	}
	return got.Results[0].Reachable, true
}

func TestActivationScriptDynamicImportAllowsNoVerdict(t *testing.T) {
	root := writePy(t, map[string]string{
		"pyproject.toml":           "[project]\ndependencies = [\"requests\"]\n",
		"app/main.py":              "import os\n",
		"env/bin/activate":         "",
		"env/bin/activate_this.py": "import importlib\nimportlib.import_module(module_name)\n",
	})
	if reachable, verdict := analyzeRequests(t, root); reachable || verdict {
		t.Fatalf("reachable = %t, verdict = %t, want no verdict", reachable, verdict)
	}
}

// A loader in the head of a statement, or as a default value, is seen although an import follows on the line.
func TestALoaderBeforeAnInlineImportGivesNoVerdict(t *testing.T) {
	for _, code := range []string{
		"with importlib.import_module(n) as f: import os\n",
		"def f(c, h='x: import y', e=eval): return e(c)\n",
		"if x: import os; exec(c)\n",
	} {
		root := writePy(t, map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "app/x.py": code})
		if reachable, verdict := analyzeRequests(t, root); verdict {
			t.Errorf("%q: reachable = %t, want no verdict", code, reachable)
		}
	}
}
