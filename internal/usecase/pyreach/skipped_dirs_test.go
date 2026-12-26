package pyreach_test

import (
	"context"
	"os"
	"path/filepath"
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
		tree := map[string]string{"pyproject.toml": "[project]\ndependencies = [\"requests\"]\n", "app/main.py": "import os\n"}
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
		"virtualenv":                 {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": "import os\nenv_dir = os.path.dirname(__file__)\n"}, false},
		"import in activate_this.py": {map[string]string{"env/bin/activate": "", "env/bin/activate_this.py": use}, true},
		"interpreter library":        {map[string]string{"env/lib/python3.12/os.py": "", "env/lib/python3.12/site.py": "", "env/lib/python3.12/x.py": use}, false},
		"own os.py and site.py":      {map[string]string{"rt/os.py": "", "rt/site.py": "", "rt/app/x.py": use}, true},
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
		"app/n.ipynb":             {"../node_modules/lib.so", false},
		"app/node_modules":        {outside, true},
		"app/.venv":               {outside, true},
		"env/lib64":               {"lib", true},
		"env/bin/python":          {filepath.Join(outside, "python3"), true},
		"tools/python-extensions": {outside, false},
	} {
		t.Run("link "+name, func(t *testing.T) {
			root := project(t, map[string]string{
				"tools/y.py": "import os\n", "tools/NOTES": "", "app/sub/z.py": "", "node_modules/x.py": use, "node_modules/lib.so": "", "node_modules/tool": "#!/usr/bin/python3\n", "node_modules/npm/cli.js": "#!/usr/bin/env node\n",
				"env/lib/python3.12/os.py": "", "env/lib/python3.12/site.py": "",
				"env/pyvenv.cfg": "", "env/bin/activate": "", "env/lib/python3.12/site-packages/x.py": use,
			})
			for link, target := range map[string]string{"link.py": "y.py", "dir": "../app", "venv": "../env"} {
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
