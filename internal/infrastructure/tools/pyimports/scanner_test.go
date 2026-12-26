package pyimports

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func has(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

func TestScanImports(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"app/__init__.py": "",
		"app/main.py": `import os, sys
import requests
import sqlalchemy.orm as orm
from flask import Flask
from . import helper          # relative → first-party, ignored
from .sub import thing        # relative → ignored
# import commented_out        # comment → ignored
`,
		"app/helper.py":   "from click import command\n",
		"venv/pyvenv.cfg": "home = /usr/bin\n",
		"venv/lib/python3.12/site-packages/evil.py": "import should_be_skipped\n", // in a skipped tree
		"node_modules/pkg.py":                       "import also_skipped\n",
		"README.md":                                 "import not_python\n", // non-.py, ignored
	})
	g, err := New().ScanImports(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, want := range []string{"requests", "sqlalchemy", "flask", "click", "os", "sys"} {
		if !has(g.ImportedModules, want) {
			t.Errorf("imported modules missing %q: %v", want, g.ImportedModules)
		}
	}
	// Relative imports, comments, skipped trees, and non-.py files contribute nothing.
	for _, bad := range []string{"helper", "sub", "commented_out", "should_be_skipped", "also_skipped", "not_python"} {
		if has(g.ImportedModules, bad) {
			t.Errorf("imported modules must not include %q: %v", bad, g.ImportedModules)
		}
	}
	if !has(g.FirstPartyModules, "app") {
		t.Errorf("first-party modules must include app: %v", g.FirstPartyModules)
	}
	if g.DynamicImports {
		t.Error("no dynamic imports in this tree")
	}
}

func TestScanSeparatesResolvedAndUnknownDynamicImports(t *testing.T) {
	for name, testCase := range map[string]struct {
		body        string
		wantModule  string
		wantUnknown bool
	}{
		"literal dunder":           {body: "mod = __import__('os')\n", wantModule: "os"},
		"literal import module":    {body: "import importlib\nm = importlib.import_module('os')\n", wantModule: "os"},
		"constant import module":   {body: "from importlib import import_module\nmodule_name = 'requests'\nm = import_module(module_name)\n", wantModule: "requests"},
		"reassigned target":        {body: "from importlib import import_module\nmodule_name = 'requests'\nif enabled:\n    module_name = 'jinja2'\nm = import_module(module_name)\n", wantUnknown: true},
		"unknown target":           {body: "from importlib import import_module\nm = import_module(module_name)\n", wantUnknown: true},
		"unknown importlib method": {body: "import importlib\nimportlib.__import__('os')\n", wantUnknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"m.py": testCase.body})
			g, err := New().ScanImports(context.Background(), dir)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if g.DynamicImports != testCase.wantUnknown {
				t.Fatalf("dynamic unknown = %t, want %t for %q", g.DynamicImports, testCase.wantUnknown, testCase.body)
			}
			if testCase.wantModule != "" && !has(g.DynamicModules, testCase.wantModule) {
				t.Fatalf("dynamic modules = %v, want %q", g.DynamicModules, testCase.wantModule)
			}
		})
	}
}

func TestScanDynamicAliasesAndNestedFormsFailClosed(t *testing.T) {
	testCases := []struct {
		name        string
		body        string
		wantModule  string
		wantUnknown bool
	}{
		{name: "assigned importlib literal", body: "import importlib\nloader = importlib.import_module\nloader('requests')\n", wantModule: "requests"},
		{name: "assigned dunder literal", body: "loader = __import__\nloader('requests')\n", wantModule: "requests"},
		{name: "from import alias constant", body: "from importlib import import_module as im\nname = 'requests'\nim(name)\n", wantModule: "requests"},
		{name: "module alias literal", body: "import importlib as il\nil.import_module('requests')\n", wantModule: "requests"},
		{name: "propagated callable alias", body: "import importlib\nloader = importlib.import_module\nother = loader\nother('requests')\n", wantModule: "requests"},
		{name: "unused dynamic module", body: "import importlib\nvalue = 'importlib'\n"},
		{name: "assigned importlib unknown", body: "import importlib\nloader = importlib.import_module\nloader(module_name)\n", wantUnknown: true},
		{name: "assigned dunder unknown", body: "loader = __import__\nloader(module_name)\n", wantUnknown: true},
		{name: "from import alias unknown", body: "from importlib import import_module as im\nim(module_name)\n", wantUnknown: true},
		{name: "nested importlib util", body: "import importlib.util\nimportlib.util.find_spec('requests')\n", wantUnknown: true},
		{name: "nested importlib machinery", body: "import importlib.machinery\nimportlib.machinery.SourceFileLoader('requests', path)\n", wantUnknown: true},
		{name: "runpy module alias", body: "import runpy as rp\nrp.run_module('requests')\n", wantUnknown: true},
		{name: "runpy callable alias", body: "from runpy import run_module as rm\nrm('requests')\n", wantUnknown: true},
		{name: "pkgutil module alias", body: "import pkgutil as pu\npu.get_loader('requests')\n", wantUnknown: true},
		{name: "pkgutil callable alias", body: "from pkgutil import get_loader as get\nget('requests')\n", wantUnknown: true},
		{name: "imp module alias", body: "import imp as legacy\nlegacy.load_module('requests', file, path, desc)\n", wantUnknown: true},
		{name: "imp callable alias", body: "from imp import load_module as load\nload('requests', file, path, desc)\n", wantUnknown: true},
		{name: "exec alias", body: "execute = exec\nexecute('import requests')\n", wantUnknown: true},
		{name: "eval from alias", body: "from builtins import eval as evaluate\nevaluate(code)\n", wantUnknown: true},
		{name: "conflicting alias assignment", body: "import importlib\nloader = importlib.import_module\nloader = custom_loader\nloader('requests')\n", wantUnknown: true},
		{name: "indirect getattr loader", body: "import importlib\nloader = getattr(importlib, 'import_module')\nloader('requests')\n", wantUnknown: true},
		{name: "wildcard dynamic import", body: "from importlib import *\nloader('requests')\n", wantUnknown: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"m.py": testCase.body})
			g, err := New().ScanImports(context.Background(), dir)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if g.DynamicImports != testCase.wantUnknown {
				t.Fatalf("dynamic unknown = %t, want %t for %q", g.DynamicImports, testCase.wantUnknown, testCase.body)
			}
			if testCase.wantModule != "" && !has(g.DynamicModules, testCase.wantModule) {
				t.Fatalf("dynamic modules = %v, want %q", g.DynamicModules, testCase.wantModule)
			}
		})
	}
}

func TestScanCompoundAndContinuation(t *testing.T) {
	// Compound (`;`) and backslash-continued imports must be FULLY counted — a missed import is the
	// dangerous direction (it can yield a false not_reachable).
	dir := writeTree(t, map[string]string{
		"m.py": "import os; import requests\n" +
			"from collections import OrderedDict; import click\n" +
			"import foo, \\\n    bar\n",
	})
	g, err := New().ScanImports(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, want := range []string{"os", "requests", "collections", "click", "foo", "bar"} {
		if !has(g.ImportedModules, want) {
			t.Errorf("compound/continuation import %q must be counted: %v", want, g.ImportedModules)
		}
	}
}

func TestScanDetectsUnknownDynamicForms(t *testing.T) {
	for name, body := range map[string]string{
		"imp load": "import imp\nimp.load_module('m', f, p, d)\n",
		"runpy":    "import runpy\nrunpy.run_module('pkg')\n",
		"exec":     "exec('import os')\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"m.py": body})
			g, err := New().ScanImports(context.Background(), dir)
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if !g.DynamicImports {
				t.Fatalf("unknown dynamic-import mechanism must be detected in %q", body)
			}
		})
	}
}

func TestScanNoPythonIsNoCoverage(t *testing.T) {
	dir := writeTree(t, map[string]string{"go.mod": "module x\n", "main.go": "package main\n"})
	_, err := New().ScanImports(context.Background(), dir)
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("a non-Python target must be no-coverage (ErrNotFound), got %v", err)
	}
}

func TestScanEmptyDirRejected(t *testing.T) {
	if _, err := New().ScanImports(context.Background(), ""); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("empty dir must be rejected, got %v", err)
	}
}

// TestScanImportsCoverageDegraded pins that a partially-observed tree sets CoverageDegraded, so the analyzer
// refuses a not-reachable verdict rather than concluding "not imported" from source it could not fully read.
func TestScanImportsCoverageDegraded(t *testing.T) {
	// A file longer than the per-file byte cap is truncated → degraded.
	t.Run("byte-truncation", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"app/big.py": "import os\n" + strings.Repeat("# padding line\n", 50),
		})
		s := &Scanner{maxFiles: 20000, maxFileLen: 16} // cap below the file size
		g, err := s.ScanImports(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if !g.CoverageDegraded {
			t.Error("a byte-truncated file must set CoverageDegraded")
		}
	})
	// Hitting the file-count cap leaves later files unscanned → degraded.
	t.Run("file-cap", func(t *testing.T) {
		dir := writeTree(t, map[string]string{
			"a.py": "import os\n", "b.py": "import sys\n", "c.py": "import json\n",
		})
		s := &Scanner{maxFiles: 1, maxFileLen: 1 << 20}
		g, err := s.ScanImports(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if !g.CoverageDegraded {
			t.Error("hitting the file-count cap must set CoverageDegraded")
		}
	})
	// A fully-observed small tree is NOT degraded.
	t.Run("clean", func(t *testing.T) {
		dir := writeTree(t, map[string]string{"app/main.py": "import requests\n"})
		g, err := New().ScanImports(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if g.CoverageDegraded {
			t.Error("a fully-scanned tree must not be degraded")
		}
	})
}

// Files without an extension are opened to look for a script, so their number is limited.
func TestScriptProbesAreBounded(t *testing.T) {
	root := writeTree(t, map[string]string{"a.py": "import os\n", "data/a": "1", "data/b": "2", "data/c": "3"})
	for limit, partial := range map[int]bool{2: true, 3: false} {
		graph, err := (&Scanner{maxFiles: limit, maxFileLen: 1 << 20}).ScanImports(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		if graph.CoverageDegraded != partial {
			t.Fatalf("limit %d: partial = %t, want %t", limit, graph.CoverageDegraded, partial)
		}
	}
}

func TestCondaMetadataDoesNotHideApplicationScripts(t *testing.T) {
	dir := writeTree(t, map[string]string{"conda-meta/history": "", "main.py": "import os\n", "app/tool": "#!/usr/bin/env python3\nimport requests\n"})
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !has(g.ImportedModules, "requests") {
		t.Fatalf("application script was not scanned: %v", g.ImportedModules)
	}
}

func TestActivationFilenameDoesNotSuppressDynamicImports(t *testing.T) {
	dir := writeTree(t, map[string]string{"tools/activate": "", "tools/activate_this.py": "import importlib\nimportlib.import_module(module_name)\n"})
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !g.DynamicImports {
		t.Fatal("dynamic import hidden by activation filename")
	}
}

func TestExtensionlessLinkToUnscannedPythonScriptDegradesCoverage(t *testing.T) {
	dir := writeTree(t, map[string]string{"main.py": "import os\n", "data/tool.txt": "#!/usr/bin/env python3\nimport requests\n"})
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../data/tool.txt", filepath.Join(dir, "bin", "tool")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !g.CoverageDegraded {
		t.Fatal("link hides a Python script")
	}
}

func TestExtensionlessLinkDoesNotFollowAnotherLink(t *testing.T) {
	dir := writeTree(t, map[string]string{"data.txt": "plain text"})
	for name, target := range map[string]string{"alias.txt": "data.txt", "tool": "alias.txt"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	tree := &tree{dir: dir, dirs: map[string]dirState{}}
	if !tree.hidesSource(filepath.Join(dir, "tool"), 1) || tree.probed != 0 {
		t.Fatal("indirect link must degrade coverage without reading the target")
	}
}

func TestActivationMarkerDoesNotHideApplicationScript(t *testing.T) {
	dir := writeTree(t, map[string]string{"app/activate": "", "app/tool": "#!/usr/bin/env python3\nimport requests\n"})
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil || !has(g.ImportedModules, "requests") {
		t.Fatalf("graph = %+v, err = %v", g, err)
	}
}

func TestOpenRegularRejectsEscapingLink(t *testing.T) {
	dir := writeTree(t, map[string]string{"main.py": "import os\n"})
	outside := writeTree(t, map[string]string{"secret.py": "import requests\n"})
	if err := os.Symlink(filepath.Join(outside, "secret.py"), filepath.Join(dir, "link.py")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	tr := &tree{dir: dir, root: root}
	if f, err := tr.openRegular(filepath.Join(dir, "link.py")); err == nil {
		f.Close()
		t.Fatal("opened file outside root")
	}
}

func TestEntryLimitMarksIncompleteCoverage(t *testing.T) {
	files := map[string]string{"a.py": "import os\n"}
	for _, name := range strings.Fields("b c d e f g h i j k") {
		files[name+".txt"] = "notes"
	}
	g, err := (&Scanner{maxFiles: 1, maxFileLen: 1024}).ScanImports(t.Context(), writeTree(t, files))
	if err != nil || !g.CoverageDegraded {
		t.Fatalf("entry limit: graph = %+v, err = %v", g, err)
	}
}

func TestVirtualenvDoesNotHideFirstPartyBinScript(t *testing.T) {
	dir := writeTree(t, map[string]string{"pyvenv.cfg": "", "bin/activate": "", "main.py": "import os\n", "bin/tool": "#!/usr/bin/env python3\nimport requests\n"})
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil || !has(g.ImportedModules, "requests") {
		t.Fatalf("graph = %+v, err = %v", g, err)
	}
}

func TestExtensionlessAliasOfScannedScriptKeepsCoverage(t *testing.T) {
	dir := writeTree(t, map[string]string{"main": "#!/usr/bin/env python3\nimport requests\n"})
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../main", filepath.Join(dir, "bin", "tool")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil || g.CoverageDegraded || !has(g.ImportedModules, "requests") {
		t.Fatalf("graph = %+v, err = %v", g, err)
	}
}

func TestVersionedPythonScriptAlias(t *testing.T) {
	dir := writeTree(t, map[string]string{"bin/pydoc3.12": "#!/usr/bin/python3\nimport pydoc\n", "main.py": "import os\n"})
	if err := os.Symlink("pydoc3.12", filepath.Join(dir, "bin", "pydoc")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	g, err := New().ScanImports(t.Context(), dir)
	if err != nil || g.CoverageDegraded || !has(g.ImportedModules, "pydoc") {
		t.Fatalf("graph = %+v, err = %v", g, err)
	}
}

func TestActivationHelpDoesNotMaskExecutableCalls(t *testing.T) {
	const help = "\"\"\"Activation instructions\nimport runpy; runpy.run_path(this_file)\n\"\"\"\n" +
		"msg = \"You must use import runpy; runpy.run_path(this_file)\" # usage\n"
	for _, tail := range []string{"", "import runpy\nrunpy.run_path(this_file)\n", "import importlib\nimportlib.import_module(plugin)\n"} {
		dir := writeTree(t, map[string]string{"bin/activate_this.py": help + tail})
		g, err := New().ScanImports(t.Context(), dir)
		if err != nil || g.DynamicImports != (tail != "") {
			t.Fatalf("tail %q: %+v, %v", tail, g, err)
		}
	}
}
