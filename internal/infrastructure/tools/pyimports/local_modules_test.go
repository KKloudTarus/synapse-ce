package pyimports

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExternalModules(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"beside the file":        {map[string]string{"a.py": "import b, c", "b.py": ""}, []string{"c"}},
		"above the file":         {map[string]string{"x/y/a.py": "import b\nfrom x.y import a", "b/__init__.py": ""}, nil},
		"src and lib":            {map[string]string{"tests/a.py": "import b, c", "src/b.py": "", "lib/c/__init__.py": ""}, nil},
		"in another directory":   {map[string]string{"x/a.py": "import b", "y/b.py": ""}, []string{"b"}},
		"itself":                 {map[string]string{"x/git.py": "import git"}, []string{"git"}},
		"itself and a namesake":  {map[string]string{"x/git.py": "import git", "git/__init__.py": ""}, nil},
		"directory of another":   {map[string]string{"x/git.py": "import git", "git/a.py": ""}, []string{"git"}},
		"its own directory":      {map[string]string{"git/a.py": "from git import Repo"}, []string{"git"}},
		"part of a directory":    {map[string]string{"a.py": "from git import b, c as d\nimport git.e.f as g", "git/b.py": "", "git/c.py": "", "git/e/f.py": ""}, nil},
		"directory in another":   {map[string]string{"a.py": "import git.b", "git/b/c.py": ""}, []string{"git"}},
		"deeper part is missing": {map[string]string{"google/cloud/x/a.py": "from google.cloud import storage"}, []string{"google"}},
		"shared package":         {map[string]string{"google/__init__.py": "__import__('pkg_resources').declare_namespace(__name__)", "a.py": "import google.cloud\nfrom google.b import c", "google/b.py": ""}, []string{"google", "pkg_resources"}},
		"package with a version": {map[string]string{"x/__init__.py": "import pkg_resources\n__version__ = pkg_resources.get_distribution('x').version", "a.py": "from x import b"}, []string{"pkg_resources"}},
		"all of its package":     {map[string]string{"x/__init__.py": "from . import *", "a.py": "from x.y import z", "x/y.py": ""}, nil},
		"all of the one above":   {map[string]string{"x/y/z.py": "from .. import *\nimport a", "x/a.py": ""}, []string{"a"}},
		"beside a stray file":    {map[string]string{"packages/svc/main.py": "from acme.clients import sync", "packages/acme/__init__.py": "", "packages/acme/src/acme/clients/github.py": "", "packages/acme/src/acme/clients/sync.py": "from github import Github"}, []string{"github"}},
		"beside another package": {map[string]string{"acme/__init__.py": "", "services/main.py": "from acme.clients import sync", "packages/acme/src/acme/clients/github.py": "", "packages/acme/src/acme/clients/sync.py": "from github import Github"}, []string{"github"}},
		"in another project":     {map[string]string{"services/main.py": "from acme.clients import sync", "packages/acme/src/acme/clients/github.py": "", "packages/acme/src/acme/clients/sync.py": "from github import Github"}, []string{"acme", "github"}},
		"extended package":       {map[string]string{"x/__init__.py": "from pkgutil import extend_path\n__path__ = extend_path(__path__, __name__)", "a.py": "from x import b", "x/b.py": ""}, []string{"pkgutil"}},
		"one part is missing":    {map[string]string{"a.py": "from git import b, Repo", "git/b.py": ""}, []string{"git"}},
		"names on more lines":    {map[string]string{"a.py": "from git import (  # why\n  b,\n  c as d,\n)\nfrom x import (y,)", "git/b.py": "", "git/c.py": "", "x/y.py": ""}, nil},
		"missing on more lines":  {map[string]string{"a.py": "from git import (\n  b,\n  Repo)", "git/b.py": ""}, []string{"git"}},
		"list without an end":    {map[string]string{"a.py": "from git import (\n  b", "git/b.py": ""}, []string{"git"}},
		"all names":              {map[string]string{"a.py": "from git import *", "git/b.py": ""}, []string{"git"}},
		"without __init__.py":    {map[string]string{"main.py": "from x.y import a", "x/y/a.py": "import b", "x/y/b.py": ""}, []string{"b"}},
		"from its parent":        {map[string]string{"main.py": "from x import y", "x/y/a.py": "import b", "x/y/b.py": ""}, []string{"b", "x"}},
		"relative to it":         {map[string]string{"x/main.py": "from .y import a", "x/y/a.py": "import b", "x/y/b.py": ""}, []string{"b"}},
		"beside its parent":      {map[string]string{"x/manage.py": "", "x/x/__init__.py": "", "x/x/c.py": "", "x/y/__init__.py": "", "x/y/a.py": "from x.c import d\nfrom x import c\nimport y"}, nil},
		"name of a library":      {map[string]string{"x/run.py": "import helpers\nimport x.errors", "x/helpers.py": ""}, []string{"x"}},
		"from a list":            {map[string]string{"main.py": "from x import (\n  y,\n  z)", "x/z.py": "", "x/y/a.py": "import b", "x/y/b.py": ""}, []string{"b", "x"}},
		"at the top":             {map[string]string{"main.py": "import x.a", "x/a.py": "import b", "x/b.py": ""}, []string{"b"}},
		"relative to its parent": {map[string]string{"x/y/a.py": "from .. import z\nimport b", "x/z.py": "", "x/b.py": ""}, []string{"b"}},
		"lazy":                   {map[string]string{"a.py": "lazy import b\nlazy from c import d\nif x: lazy import e"}, []string{"b", "c", "e"}},
		"text":                   {map[string]string{"a.py": "import b before c"}, nil},
		"spaces":                 {map[string]string{"a.py": "import b\tas c\nfrom d . e import f\nimport g . h"}, []string{"b", "d", "g"}},
		"wsgi file":              {map[string]string{"b.wsgi": "from b import app", "b/__init__.py": "", "a.py": "import c", "c.wsgi": ""}, []string{"c"}},
		"skipped test":           {map[string]string{"a.py": "import pytest\nb = pytest.importorskip('b.c')"}, []string{"b", "pytest"}},
		"in its package":         {map[string]string{"x/__init__.py": "", "x/a.py": "import b", "x/b.py": ""}, []string{"b"}},
		"relative":               {map[string]string{"x/__init__.py": "", "x/a.py": "from . import b\nfrom .c import d"}, nil},
		"dynamic":                {map[string]string{"a.py": "import importlib\nimportlib.import_module('b.c')"}, []string{"b", "importlib"}},
		"after a colon":          {map[string]string{"a.py": "try: import b\nexcept ImportError: pass"}, []string{"b"}},
		"in a string":            {map[string]string{"a.py": "x = '''\nimport b\n'''\nimport c"}, []string{"c"}},
		"one of two files":       {map[string]string{"x/a.py": "import b", "x/b.py": "", "y/a.py": "import b"}, []string{"b"}},
		"directory without code": {map[string]string{"a.py": "import b", "b/README.md": "x"}, []string{"b"}},
		"script":                 {map[string]string{"bin/run": "#!/usr/bin/env python3\nimport b, c", "bin/b.py": ""}, []string{"c"}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, content := range tc.files {
				p := filepath.Join(dir, filepath.FromSlash(file))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			graph, err := New().ScanImports(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(graph.ExternalModules, tc.want) {
				t.Errorf("external = %q, want %q", graph.ExternalModules, tc.want)
			}
		})
	}
}

func TestExternalModulesInADeepTree(t *testing.T) {
	modules := newLocalModules()
	imports := map[string]bool{}
	for i := range 50_000 {
		imports[fmt.Sprintf("a.x%d", i)] = true
	}
	modules.add("a/__init__.py", nil, false)
	modules.add(strings.Repeat("a/", 1000)+"b.py", imports, false)
	start := time.Now()
	if out, err := modules.external(t.Context()); err != nil || len(out) != 0 {
		t.Errorf("external = %v, %v", out, err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %v", d)
	}
	// Many directories share the name, and none has what is imported.
	modules = newLocalModules()
	for i := range 5_000 {
		modules.add(fmt.Sprintf("d%d/a/x.py", i), nil, false)
	}
	modules.add("main.py", imports, false)
	start = time.Now()
	if out, err := modules.external(t.Context()); err != nil || !out["a"] {
		t.Errorf("external = %v, %v", out, err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("many directories took %v", d)
	}
	// Each import goes through many directories of one name.
	modules = newLocalModules()
	imports = map[string]bool{}
	for i := range 2_000 {
		imports[strings.Repeat("a.", 500)+fmt.Sprintf("x%d", i)] = true
	}
	modules.add(strings.Repeat("a/", 1000)+"b.py", imports, false)
	start = time.Now()
	if out, err := modules.external(t.Context()); err != nil || !out["a"] {
		t.Errorf("external = %v, %v", out, err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("long imports took %v", d)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := modules.external(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want that the scan was cancelled", err)
	}
}
