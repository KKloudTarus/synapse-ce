package pkgmentions

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestMentioned(t *testing.T) {
	for name, tc := range map[string]struct {
		file, content string
		names         []string
		want          bool
	}{
		"container command":         {"Dockerfile", `CMD ["gunicorn", "app:app"]`, []string{"gunicorn"}, true},
		"procfile":                  {"Procfile", "web: uvicorn app:app\n", []string{"uvicorn"}, true},
		"bundle exec":               {"bin/start", "#!/bin/sh\nexec bundle exec puma -C config/puma.rb\n", []string{"puma"}, true},
		"ci job":                    {".github/workflows/ci.yml", "      - run: npx eslint .\n", []string{"eslint"}, true},
		"npm script":                {"package.json", `{"scripts": {"start": "next start"}, "dependencies": {"next": "1"}}`, []string{"next"}, true},
		"npm dependency only":       {"package.json", `{"scripts": {"start": "node ."}, "dependencies": {"next": "1"}}`, []string{"next"}, false},
		"other program name":        {"package.json", `{"scripts": {"build": "ng build"}}`, []string{"@angular/cli", "ng"}, true},
		"scoped name":               {"babel.config.json", `{"presets": ["@babel/preset-env"]}`, []string{"@babel/preset-env"}, true},
		"django setting":            {"app/settings.py", "INSTALLED_APPS = [\n    'corsheaders',\n]\n", []string{"django-cors-headers", "corsheaders"}, true},
		"dotted setting":            {"app/settings.py", `MIDDLEWARE = ["whitenoise.middleware.WhiteNoiseMiddleware"]`, []string{"whitenoise"}, true},
		"python identifier":         {"app.py", "flask = 1\n", []string{"flask"}, false},
		"separators":                {"run.sh", "foo_bar serve\n", []string{"foo-bar"}, true},
		"part of a longer word":     {"run.sh", "nextcloud serve\n", []string{"next"}, false},
		"readme command":            {"README.md", "Run it:\n\n    $ gunicorn app:app\n", []string{"gunicorn"}, true},
		"readme second word":        {"README.md", "Run `bundle exec puma`.\n", []string{"puma"}, true},
		"changelog":                 {"CHANGELOG.md", "- bump gunicorn\n", []string{"gunicorn"}, false},
		"python string of lines":    {"run.py", "CMD = \"\"\"\nexec gunicorn app:app\n\"\"\"\n", []string{"gunicorn"}, true},
		"template literal":          {"run.js", "sh(`\n  next start\n`)\n", []string{"next"}, true},
		"here document":             {"run.rb", "x = <<~SH\n  puma -C x\nSH\n", []string{"puma"}, true},
		"after an apostrophe":       {"run.py", "x('it\\'s', 'exec gunicorn')\n", []string{"gunicorn"}, true},
		"single quotes in a row":    {"run.py", "x = ''\nflask = 1\n", []string{"flask"}, false},
		"setup.cfg dependency":      {"setup.cfg", "[options]\ninstall_requires =\n  gunicorn\n", []string{"gunicorn"}, false},
		"setup.cfg setting":         {"setup.cfg", "[tool:pytest]\naddopts = --cov\n", []string{"cov"}, true},
		"eight parts":               {"run.sh", "a.b.c.d.e.f.g.h.gunicorn\n", []string{"gunicorn"}, true},
		"style rule":                {"a.sass", "/* Main\n@use \"bulma/sass\"\n", []string{"bulma"}, true},
		"style rule without quotes": {"a.sass", "@import bulma/sass\n", []string{"bulma"}, true},
		"style url":                 {"a.css", "a { background: url(~left-pad/x.png) }\n", []string{"left-pad"}, true},
		"style in a component":      {"a.vue", "<style>\n@import url(left-pad/x.css);\n</style>\n", []string{"left-pad"}, true},
		"style class":               {"a.css", ".debug { color: red }\n", []string{"debug"}, false},
		"template tag":              {"a.html", "<link href=\"{% static 'bootstrap/dist/css/bootstrap.min.css' %}\">\n", []string{"bootstrap"}, true},
		"nested sample":             {"README.md", "- x\n\n  ```jsx\n  import pad from 'left-pad'\n  ```\n", []string{"left-pad"}, true},
		"builder":                   {"angular.json", `{"builder": "@angular/build:application"}`, []string{"@angular/build"}, true},
		"composer plugin":           {"composer.json", `{"require": {"a/b": "1"}, "config": {"allow-plugins": {"a/b": true}}}`, []string{"a/b"}, true},
		"next postcss config":       {"postcss.config.js", "module.exports = { plugins: { autoprefixer: {} } }\n", []string{"autoprefixer"}, true},
		"template of a unit file":   {"app.service.erb", "ExecStart=/usr/bin/env bundle exec puma\n", []string{"puma"}, true},
		"ruby symbol":               {"config/deploy.rb", "set :server, :puma\n", []string{"puma"}, true},
		"php class":                 {"config/bundles.php", "return [Nelmio\\CorsBundle\\X::class => ['all' => true]];\n", []string{"nelmio/cors-bundle"}, true},
		"continued string":          {"run.py", "x = 'cd /app && \\\ngunicorn app:app'\n", []string{"gunicorn"}, true},
		"continued with CRLF":       {"run.py", "x = 'cd /app && \\\r\ngunicorn app:app'\r\n", []string{"gunicorn"}, true},
		"python import":             {"run.py", "  from dotenv import load_dotenv\n", []string{"dotenv"}, true},
		"python code":               {"run.py", "x = dotenv\n", []string{"dotenv"}, false},
		"escaped line end":          {"run.py", "x = \"set -e\\ngunicorn app:app\"\n", []string{"gunicorn"}, true},
		"escape and name in n":      {"run.py", "x = \"a\\nnose\"\n", []string{"nose"}, true},
		"path with a backslash":     {"run.bat", "C:\\nose\n", []string{"nose"}, true},
		"glued module flag":         {"run.sh", "python -mgunicorn app:app\n", []string{"gunicorn"}, true},
		"editor settings":           {".vscode/launch.json", `{"module": "uvicorn"}`, []string{"uvicorn"}, true},
		"poe task":                  {"pyproject.toml", "[tool.poe.tasks.check-dependencies]\ncmd = \"safety check\"\n", []string{"safety"}, true},
		"build backend":             {"pyproject.toml", "[build-system]\nrequires = [\"flit\"]\nbuild-backend = \"setuptools.build_meta\"\n", []string{"setuptools"}, true},
		"build requirement":         {"pyproject.toml", "[build-system]\nrequires = [\"flit\"]\nbuild-backend = \"setuptools.build_meta\"\n", []string{"flit"}, false},
		"poetry group":              {"pyproject.toml", "[tool.poetry.group.dev.dependencies]\ngunicorn = \"*\"\n", []string{"gunicorn"}, false},
		"poetry extra":              {"pyproject.toml", "[tool.poetry.extras]\nweb = [\"gunicorn\"]\n", []string{"gunicorn"}, false},
		"pipfile":                   {"Pipfile", "[packages]\ngunicorn = \"*\"\n", []string{"gunicorn"}, false},
		"pipfile script":            {"Pipfile", "[scripts]\nweb = \"gunicorn app:app\"\n", []string{"gunicorn"}, true},
		"program called news":       {"bin/news", "#!/bin/sh\nscrapy crawl news\n", []string{"scrapy"}, true},
		"news file":                 {"NEWS", "- bump scrapy\n", []string{"scrapy"}, false},
		"ignore file":               {".gitignore", ".scrapy\n", []string{"scrapy"}, false},
		"pnpm catalog":              {"pnpm-workspace.yaml", "catalog:\n  next: 1.0.0\n", []string{"next"}, false},
		"name of ten parts":         {"babel.json", `["@babel/plugin-bugfix-v8-spread-parameters-in-optional-chaining"]`, []string{"@babel/plugin-bugfix-v8-spread-parameters-in-optional-chaining"}, true},
		"name that cannot match":    {"a.sh", "x\n", []string{strings.Repeat("a-", 20)}, true},
		"one letter":                {"run.sh", "q x\n", []string{"q"}, true},
		"poetry dependency":         {"pyproject.toml", "[tool.poetry.dependencies]\ngunicorn = \"*\"\n", []string{"gunicorn"}, false},
		"pyproject setting":         {"pyproject.toml", "[tool.poe.tasks]\nserve = \"gunicorn app:app\"\n", []string{"gunicorn"}, true},
		"requirements":              {"requirements-dev.txt", "gunicorn==20\n", []string{"gunicorn"}, false},
		"requirements directory":    {"requirements/base.txt", "gunicorn==20\n", []string{"gunicorn"}, false},
		"lock file":                 {"poetry.lock", "name = \"gunicorn\"\n", []string{"gunicorn"}, false},
		"installed copy":            {"node_modules/x/run.sh", "next start\n", []string{"next"}, false},
		"directory named like env":  {"env/start.sh", "gunicorn app:app\n", []string{"gunicorn"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{tc.file: tc.content})
			got, complete, err := New().Mentioned(context.Background(), dir, map[string][]string{"key": tc.names})
			if err != nil || !complete {
				t.Fatalf("complete = %v, err = %v", complete, err)
			}
			if got["key"] != tc.want {
				t.Errorf("mentioned = %v, want %v", got["key"], tc.want)
			}
		})
	}
}

func TestMentionedFindsSeveral(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.sh": "one two\n", "b.sh": "three\n"})
	got, complete, err := New().Mentioned(context.Background(), dir, map[string][]string{
		"1": {"one"}, "2": {"two"}, "2 again": {"other", "two"}, "3": {"three"}, "4": {"four"},
	})
	if want := map[string]bool{"1": true, "2": true, "2 again": true, "3": true}; err != nil || !complete || !maps.Equal(got, want) {
		t.Errorf("got %v, %v, %v, want %v", got, complete, err, want)
	}
}

func TestMentionedAndLinks(t *testing.T) {
	for target, want := range map[string]bool{
		"own.sh": true, "missing": true, "ignored.lock": false, ".venv/start": false, "vendor/deploy": false, "node_modules/x": false, "../outside": false, "/etc": false,
	} {
		parent := writeTree(t, map[string]string{"tree/own.sh": "x", "tree/ignored.lock": "x", "tree/.venv/start": "x", "tree/.venv/pyvenv.cfg": "", "tree/vendor/deploy/a": "x", "tree/node_modules/x/a": "x", "outside/a": "x"})
		if err := os.Symlink(target, filepath.Join(parent, "tree", "deploy")); err != nil {
			t.Skipf("symlinks are not available: %v", err)
		}
		_, complete, err := New().Mentioned(context.Background(), filepath.Join(parent, "tree"), map[string][]string{"key": {"gunicorn"}})
		if err != nil || complete != want {
			t.Errorf("link to %s: complete = %v, err = %v, want %v", target, complete, err, want)
		}
	}
}

func TestMentionedReportsWhatItDidNotRead(t *testing.T) {
	names := map[string][]string{"key": {"gunicorn"}}
	for name, tc := range map[string]struct {
		limits limits
		files  map[string]string
	}{
		"bytes":                 {limits{entries: 100, bytes: 10}, map[string]string{"a.sh": strings.Repeat("x ", 50)}},
		"entries":               {limits{entries: 2, bytes: 1 << 20}, map[string]string{"a.sh": "a", "b.sh": "b", "c.sh": "c"}},
		"UTF-16":                {New().limits, map[string]string{"run.ps1": "\xff\xfeg\x00u\x00"}},
		"UTF-16 without a mark": {New().limits, map[string]string{"run.ps1": "g\x00u\x00n\x00i\x00c\x00o\x00r\x00n\x00"}},
		"large manifest":        {New().limits, map[string]string{"package.json": strings.Repeat(" ", maxSpecialBytes+1)}},
	} {
		t.Run(name, func(t *testing.T) {
			_, complete, err := Reader{tc.limits}.Mentioned(context.Background(), writeTree(t, tc.files), names)
			if err != nil || complete {
				t.Errorf("complete = %v, err = %v, want an incomplete search", complete, err)
			}
		})
	}
}

func TestMentionedCountsRawBytesBeforeFilteringAndProbing(t *testing.T) {
	for _, tc := range []struct {
		name, file, content string
	}{
		{"manifest", "package.json", `{"dependencies":{"gunicorn":"1"}}`},
		{"binary", "tool", "\x7fELF\x02\x01\x01\x00data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := Reader{limits{entries: 100, bytes: 4}}
			_, complete, err := reader.Mentioned(context.Background(), writeTree(t, map[string]string{tc.file: tc.content}), map[string][]string{"key": {"gunicorn"}})
			if err != nil || complete {
				t.Fatalf("complete = %v, err = %v, want incomplete", complete, err)
			}
		})
	}
}

func TestMentionedSharesRawByteBudgetAcrossFiles(t *testing.T) {
	files := map[string]string{"package.json": `{"dependencies":{}}`, "run.sh": "echo ok"}
	total := int64(len(files["package.json"]) + len(files["run.sh"]))
	for _, tc := range []struct {
		name     string
		budget   int64
		complete bool
	}{
		{"exact limit", total, true},
		{"one byte short", total - 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := Reader{limits{entries: 100, bytes: tc.budget}}
			_, complete, err := reader.Mentioned(context.Background(), writeTree(t, files), map[string][]string{"key": {"gunicorn"}})
			if err != nil || complete != tc.complete {
				t.Fatalf("complete = %v, err = %v, want %v", complete, err, tc.complete)
			}
		})
	}
}

func TestBudgetReaderStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	remaining := int64(8)
	reader := budgetReader{ctx: ctx, reader: strings.NewReader("data"), remaining: &remaining}
	buf := make([]byte, 1)
	if n, err := reader.Read(buf); n != 1 || err != nil {
		t.Fatalf("first read = %d, %v", n, err)
	}
	cancel()
	if n, err := reader.Read(buf); n != 0 || !errors.Is(err, context.Canceled) || remaining != 7 {
		t.Fatalf("cancelled read = %d, %v, remaining %d", n, err, remaining)
	}
}

func TestMentionedSkipsBinaries(t *testing.T) {
	dir := writeTree(t, map[string]string{"bin/tool": "\x7fELF\x02\x01\x01\x00\x00\x00\x00gunicorn\x00abc\x01\x02 gunicorn "})
	got, complete, err := New().Mentioned(context.Background(), dir, map[string][]string{"key": {"gunicorn"}})
	if err != nil || !complete || len(got) != 0 {
		t.Errorf("got %v, %v, %v", got, complete, err)
	}
}

func TestMentionedStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := New().Mentioned(ctx, writeTree(t, map[string]string{"a.sh": "a"}), map[string][]string{"key": {"x"}}); err == nil {
		t.Error("a cancelled search gave a result")
	}
}

func TestMentionedTakesLinearTime(t *testing.T) {
	names := map[string][]string{}
	for i := range 40_000 { // the versions of one package
		names[fmt.Sprint(i)] = []string{"lodash"}
	}
	names["other"] = []string{"gunicorn"}
	for name, content := range map[string]string{
		"one long word": strings.Repeat("a", 16<<20),
		"many parts":    strings.Repeat("a-", 8<<20),
		"one name":      strings.Repeat("lodash ", 2<<20),
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"run.sh": content})
			start := time.Now()
			if _, _, err := New().Mentioned(context.Background(), dir, names); err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("16 MiB took %v", d)
			}
		})
	}
}
