package lockdeps

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDependents(t *testing.T) {
	for name, tc := range map[string]struct {
		ecosystem string
		files     map[string]string
		depended  []string // all of them
		locked    []string // some of them
	}{
		"cargo": {"cargo", map[string]string{"Cargo.toml": "[package] # x\nname = \"app\"\nversion = \"0.1.0\"\n", "Cargo.lock": `version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "unused",
 "used_twice",
]

[[package]]
name = "parent"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"
dependencies = [
 "used_twice",
 "versioned 2.0.0",
 "sourced 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)",
]

[[package]]
name = "unused"
version = "1.0.0"
source = "git+https://example.com/x#1"
`}, []string{"sourced", "used-twice", "versioned"}, []string{"app@0.1.0", "parent@1.0.0", "unused@1.0.0"}},
		"composer": {"composer", map[string]string{"composer.lock": `{"packages": [
{"name": "vendor/Parent", "version": "v1.2.0", "require": {"php": ">=8", "vendor/child": "^1", "psr/log-implementation": "1"}},
{"name": "monolog/monolog", "require": [], "provide": {"psr/log-implementation": "1.0"}},
{"name": "vendor/unused", "provide": {"other/virtual": "1"}}],
"packages-dev": [{"name": "vendor/dev", "require": {"vendor/fromdev": "*"}}]}`},
			[]string{"monolog/monolog", "php", "psr/log-implementation", "vendor/child", "vendor/fromdev"}, []string{"vendor/parent@1.2.0", "vendor/unused@"}},
		"gem": {"gem", map[string]string{"app.gemspec": "", "Gemfile.lock": `PATH
  remote: .
  specs:
    app (0.1.0)
      own-only

GIT
  remote: https://example.com/x.git
  revision: 1
  specs:
    forked (1.0)
      from-git (~> 1)

GEM
  remote: https://rubygems.org/
  specs:
    parent (1.0)
      child (>= 1, < 3)
      plain
    unused (1.0-x86_64-linux)

PLATFORMS
  ruby

DEPENDENCIES
  app!
  unused

BUNDLED WITH
   2.5.0
`}, []string{"child", "from-git", "plain"}, []string{"app@0.1.0", "forked@1.0", "parent@1.0", "unused@1.0"}},
		"gem below another path": {"gem", map[string]string{"Gemfile.lock": "PATH\n  remote: ../other\n  specs:\n    other (1)\n      child\n"}, []string{"child"}, nil},
		"poetry": {"pypi", map[string]string{"own/pyproject.toml": "", "poetry.lock": `[[package]]
name = "Flask"
version = "3.0.0"
files = [
    {file = "flask.whl", hash = "sha256:00"},
]

[package.dependencies] # dependencies
Werkzeug = ">=3"
importlib_metadata = {version = ">=3.6", markers = "python_version < \"3.10\""}
colorama = [
    {version = "*", markers = "a"},
]

[package.extras]
async = ["asgiref (>=3.2)"]

[[package]]
name = "own"
version = "1"

[package.dependencies]
own-only = "*"

[package.source]
type = "directory"
url = "own"

[metadata]
lock-version = "2.0"
`}, []string{"asgiref", "colorama", "importlib-metadata", "werkzeug"}, []string{"flask@3.0.0", "own@1"}},
		"uv": {"pypi", map[string]string{"pyproject.toml": "", "uv.lock": `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "unused" },
]

[package.metadata]
requires-dist = [{ name = "unused" }]

[[package]]
name = "requests"
version = "2"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { marker = "a", name = "urllib3" },
    { name = "certifi" },
]

[package.optional-dependencies]
socks = [
    { name = "pysocks" },
]

[[package]]
name = "unused"
version = "1"
source = { registry = "https://pypi.org/simple" }
`}, []string{"certifi", "pysocks", "urllib3"}, []string{"app@0.1.0", "requests@2", "unused@1"}},
		"pdm": {"pypi", map[string]string{"pdm.lock": `[[package]]
name = "requests"
version = "2"
dependencies = [
    "urllib3<3,>=1.21.1",
    "Charset.Normalizer[x]; python_version < \"4\"",
]
files = [
    {file = "x.whl", hash = "sha256:00"},
]

[[package]]
name = "one-line"
dependencies = ["idna>=2"]
summary = "a [b]"
`}, []string{"charset-normalizer", "idna", "urllib3"}, []string{"one-line@", "requests@2"}},
		"npm": {"npm", map[string]string{"package.json": "", "packages/own/package.json": "", "package-lock.json": `{"lockfileVersion": 3, "packages": {
"": {"dependencies": {"unused": "1"}},
"packages/own": {"dependencies": {"own-only": "1"}},
"elsewhere/pkg": {"dependencies": {"from-elsewhere": "1"}},
"node_modules/own": {"resolved": "packages/own", "link": true},
"node_modules/unused": {"version": "1"},
"node_modules/alias": {"name": "real", "version": "1"},
"node_modules/parent": {"dependencies": {"child": "1", "renamed": "npm:@scope/target@^2"}, "optionalDependencies": {"opt": "1"}, "peerDependencies": {"peer": "1"}, "devDependencies": {"dev": "1"}},
"node_modules/parent/node_modules/@scope/target": {"version": "2"}}}`},
			[]string{"@scope/target", "child", "from-elsewhere", "opt", "peer", "renamed"}, []string{"alias@1", "@scope/target@2", "own@", "parent@", "real@1", "unused@1"}},
		"yarn berry": {"npm", map[string]string{"package.json": "", "yarn.lock": `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    own-only: "npm:^1"
  languageName: unknown

"parent@npm:^1.0.0":
  version: 1.0.0
  resolution: "parent@npm:1.0.0"
  dependencies:
    child: "npm:^1.0.0"
    "@scope/child": "npm:^2"
    renamed: "npm:real@1"
  peerDependencies:
    peer: ">=1"
  bin:
    parent: ./cli.js
`}, []string{"@scope/child", "child", "peer", "real", "renamed"}, []string{"parent@1.0.0"}},
		"yarn override": {"npm", map[string]string{"yarn.lock": `__metadata:
  version: 8

"node-sass@npm:^1.0.0":
  version: 1.5.0
  resolution: "sass@npm:1.5.0"

"parent@npm:^1.0.0":
  version: 1.0.0
  resolution: "parent@npm:1.0.0"
  dependencies:
    node-sass: "npm:^1.0.0"
`}, []string{"node-sass", "sass"}, []string{"node-sass@1.5.0", "sass@1.5.0"}},
		"npm override": {"npm", map[string]string{"package-lock.json": `{"packages": {"": {},
"node_modules/node-sass": {"name": "sass", "version": "1.5.0"},
"node_modules/unused-alias": {"name": "unused", "version": "1.0.0"},
"node_modules/parent": {"version": "1.0.0", "dependencies": {"node-sass": "^1"}}}}`},
			[]string{"node-sass", "sass"}, []string{"sass@1.5.0", "unused@1.0.0"}},
		"bun override": {"npm", map[string]string{"bun.lock": `{"packages": {
"parent": ["parent@1.0.0", "", {"dependencies": {"@x/node-sass": "^1"}}],
"parent/@x/node-sass": ["sass@1.5.0", "", {}]}}`}, []string{"@x/node-sass", "sass"}, []string{"sass@1.5.0"}},
		"poetry 1.0": {"pypi", map[string]string{"poetry.lock": `[[package]]
name = "parent"
version = "1.0"

[package.dependencies]
plain = "*"

[package.dependencies.child]
version = "*"
python = "<3.8"

[[package.dependencies.several]]
version = "1"

[package.dependencies."ruamel.yaml"]
version = "*"

[package.extras]
x = ["y"]
`}, []string{"child", "plain", "ruamel-yaml", "several", "y"}, []string{"parent@1.0"}},
		"cargo same name other version": {"cargo", map[string]string{
			"Cargo.toml": "[package]\nname = \"parent\"\nversion = \"1.0.0\"\n",
			"Cargo.lock": "[[package]]\nname = \"parent\"\nversion = \"2.0.0\"\ndependencies = [\"child\"]\n",
		}, []string{"child"}, []string{"parent@2.0.0"}},
		"cargo outside the tree": {"cargo", map[string]string{
			"Cargo.toml": "[package]\nname = \"app\"\nversion = \"1.0.0\"\n[dependencies]\nname = \"parent\"\n",
			"Cargo.lock": "[[package]]\nname = \"app\"\nversion = \"1.0.0\"\ndependencies = [\"parent\"]\n\n[[package]]\nname = \"parent\"\nversion = \"1.0.0\"\ndependencies = [\"child\"]\n",
		}, []string{"child"}, []string{"parent@1.0.0"}},
		"empty submodules": {"pypi", map[string]string{
			"libs/a/not-setup.py": "", "vendor/b/setup.py": "", "libs/c/setup.py": "",
			"uv.lock": "[[package]]\nname = \"a\"\nsource = { editable = \"libs/a\" }\ndependencies = [{ name = \"from-a\" }]\n" +
				"[[package]]\nname = \"b\"\nsource = { editable = \"vendor/b\" }\ndependencies = [{ name = \"from-b\" }]\n" +
				"[[package]]\nname = \"c\"\nsource = { editable = \"libs/c\" }\ndependencies = [{ name = \"from-c\" }]\n" +
				"[[package]]\nname = \"d\"\nsource = { editable = \"/libs/c\" }\ndependencies = [{ name = \"from-d\" }]\n",
		}, []string{"from-a", "from-b", "from-d"}, nil},
		"pdm summary": {"pypi", map[string]string{"src/setup.py": "", "pdm.lock": "[[package]]\nname = \"a\"\nsummary = \"Reads path = 'src' from the settings\"\ndependencies = [\"b\"]\n" +
			"[[package]]\nname = \"c\"\npath = \"./src\"\ndependencies = [\"d\"]\n"}, []string{"b"}, nil},
		"pnpm": {"npm", map[string]string{"package.json": "", "packages/own/package.json": "", "pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      unused:
        specifier: ^1
        version: 1.0.0
  packages/own:
    dependencies:
      own-only: {specifier: ^1, version: 1.0.0}
  ../outside:
    dependencies:
      from-outside: {specifier: ^1, version: real@1.0.0}
packages:
  '@scope/parent@1.0.0':
    resolution: {integrity: x}
    peerDependencies:
      peer: ^1
  unused@1.0.0:
    resolution: {integrity: x}
snapshots:
  '@scope/parent@1.0.0(peer@1.0.0)':
    dependencies:
      child: 1.0.0
      renamed: target@2.0.0
    optionalDependencies:
      opt: 1.0.0
    transitivePeerDependencies:
      - supports-color
`}, []string{"child", "from-outside", "opt", "peer", "real", "renamed", "supports-color", "target"}, []string{"@scope/parent@1.0.0", "unused@1.0.0"}},
		"pnpm 5": {"npm", map[string]string{"pnpm-lock.yaml": `lockfileVersion: 5.4
dependencies:
  unused: 1.0.0
packages:
  /@scope/parent/1.0.0_react@17.0.0:
    dependencies: {child: 1.0.0}
  /unused/1.0.0:
    resolution: {integrity: x}
`}, []string{"child"}, []string{"@scope/parent@1.0.0", "unused@1.0.0"}},
		"bun": {"npm", map[string]string{"package.json": "", "packages/own/package.json": "", "bun.lock": `{
  "lockfileVersion": 1,
  "workspaces": { "": { "dependencies": { "unused": "1", }, }, },
  "packages": {
    "own": ["own@workspace:packages/own", { "dependencies": { "own-only": "1" } }],
    "parent": ["parent@1.0.0", "", { "dependencies": { "child": "1, ]", }, "peerDependencies": { "peer": "1" } }, "sha512-x"],
    "unused": ["unused@1.0.0", "", {}, "sha512-x"],
  }
}
`}, []string{"child", "peer"}, []string{"own@workspace:packages/own", "parent@1.0.0", "unused@1.0.0"}},
		"two files": {"npm", map[string]string{
			"a/package-lock.json":                  `{"packages": {"node_modules/a": {"dependencies": {"b": "1"}}}}`,
			"b/yarn.lock":                          "__metadata:\n  version: 8\nc@1:\n  version \"1\"\n  dependencies:\n    d \"1\"\n",
			"node_modules/x/package-lock.json":     `{"packages": {"node_modules/e": {"dependencies": {"f": "1"}}}}`,
			"a/node_modules/.package-lock.json":    `{`,
			"other/Cargo.lock":                     "[[package]]\nname = \"g\"\nsource = \"x\"\ndependencies = [\"h\"]\n",
			".idea/package-lock.json":              `{`,
			".storybook/package-lock.json":         `{"packages": {"node_modules/i": {"dependencies": {"j": "1"}}}}`,
			"docs/package-lock.json/not-a-lock.md": "",
		}, []string{"b", "d", "j"}, []string{"a@", "c@1"}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.files)
			got, err := Reader{}.Dependents(t.Context(), root, tc.ecosystem, newDependencyBudget())
			if err != nil {
				t.Fatal(err)
			}
			if !got.Complete {
				t.Error("the lock files count as unreadable")
			}
			if depended := slices.Sorted(maps.Keys(got.Depended)); !slices.Equal(depended, tc.depended) {
				t.Errorf("depended = %q, want %q", depended, tc.depended)
			}
			for _, name := range tc.locked {
				if !got.Locked[name] {
					t.Errorf("%s is not locked: %v", name, got.Locked)
				}
			}
		})
	}
}

// The first formats of npm and Yarn leave out the peers of a package.
func TestLockFilesWithoutPeersAreIncomplete(t *testing.T) {
	for name, tc := range map[string]struct {
		ecosystem string
		files     map[string]string
		depended  []string
		locked    []string
	}{
		"npm 1": {"npm", map[string]string{"npm-shrinkwrap.json": `{"lockfileVersion": 1, "dependencies": {
"parent": {"version": "2", "requires": {"child": "1"}, "dependencies": {"child": {"requires": {"grandchild": "1"}}}},
"old": {"requires": true}}}`}, []string{"child", "grandchild"}, []string{"child@", "old@", "parent@2"}},
		"yarn": {"npm", map[string]string{"yarn.lock": `# yarn lockfile v1


"@scope/parent@^1.0.0", "@scope/parent@^1.1.0":
  version "1.1.0"
  dependencies:
    child "^1.0.0"
    "@scope/child" "^2 || ^3"
  optionalDependencies:
    opt "1"

alias@npm:real@1:
  version "1.0.0"
`}, []string{"@scope/child", "child", "opt"}, []string{"@scope/parent@1.1.0", "alias@1.0.0", "real@1.0.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.files)
			got, err := Reader{}.Dependents(t.Context(), root, tc.ecosystem, newDependencyBudget())
			if err != nil || got.Complete {
				t.Fatalf("complete = %t, %v", got.Complete, err)
			}
			if depended := slices.Sorted(maps.Keys(got.Depended)); !slices.Equal(depended, tc.depended) {
				t.Errorf("depended = %q, want %q", depended, tc.depended)
			}
			for _, name := range tc.locked {
				if !got.Locked[name] {
					t.Errorf("%s is not locked: %v", name, got.Locked)
				}
			}
		})
	}
}

func TestUnreadableLockFilesAreIncomplete(t *testing.T) {
	for name, tc := range map[string]struct{ ecosystem, file, body string }{
		"composer null":          {"composer", "composer.lock", `{"packages":[{"name":"a/a","require":null}]}`},
		"composer nonempty list": {"composer", "composer.lock", `{"packages":[{"name":"a/a","require":["b/b"]}]}`},
		"npm list":               {"npm", "package-lock.json", `{"packages":{"node_modules/a":{"dependencies":[]}}}`},
		"npm null":               {"npm", "package-lock.json", `{"packages":{"node_modules/a":{"dependencies":null}}}`},
		"npm boolean":            {"npm", "package-lock.json", `{"packages":{"node_modules/a":{"peerDependencies":true}}}`},
		"bun null":               {"npm", "bun.lock", `{"packages":{"a":["a@1",{"dependencies":null}]}}`},
		"json":                   {"npm", "package-lock.json", `{"packages": {`},
		"composer":               {"composer", "composer.lock", `[]`},
		"yaml":                   {"npm", "pnpm-lock.yaml", "a: [\n"},
		"yaml alias":             {"npm", "pnpm-lock.yaml", "packages:\n  a@1: &x {dependencies: {b: 1}}\n  c@1: *x\n"},
		"yaml documents":         {"npm", "pnpm-lock.yaml", "a: 1\n---\na: 1\n---\na: 1\n"},
		"empty yaml":             {"npm", "pnpm-lock.yaml", ""},
		"binary bun lock":        {"npm", "bun.lockb", "#!/usr/bin/env bun\n"},
		"npm without packages":   {"npm", "package-lock.json", `{}`},
		"yarn without header":    {"npm", "yarn.lock", ""},
		"bun lock":               {"npm", "bun.lock", `{"packages": {"a": []}}`},
		"merge conflict":         {"gem", "Gemfile.lock", "GEM\n  specs:\n<<<<<<< HEAD\n    a (1)\n"},
		"toml conflict":          {"cargo", "Cargo.lock", "<<<<<<< HEAD\n[[package]]\nname = \"a\"\n"},
		"yarn conflict":          {"npm", "yarn.lock", "<<<<<<< HEAD\na@1:\n  version \"1\"\n"},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{tc.file: tc.body})
			got, err := Reader{}.Dependents(t.Context(), root, tc.ecosystem, newDependencyBudget())
			if err != nil {
				t.Fatal(err)
			}
			if got.Complete {
				t.Fatalf("a lock file that cannot be read counts as complete: %v", got)
			}
		})
	}
	root := t.TempDir()
	if err := os.Symlink("elsewhere", filepath.Join(root, "Cargo.lock")); err != nil {
		t.Skip(err)
	}
	if got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget()); err != nil || got.Complete {
		t.Fatalf("a dangling link counts as read: %v, %v", got, err)
	}
	write(t, root, map[string]string{"elsewhere": ""})
	if got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget()); err != nil || got.Complete {
		t.Fatalf("a link counts as read: %v, %v", got, err)
	}
}

func TestDependentsStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (Reader{}).Dependents(ctx, t.TempDir(), "npm", newDependencyBudget()); err == nil {
		t.Error("a cancelled read succeeded")
	}
	if _, err := (Reader{}).Dependents(t.Context(), filepath.Join(t.TempDir(), "none"), "npm", newDependencyBudget()); err == nil {
		t.Error("a missing directory was read")
	}
	if got, err := (Reader{}).Dependents(t.Context(), t.TempDir(), "maven", newDependencyBudget()); err != nil || got.Complete {
		t.Errorf("an ecosystem without a reader is complete: %v, %v", got, err)
	}
}

// manyPaths returns a lock file with a workspace path every 30 bytes or so.
func manyPaths(size int) string {
	var out strings.Builder
	out.WriteString(`{"packages": {`)
	for i := range size / 30 {
		fmt.Fprintf(&out, `"a/b/c/d/e/f/%d": {},`, i)
	}
	return strings.TrimSuffix(out.String(), ",") + "}}"
}

// A fixed budget for the whole tree keeps many large files from holding up a scan.
func TestDependentsReadsALimitedNumberOfBytes(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{"big/Cargo.lock": strings.Repeat(" ", maxLockBytes+1)}
	write(t, root, files)
	if got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget()); err != nil || got.Complete {
		t.Fatalf("a file above the limit counts as read: %v", err)
	}
	write(t, root, map[string]string{"big/Cargo.lock": ""})
	line := strings.Repeat(" ", maxLockBytes)
	for i := range maxTotalBytes / maxLockBytes {
		write(t, root, map[string]string{fmt.Sprintf("a%d/Cargo.lock", i): line})
	}
	if got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget()); err != nil || !got.Complete {
		t.Fatalf("files within the limit count as unread: %v", err)
	}
	write(t, root, map[string]string{"z/Cargo.lock": " "})
	if got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget()); err != nil || got.Complete {
		t.Fatalf("files above the limit count as read: %v", err)
	}
}

// Input that repeats the start of a construct must not take quadratic time.
func TestDependentsTakesLinearTime(t *testing.T) {
	const size = 1 << 20
	for name, tc := range map[string]struct{ ecosystem, file, body string }{
		"toml lists":    {"cargo", "Cargo.lock", "[[package]]\nsource = 1\n" + strings.Repeat("dependencies = [\"a\"\n", size/20)},
		"toml quotes":   {"cargo", "Cargo.lock", "[[package]]\nsource = 1\ndependencies = [" + strings.Repeat("\"", size)},
		"toml escapes":  {"cargo", "Cargo.lock", "[[package]]\nsource = 1\ndependencies = [" + strings.Repeat(`\"''`, size/4)},
		"toml source":   {"cargo", "Cargo.lock", "[[package]]\n[package.source]\n" + strings.Repeat("a\n", size/2)},
		"bun quotes":    {"npm", "bun.lock", strings.Repeat(`\",]`, size/4)},
		"npm paths":     {"npm", "package-lock.json", manyPaths(size)},
		"toml packages": {"pypi", "poetry.lock", strings.Repeat("[[package]]\nsource = \"directory\"\n", size/33)},
		"uv entries":    {"pypi", "uv.lock", "[[package]]\n" + strings.Repeat("{ name = ", size/9)},
		"yarn header":   {"npm", "yarn.lock", strings.Repeat("a@", size/2) + ":\n"},
		"yarn entry":    {"npm", "yarn.lock", "a@1:\n  dependencies:\n    a" + strings.Repeat(" ", size) + "\"\"\"\n"},
		"bun commas":    {"npm", "bun.lock", "[" + strings.Repeat(",     ", size/6) + "]"},
		"pnpm keys":     {"npm", "pnpm-lock.yaml", "packages:\n" + strings.Repeat("  a@1: {}\n", size/10)},
		"gem specs":     {"gem", "Gemfile.lock", "GEM\n  specs:\n" + strings.Repeat("    a (1)\n", size/10)},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{tc.file: tc.body})
			start := time.Now()
			if _, err := (Reader{}).Dependents(t.Context(), root, tc.ecosystem, newDependencyBudget()); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > 10*time.Second {
				t.Fatalf("%d bytes took %s", len(tc.body), took)
			}
		})
	}
}

func newDependencyBudget() *int64 { return new(int64(maxTotalBytes)) }

func TestScanBudgetAcrossEcosystems(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"Cargo.lock": " ", "composer.lock": "{}"})
	remaining := int64(2)
	reader := Reader{}
	first, err := reader.Dependents(t.Context(), root, "cargo", &remaining)
	if err != nil || !first.Complete || remaining != 1 {
		t.Fatalf("cargo remaining=%d complete=%t err=%v", remaining, first.Complete, err)
	}
	second, err := reader.Dependents(t.Context(), root, "composer", &remaining)
	if err != nil || second.Complete {
		t.Fatalf("over budget complete=%t err=%v", second.Complete, err)
	}
}

func TestUncoveredProjectAndSkippedPythonSource(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"locked/uv.lock":                       "[[package]]\nname = 'parent'\nsource = { editable = 'site-packages/parent' }\ndependencies = [{ name = 'child' }]\n",
		"locked/site-packages/parent/setup.py": "",
		"sibling/pyproject.toml":               "",
	})
	got, err := (Reader{}).Dependents(t.Context(), root, "pypi", newDependencyBudget())
	if err != nil || got.Complete || !got.Depended["child"] {
		t.Fatalf("uncovered project or skipped source counted as scanned: %+v %v", got, err)
	}
}

func TestSiblingManifestCannotBorrowLockCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"app/package.json":          `{"dependencies":{"shared":"1"}}`,
		"sibling/package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/shared":{"version":"1"}}}`,
	})
	got, err := (Reader{}).Dependents(t.Context(), root, "npm", newDependencyBudget())
	if err != nil || got.Complete || !got.Locked["shared@1"] {
		t.Fatalf("sibling lock coverage: %+v %v", got, err)
	}
}

func TestCargoAmbiguousLocalCrate(t *testing.T) {
	root := t.TempDir()
	const identity = `name = "app"
version = "1"
`
	write(t, root, map[string]string{
		"Cargo.toml": "[package]\n" + identity,
		"Cargo.lock": "[[package]]\n" + identity + "dependencies = [\"child\"]\n[[package]]\n" + identity + "source = \"registry+x\"\n",
	})
	got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget())
	if err != nil || got.LocalCrates[[2]string{"app", "1"}] || !got.Depended["child"] {
		t.Fatalf("ambiguous crate treated as first-party: %+v %v", got, err)
	}
}

func TestCargoSiblingManifestDoesNotIdentifyPathDependency(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"app/Cargo.toml": `[package]
name = "app"
version = "1"
[dependencies]
parent = { path = "../../external/parent" }`,
		"app/Cargo.lock": `[[package]]
name = "parent"
version = "1"
dependencies = ["child"]`,
		"sibling/Cargo.toml": `[package]
name = "parent"
version = "1"`,
		"sibling/Cargo.lock": "",
	})
	got, err := (Reader{}).Dependents(t.Context(), root, "cargo", newDependencyBudget())
	if err != nil || got.LocalCrates[[2]string{"parent", "1"}] || !got.Depended["child"] {
		t.Fatalf("borrowed sibling identity: %+v %v", got, err)
	}
}

func TestAWorkspaceWithoutSourceCounts(t *testing.T) {
	for name, tc := range map[string]struct{ file, content string }{
		"yarn": {"yarn.lock", `__metadata:
  version: 8

"own@workspace:packages/own":
  version: 0.0.0-use.local
  resolution: "own@workspace:packages/own"
  dependencies:
    child: "npm:^1"
  languageName: unknown
  linkType: soft
`},
		"bun": {"bun.lock", `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"unused": "1"}},
"packages/own": {"name": "own", "devDependencies": {"child": "1"}}}, "packages": {"own": ["own@workspace:packages/own"]}}`},
		"npm": {"package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"unused": "1"}},
"node_modules/own": {"resolved": "packages/own", "link": true}, "packages/own": {"devDependencies": {"child": "1"}}}}`},
		"pnpm": {"pnpm-lock.yaml", `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      unused: {specifier: '1', version: 1.0.0}

  packages/own:
    devDependencies:
      child: {specifier: '1', version: 1.0.0}
`},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{"package.json": "{}", tc.file: tc.content})
			for _, checkedOut := range []bool{false, true} {
				if checkedOut {
					write(t, dir, map[string]string{"packages/own/package.json": "{}"})
				}
				got, err := Reader{}.Dependents(t.Context(), dir, "npm", newDependencyBudget())
				if err != nil {
					t.Fatal(err)
				}
				if got.Depended["child"] == checkedOut || got.Depended["unused"] {
					t.Errorf("checked out = %v: depended = %v", checkedOut, got.Depended)
				}
			}
		})
	}
}

func TestAPythonPackageWhereNoScanLooksCounts(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"lib/site-packages/parent/pyproject.toml": "",
		"uv.lock": "[[package]]\nname = \"parent\"\nversion = \"1\"\nsource = { editable = \"lib/site-packages/parent\" }\ndependencies = [\n    { name = \"child\" },\n]\n",
	})
	got, err := Reader{}.Dependents(t.Context(), dir, "pypi", newDependencyBudget())
	if err != nil || !got.Depended["child"] {
		t.Errorf("depended = %v, err = %v, want child", got.Depended, err)
	}
}

func TestACutOffLockFileIsIncomplete(t *testing.T) {
	const cargo = "[[package]]\nname = \"parent\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n"
	for content, want := range map[string]bool{
		cargo: true,
		cargo + "dependencies = [\n \"child\",\n]\n":  true,
		cargo + "dependencies = [\n \"child\",\n]":    true,
		cargo + "dependencies = [\n \"chi":            false,
		cargo + "dependencies = [\n \"child\",\n":     false,
		cargo + "dependencies = [\n":                  false,
		cargo + "dependencies = [\n \"a\",\n \"b\"\n": false,
	} {
		dir := t.TempDir()
		write(t, dir, map[string]string{"Cargo.lock": content})
		got, err := Reader{}.Dependents(t.Context(), dir, "cargo", newDependencyBudget())
		if err != nil || got.Complete != want {
			t.Errorf("complete = %v, err = %v, want %v for %q", got.Complete, err, want, content)
		}
	}
}

func TestWorkspaceInExcludedJavaScriptDirectory(t *testing.T) {
	for _, dir := range []string{"bower_components", "jspm_packages"} {
		root := t.TempDir()
		write(t, root, map[string]string{
			dir + "/own/package.json": "{}",
			"bun.lock":                fmt.Sprintf(`{"workspaces":{"%s/own":{"dependencies":{"child":"1"}}},"packages":{}}`, dir),
		})
		got, err := (Reader{}).Dependents(t.Context(), root, "npm", newDependencyBudget())
		if err != nil || !got.Depended["child"] {
			t.Errorf("%s: skipped workspace dependencies = %v, err = %v", dir, got.Depended, err)
		}
	}
}

func TestDependentsReadsPrograms(t *testing.T) {
	for name, tc := range map[string]struct {
		ecosystem, file, content string
		want                     map[string][]string
	}{
		"npm": {"npm", "package-lock.json", `{"lockfileVersion": 3, "packages": {"": {"bin": {"own": "x"}},
"node_modules/typescript": {"version": "5.0.0", "bin": {"tsc": "bin/tsc", "tsserver": "bin/tsserver"}},
"node_modules/alias": {"name": "@angular/cli", "version": "1.0.0", "bin": {"ng": "bin/ng.js"}},
"node_modules/plain": {"version": "1.0.0"}}}`,
			map[string][]string{"typescript": {"tsc", "tsserver"}, "@angular/cli": {"alias", "ng"}}},
		"yarn": {"npm", "yarn.lock", `__metadata:
  version: 8

"typescript@npm:^5.0.0":
  version: 5.0.0
  resolution: "typescript@npm:5.0.0"
  bin:
    tsc: bin/tsc
  languageName: node
  linkType: hard
`, map[string][]string{"typescript": {"tsc"}}},
		"pnpm": {"npm", "pnpm-lock.yaml", `lockfileVersion: '9.0'

packages:

  typescript@5.0.0:
    resolution: {integrity: sha512-x}
    hasBin: true

  plain@1.0.0:
    resolution: {integrity: sha512-x}

snapshots:

  typescript@5.0.0: {}

  plain@1.0.0: {}
`, map[string][]string{"typescript": {""}}},
		"bun": {"npm", "bun.lock", `{"lockfileVersion": 1, "workspaces": {"": {"name": "app"}}, "packages": {
"typescript": ["typescript@5.0.0", "", {"bin": {"tsc": "bin/tsc"}}, "sha512-x"],
"@scope/one": ["@scope/one@1.0.0", "", {"bin": "cli.js"}, "sha512-x"],
"dir": ["dir@1.0.0", "", {"binDir": "bin"}, "sha512-x"],
"plain": ["plain@1.0.0", "", {}, "sha512-x"]}}`, map[string][]string{"typescript": {"tsc"}, "@scope/one": {""}, "dir": {""}}},
		"composer": {"composer", "composer.lock", `{"packages": [
{"name": "squizlabs/php_codesniffer", "version": "3.0.0", "bin": ["bin/phpcs", "bin/phpcbf"]},
{"name": "vendor/provider", "extra": {"laravel": {"providers": ["X"]}}}, {"name": "vendor/files", "autoload": {"files": ["x.php"]}},
{"name": "vendor/plugin", "type": "composer-plugin"},
{"name": "vendor/plain", "version": "1.0.0", "extra": [], "autoload": {"psr-4": {"X\\": "src/"}}}], "packages-dev": []}`,
			map[string][]string{"vendor/provider": {""}, "vendor/files": {""}, "vendor/plugin": {""}, "vendor/plain": {"X"}, "squizlabs/php_codesniffer": {"phpcbf", "phpcs"}}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{tc.file: tc.content})
			got, err := Reader{}.Dependents(context.Background(), dir, tc.ecosystem, newDependencyBudget())
			if err != nil {
				t.Fatal(err)
			}
			for _, programs := range got.Programs {
				slices.Sort(programs)
			}
			if !maps.EqualFunc(got.Programs, tc.want, slices.Equal[[]string]) {
				t.Errorf("programs = %q, want %q", got.Programs, tc.want)
			}
		})
	}
}

// A package can load what its extras or suggestions name, when the project installs it.
func TestOptionalDependenciesCount(t *testing.T) {
	for _, tc := range []struct{ ecosystem, file, content string }{
		{"pypi", "poetry.lock", "[[package]]\nname = \"fastapi\"\nversion = \"1\"\n\n[package.dependencies]\nother = \"*\"\n\n[package.extras]\nall = [\"child[x] (>=0.0.5)\"]\n"},
		{"pypi", "uv.lock", "[[package]]\nname = \"fastapi\"\nversion = \"1\"\n\n[package.optional-dependencies]\nall = [\n    { name = \"child\" },\n]\n"},
		{"composer", "composer.lock", `{"packages": [{"name": "a/b", "suggest": {"child": "for more"}}]}`},
	} {
		dir := t.TempDir()
		write(t, dir, map[string]string{tc.file: tc.content})
		got, err := Reader{}.Dependents(context.Background(), dir, tc.ecosystem, newDependencyBudget())
		if err != nil || !got.Complete || !got.Depended["child"] {
			t.Errorf("%s: %+v, %v, want child as a dependency", tc.file, got, err)
		}
	}
}

func TestDependentsTakesLinearTimeForNamespaces(t *testing.T) {
	var lock strings.Builder
	lock.WriteString(`{"packages": [{"name": "a/b", "version": "1", "autoload": {"psr-4": {"x": ""`)
	for i := range 100_000 {
		fmt.Fprintf(&lock, `, "N%d\\\\": ""`, i)
	}
	lock.WriteString(`}}}]}`)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(lock.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	remaining := int64(ports.MaxDependencyBytes)
	start := time.Now()
	got, err := Reader{}.Dependents(t.Context(), dir, "composer", &remaining)
	if err != nil || len(got.Programs["a/b"]) != 100_001 {
		t.Errorf("%d names, %v", len(got.Programs["a/b"]), err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}
