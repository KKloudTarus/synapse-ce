package srcimports

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const unusedLock = `{"packages": [{"name": "acme/unused", "autoload": {"psr-4": {"Acme\\\\Unused\\\\": "src/"}}}]}`

func TestPHPPossiblePackages(t *testing.T) {
	for name, tc := range map[string]struct {
		autoload string
		want     bool
	}{
		"another namespace":     {`{"psr-4": {"Other\\\\": "src/"}}`, false},
		"the imported one":      {`{"psr-4": {"Other\\\\": "src/", "Dotenv\\\\": ["src/"]}}`, true},
		"longer one":            {`{"psr-4": {"Dotenv\\\\Store\\\\": "src/"}}`, true},
		"psr-0":                 {`{"psr-0": {"dotenv\\\\Store": "src/"}}`, true},
		"another one in psr-0":  {`{"psr-0": {"Other\\\\Store": "src/"}}`, false},
		"start of a class name": {`{"psr-0": {"Twig_": "lib/"}}`, true},
		"any class":             {`{"psr-4": {"": "src/"}}`, true},
		"empty path list":       {`{"psr-4": []}`, true},
		"class map":             {`{"classmap": ["src/"], "psr-4": {"Other\\\\": "src/"}}`, true},
		"mixed files":           {`{"files":["a.php"],"psr-4":{"Other\\":"src/"}}`, true},
		"only files":            {`{"files": ["a.php"]}`, true},
		"nothing":               {`{}`, true},
		"PHP's empty list":      {`[]`, true},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "composer.lock"), `{"packages": [], "packages-dev": [{"name": "a/b", "autoload": `+tc.autoload+`}]}`)
		names, all := phpPossiblePackages(t.Context(), dir, []string{"composer.lock"}, map[string]bool{"dotenv": true})
		if all || slices.Contains(names, "a/b") != tc.want {
			t.Errorf("%s: %v, %v, want %v", name, names, all, tc.want)
		}
	}
	dir := t.TempDir()
	if _, all := phpPossiblePackages(t.Context(), dir, []string{"composer.lock"}, nil); !all {
		t.Error("a missing lock file rules packages out")
	}
	writeFile(t, filepath.Join(dir, "composer.lock"), "{")
	if _, all := phpPossiblePackages(t.Context(), dir, []string{"composer.lock"}, nil); !all {
		t.Error("a broken lock file rules packages out")
	}
}

func TestRustPossiblePackages(t *testing.T) {
	const manifest = "[package]\nname = \"my-app\"\ndescription = \"\"\"\n[dependencies]\nmd5 = 1\n\"\"\"\n\n[dependencies]\nmd-5 = \"0.10\"\nvec = \"1\"\nserde_json.workspace = true\n\"log\" = { version = \"1\" }\n\n[build-dependencies.cc]\nversion = \"1\"\n"
	for name, tc := range map[string]struct {
		source string
		want   bool
	}{
		"library of another name":  {"use md5::Md5;\n", true},
		"path in code":             {"fn main() { md5::compute(b); }\n", true},
		"its own name":             {"use md_5::Md5;\n", false},
		"other dependencies":       {"use serde_json::Value;\nuse log::info;\nfn main() {}\n", false},
		"build dependency":         {"fn main() { cc::Build::new(); }\n", true},
		"language":                 {"use std::io;\nuse core::mem;\nfn main() { u32::from_str_radix(a, b); str::from_utf8(c); }\n", true},
		"own modules":              {"use crate::x;\nuse super::y;\nuse self::z::{a, b::*};\n", false},
		"own crate, no library":    {"use my_app::run;\n", true},
		"type arguments":           {"fn main() { \"1\".parse::<u32>(); a().collect::<Vec<_>>(); size::<A>(); }\n", false},
		"path from the root":       {"fn main() { let a = ::md5::compute(b); }\n", true},
		"such a return type":       {"fn a() -> ::md5::Digest { b }\n", true},
		"such a trait":             {"impl ::md5::Digest for A {}\n", true},
		"first type argument":      {"fn main() { \"a\".parse::<md5::A>(); }\n", true},
		"such a reference":         {"fn main() { a::<&md5::A>(); }\n", true},
		"such a tuple":             {"fn main() { a::<(md5::A, u8)>(); }\n", true},
		"root after generics":      {"impl<T> ::md5::Digest for A<T> {}\n", true},
		"root after a comparison":  {"fn main() { if a > ::md5::MAX {} }\n", true},
		"function of a module":     {"use util::md5;\nfn main() { md5(a); md5::Md5::new(); }\nmod util;\n", true},
		"module of a module":       {"mod util { pub mod md5 {} }\nuse util::{md5};\nfn main() { md5::a(); }\n", false},
		"path in a type":           {"fn a() -> <A as B>::md5::C { b::<A>::md5::d() }\n", false},
		"module of that name":      {"mod md5 { use md5::Md5; }\n", true},
		"root in such a module":    {"mod md5 { pub use ::md5::Md5; }\nuse md5::Md5;\n", true},
		"function of that name":    {"use crate::util::md5;\nfn main() { md5(a); md5::Md5::new(); }\n", true},
		"module by a crate path":   {"mod util { pub mod md5 {} }\nuse crate::util::md5;\nfn main() { md5::a(); }\n", false},
		"only in another module":   {"mod md5 {}\nmod tests { fn a() { md5::compute(b); } }\n", true},
		"module above":             {"mod md5 {}\nmod tests { use super::*; fn a() { md5::compute(b); } }\n", false},
		"only in another block":    {"fn a() { use log::md5; }\nfn main() { md5::compute(b); }\n", true},
		"later in the block":       {"fn main() { md5::a(); { md5::b(); } use log::md5; }\n", false},
		"text of a module":         {"fn main() { a(\"mod md5;\"); b(r#\"use log::md5; \" \"#); md5::compute(b'\"'); }\n", true},
		"text of a path":           {"fn main() { a(\"2001:db8::1 boost::asio\"); b('\"', '\\\\'', 'ä'); }\n", false},
		"path in an attribute":     {"#[serde(with = \"md5::serde\")]\nstruct A;\n", true},
		"spaces in a path":         {"fn main() { md5\n  ::compute(b); }\n", true},
		"other letters":            {"use md5 as größe;\n", true},
		"local type":               {"use Color::*;\nenum Color { A }\n", false},
		"raw name":                 {"use r#md5::Md5;\n", true},
		"macro":                    {"macro_rules! a { ($b:ident) => { $crate::c::d(); $b::e(); use $crate::f; } }\n", false},
		"glob and uppercase crate": {"use std::io::*; fn main(){ MD5::compute(b); }", true},
		"capital expression":       {"fn main(){ MD5::compute(b); }", true},
		"capital attribute":        {"#[serde(with = \"MD5::serde\")] struct A;", true},
		"crate with a capital":     {"extern crate MD5;\nfn main() { MD5::a(); }\n", true},
		"such a path":              {"fn main() { ::MD5::a(); }\n", true},
		"crate named as a type":    {"extern crate f128;\n", true},
		"crates of the toolchain":  {"extern crate alloc;\nextern crate core;\nextern crate self as me;\nfn main() { me::a(); }\n", false},
		"captured lifetime":        {"fn a<'a>() -> impl B + use<'a> { log::c() }\n", false},
		"renamed crate":            {"extern crate log as md5;\nfn main() { md5::a(); }\n", false},
		"module":                   {"mod md5;\nuse md5::Md5;\n", false},
		"name from an import":      {"use log::{self, kv, x as y};\nfn main() { kv::a(); y::b(); }\n", false},
		"name from a group":        {"use std::{collections::hash_map::{self, Entry}, io::{self}};\nfn main() { hash_map::a(); io::b(); }\n", false},
		"import of itself":         {"use md5;\nfn main() { md5::compute(b); }\n", true},
		"same name inside":         {"use md5::md5;\n", true},
		"import in a function":     {"fn main() { use std::fs; fs::read(a); }\n", false},
		"path after a string":      {"fn main() { print(\"use a\"); md5::compute(b); }\n", true},
		"extern crate":             {"extern crate md5;\nfn main() {}\n", true},
		"public import":            {"pub(crate) use md5::Md5;\n", true},
		"import of all":            {"use md5::*;\n", true},
		"tool attribute":           {"#[rustfmt::skip]\nfn main() { std::mem::drop(a) }\n", false},
		"root after a keyword":     {"fn main() { if ::std::fs::a() { return ::core::b() } }\n", false},
		"prelude":                  {"struct A;\nimpl A { fn a() -> Self { Self::b(Vec::new(), String::new(), Default::default()) } }\n", true},
		"ambiguous type":           {"fn main(){ Vec::new().push(1u8); }", true},
		"explicit std":             {"fn main(){ std::vec::Vec::new().push(1u8); }", false},
		"imported std":             {"use std::vec::Vec; fn main(){ Vec::new().push(1u8); }", false},
		"other module imports std": {"mod x { use std::vec::Vec; } fn main(){ Vec::new(); }", true},
		"local String":             {"struct String; fn main(){ String::new(); }", false},
		"tool name in expression":  {"fn main(){ clippy::new(); }", true},
		"import like the prelude":  {"use Vec::a;\n", true},
		"type parameter":           {"fn a<'a, T: B<C>, const N: usize, U>() -> T { T::default(); { U::new() } }\nimpl<V> A<V> { fn b() { V::c() } }\n", false},
		"in the bounds":            {"fn a<T: B<T::C>>(b: impl D) -> T::E where T::F: G { b }\n", false},
		"crate in the bounds":      {"fn a<T: md5::Digest>() {}\n", true},
		"parameter of another":     {"fn a<MD5>() {}\nfn b() { MD5::compute(c); }\n", true},
		"bound with a capital":     {"fn a<T: MD5>() { MD5::compute(c); }\n", true},
		"type of a module":         {"mod a;\nuse a::{Config, b::Mode as M};\nuse crate::Error;\nfn main() { Config::new(); M::A; Error::b(); }\n", false},
		"unresolved glob type":     {"use super::*;\nfn main() { { Config::new(); } }\n", true},
		"in a module without it":   {"use log::*;\nmod a { fn b() { MD5::compute(c); } }\n", true},
		"module in a block":        {"use crate::hash::md5;\nfn main() { { mod md5 {} } md5::Md5::new(); }\nmod hash { pub fn md5() {} }\n", true},
		"function and block":       {"fn md5() { mod md5 {} }\nmod a { use crate::md5; fn b() { md5::c(); } }\n", true},
		"module of the root":       {"mod md5;\nmod a { use crate::md5; fn b() { md5::c(); } }\n", false},
		"unknown and block":        {"use super::super::md5;\nfn main() { { mod x {} } md5::a() }\n", true},
		"another module's module":  {"mod a { pub mod md5 {} }\nmod b { pub fn md5() {} }\nuse b::md5;\nfn main() { md5::Md5::new(); }\n", true},
		"module by self":           {"mod a { pub mod md5 {} pub mod b { use super::md5; fn c() { md5::d() } } use self::b as e; fn f() { e::g() } }\n", false},
		"above the root":           {"use super::super::md5;\nfn main() { md5::a() }\n", true},
		"primitive as a crate":     {"use f128 as quad;\n", true},
		"such an absolute one":     {"use ::f128 as quad;\n", true},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "Cargo.toml"), manifest)
		writeFile(t, filepath.Join(dir, "src/main.rs"), tc.source)
		graph, err := NewRustScanner().ScanImports(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if graph.AnyPackage || slices.Contains(graph.PossiblePackages, "md-5") != tc.want {
			t.Errorf("%s: %v, %v, want %v", name, graph.PossiblePackages, graph.AnyPackage, tc.want)
		}
	}
}

// An import belongs to the crate of its file. A dependency of another crate does not explain it.
func TestRustPossiblePackagesInAWorkspace(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{
		"Cargo.toml":            "[workspace]\nmembers = [\"a\", \"b\"]\n\n[workspace.dependencies]\nrust-ini = \"0.20\"\nrand = { package = \"rand-fork\", version = \"1\" }\n",
		"a/Cargo.toml":          "[package]\nname = \"a\"\n[dependencies]\nrust-ini = \"0.20\"\n",
		"a/src/deep/er/main.rs": "use ini::Ini;\n",
		"b/Cargo.toml":          "[package]\nname = \"b\"\n[lib]\nname = \"other\"\n[dependencies]\nini = \"1\"\nquiet = \"1\"\n",
		"b/src/main.rs":         "use ini::Ini;\nuse other::x;\n",
	} {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
	}
	graph, err := NewRustScanner().ScanImports(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"rand-fork", "rust-ini"}; graph.AnyPackage || !slices.Equal(graph.PossiblePackages, want) {
		t.Errorf("%v, %v, want %v", graph.PossiblePackages, graph.AnyPackage, want)
	}
	writeFile(t, filepath.Join(dir, "tools.rs"), "use md5::Md5;\n")
	if graph, err = NewRustScanner().ScanImports(t.Context(), dir); err != nil || graph.AnyPackage || !slices.Contains(graph.PossiblePackages, "rust-ini") {
		t.Errorf("%v, %v, %v", graph.PossiblePackages, graph.AnyPackage, err)
	}
}

func TestRustModuleInAnotherCrateDoesNotExplainImport(t *testing.T) {
	dir := t.TempDir()
	for file, body := range map[string]string{
		"Cargo.toml":    "[workspace]\nmembers = [\"a\", \"b\"]\n",
		"a/Cargo.toml":  "[package]\nname = \"a\"\n[dependencies]\nmd-5 = \"1\"\n",
		"a/src/main.rs": "use util::md5;\nfn main() { md5(a); md5::Md5::new(); }\nmod util;\n",
		"b/Cargo.toml":  "[package]\nname = \"b\"\n",
		"b/src/main.rs": "mod md5 {}\n",
	} {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
	}
	graph, err := NewRustScanner().ScanImports(t.Context(), dir)
	if err != nil || graph.AnyPackage || !slices.Contains(graph.PossiblePackages, "md-5") {
		t.Fatalf("possible = %v, all = %v, err = %v", graph.PossiblePackages, graph.AnyPackage, err)
	}
}

func TestRustPossiblePackagesByTheKindOfFile(t *testing.T) {
	const manifest = "[package]\nname = \"my-app\"\n[dependencies]\nmd-5 = \"1\"\n[build-dependencies]\nmd5 = \"1\"\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"build script":               {map[string]string{"Cargo.toml": manifest, "build.rs": "use md5::Md5;\n"}, false},
		"target-specific dependency": {map[string]string{"Cargo.toml": "[package]\nname = \"app\"\n[dependencies]\nmd-5 = \"1\"\n[target.'cfg(windows)'.dependencies]\nmd5 = \"1\"\n", "src/main.rs": "use md5::Md5;\n"}, true},
		"independent binary":         {map[string]string{"Cargo.toml": manifest, "src/main.rs": "mod util {pub fn md5(){}} use util::md5; fn main(){md5(); md5::Md5::new();}", "src/bin/example.rs": "mod md5 {}"}, true},
		"other source":               {map[string]string{"Cargo.toml": manifest, "src/main.rs": "use md5::Md5;\n"}, true},
		"build disabled":             {map[string]string{"Cargo.toml": strings.Replace(manifest, "[package]", "[package]\nbuild = false", 1), "build.rs": "use md5::Md5;\n"}, true},
		"other build script":         {map[string]string{"Cargo.toml": strings.Replace(manifest, "\n[dep", "\nbuild = \"./build/main.rs\"\n[dep", 1), "build/main.rs": "use md5::Md5;\n"}, false},
		"not the build script":       {map[string]string{"Cargo.toml": strings.Replace(manifest, "\n[dep", "\nbuild = \"a.rs\"\n[dep", 1), "build.rs": "use md5::Md5;\n"}, true},
		"module in another file":     {map[string]string{"Cargo.toml": manifest, "src/main.rs": "mod util;\nmod a;\n", "src/util.rs": "pub mod md5;\n", "src/a/mod.rs": "use crate::util::md5;\nfn b() { md5::c(); }\n"}, false},
		"module of the library":      {map[string]string{"Cargo.toml": manifest, "src/lib.rs": "pub mod md5;\n", "src/a/b.rs": "use crate::md5;\nfn b() { md5::c(); }\n"}, false},
		"only of the library":        {map[string]string{"Cargo.toml": manifest, "src/lib.rs": "pub mod md5;\n", "src/main.rs": "fn md5() {}\nmod a { use crate::md5; fn b() { md5::c(); } }\n"}, true},
		"module of a binary":         {map[string]string{"Cargo.toml": manifest, "src/bin/a/main.rs": "mod md5;\nmod b;\n", "src/bin/a/b.rs": "use crate::md5;\nfn b() { md5::c(); }\n"}, false},
		"not in one binary":          {map[string]string{"Cargo.toml": manifest, "src/main.rs": "mod md5;\n", "src/bin/a.rs": "fn md5() {}\nmod a { use crate::md5; fn b() { md5::c(); } }\n"}, true},
		"module of another binary":   {map[string]string{"Cargo.toml": manifest, "src/bin/a/main.rs": "mod md5;\n", "src/bin/b/main.rs": "mod c;\n", "src/bin/b/c.rs": "use crate::md5;\nfn b() { md5::c(); }\n"}, true},
		"sibling of the module":      {map[string]string{"Cargo.toml": manifest, "src/main.rs": "mod a;\n", "src/a.rs": "mod md5;\nmod b;\n", "src/a/b.rs": "use super::md5;\nfn b() { md5::c(); }\n"}, false},
		"library":                    {map[string]string{"Cargo.toml": manifest, "src/lib.rs": "", "tests/a.rs": "use my_app::A;\n"}, false},
		"library in the manifest":    {map[string]string{"Cargo.toml": manifest + "[lib]\npath = \"a.rs\"\n", "a.rs": "use my_app::A;\n"}, false},
	} {
		dir := t.TempDir()
		for file, body := range tc.files {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
		}
		graph, err := NewRustScanner().ScanImports(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if graph.AnyPackage || slices.Contains(graph.PossiblePackages, "md-5") != tc.want {
			t.Errorf("%s: %v, %v, want %v", name, graph.PossiblePackages, graph.AnyPackage, tc.want)
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "main.rs"), "use md5::Md5;\n")
	if graph, err := NewRustScanner().ScanImports(t.Context(), dir); err != nil || !graph.AnyPackage {
		t.Errorf("source without a manifest: %+v, %v", graph, err)
	}
}

func TestReadRustNamesTakesLinearTime(t *testing.T) {
	const n = 200_000
	names := strings.Repeat("a::b; ", n)
	for name, body := range map[string]string{
		"groups":  "use " + strings.Repeat("a::{", n) + "b" + strings.Repeat("}", n) + ";",
		"braces":  "use " + strings.Repeat("{", n) + strings.Repeat("}", n) + ";",
		"blocks":  strings.Repeat("{ use a::b; c::d; ", n) + strings.Repeat("}", n),
		"modules": strings.Repeat("mod a { use super::*; b::c;", n) + names + strings.Repeat("}", n),
		"one use": "use " + strings.Repeat("{", 5*n) + "b" + strings.Repeat("}", 5*n) + ";",
		"open":    strings.Repeat("use a::{", n),
		"params":  strings.Repeat("fn a<T, U: B<", n),
		"nested":  strings.Repeat("mod abc { use self::d; d::e();", n),
		"paths":   "use crate::" + strings.Repeat("abc::", n) + "d;",
		"types":   strings.Repeat("{ use a::*; B::c;", n) + strings.Repeat("}", n),
		"quotes":  strings.Repeat("r#\"", n) + strings.Repeat("'\\", n),
	} {
		start := time.Now()
		newRustOwners().readRustNames(body, "crate")
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %v", name, d)
		}
	}
}

func TestPHPDeclaredPackageMissingFromRootLock(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "composer.json"), `{"require":{"a/env":"1","acme/unused":"1"}}`)
	writeFile(t, filepath.Join(dir, "composer.lock"), unusedLock)
	writeFile(t, filepath.Join(dir, "api/composer.lock"), `{"packages":[{"name":"a/env","autoload":{"psr-4":{"Other\\":"src/"}}}]}`)
	writeFile(t, filepath.Join(dir, "index.php"), "<?php\nuse Dotenv\\Dotenv;\n")
	graph, err := NewPHPScanner().ScanImports(t.Context(), dir)
	if err != nil || graph.AnyPackage || !slices.Equal(graph.PossiblePackages, []string{"a/env"}) {
		t.Fatalf("possible = %v, any = %v, err = %v", graph.PossiblePackages, graph.AnyPackage, err)
	}
}

func TestPHPPossiblePackagesOfAllLockFiles(t *testing.T) {
	lock := func(namespace string) string {
		return `{"packages": [{"name": "a/env", "autoload": {"psr-4": {"` + namespace + `\\\\": "src/"}}}, {"name": "a/quiet", "autoload": {"psr-4": {"Quiet\\\\": "src/"}}}]}`
	}
	for name, tc := range map[string]struct {
		source string
		want   bool
	}{
		"root":              {"use OldEnv\\A;\n", true},
		"nested":            {"use Dotenv\\A;\n", true},
		"namespace alias":   {"namespace Example;\nuse Dotenv as Env;\nnew Env\\Factory();\n", true},
		"in the namespace":  {"namespace Dotenv;\nuse Other\\A;\nB::run();\n", true},
		"neither":           {"use Other\\A;\n", false},
		"installed package": {"use Vendored\\A;\n", false},
	} {
		dir := t.TempDir()
		for file, body := range map[string]string{
			"composer.json": "{}", "composer.lock": lock("OldEnv"), "api/composer.lock": lock("Dotenv"), "api/a.theme": "<?php\n" + tc.source,
			"vendor/x/composer.lock": lock("Vendored"),
		} {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
		}
		graph, err := NewPHPScanner().ScanImports(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if graph.AnyPackage || slices.Contains(graph.PossiblePackages, "a/env") != tc.want || slices.Contains(graph.PossiblePackages, "a/quiet") {
			t.Errorf("%s: %v, %v, want %v", name, graph.PossiblePackages, graph.AnyPackage, tc.want)
		}
	}
}

func TestPHPNamespaceBudget(t *testing.T) {
	names := map[string]bool{}
	left := collectPHPNamespaces(`A\B; A\C;`, names, 65)
	if left != 0 || len(names) != 1 || collectPHPNamespaces("namespace Other;", names, left) >= 0 {
		t.Fatalf("remaining = %d, names = %v", left, names)
	}
}

func TestRustModuleBudgetAcrossFiles(t *testing.T) {
	owners := newRustOwners()
	owners.remaining = len("crate::a") + 64
	for _, name := range []string{"a", "b"} {
		owners.add(name+".rs", owners.readRustNames("mod "+name+";", "crate"))
	}
	if _, all := owners.packages(nil); !all || owners.remaining >= 0 {
		t.Fatal("exhausted path budget allowed negative verdicts")
	}
}
