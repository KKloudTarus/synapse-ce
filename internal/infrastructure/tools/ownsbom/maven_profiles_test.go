package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

type mavenParseResult struct {
	names []string
	edges []sbom.Dependency
	notes []string
}

func (r mavenParseResult) has(name string) bool { return contains(r.names, name) }

func (r mavenParseResult) note(substr string) bool {
	for _, n := range r.notes {
		if strings.Contains(n, substr) {
			return true
		}
	}
	return false
}

// parseMavenWith runs the parser the way Generate does: with a scan root and a notes collector.
func parseMavenWith(t *testing.T, m Maven, repoRoot, projectDir, scanRoot, pom string) mavenParseResult {
	t.Helper()
	t.Setenv("MAVEN_REPO_LOCAL", repoRoot)
	path := filepath.Join(projectDir, "pom.xml")
	if err := os.WriteFile(path, []byte(pom), 0o644); err != nil {
		t.Fatal(err)
	}
	notes := &producerNotes{}
	comps, deps, err := m.Parse(withProducerNotes(context.Background(), notes), ParseInput{Dir: projectDir, Path: path, Content: []byte(pom), Root: scanRoot})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var res mavenParseResult
	for _, c := range comps {
		res.names = append(res.names, c.Name+"@"+c.Version)
	}
	sort.Strings(res.names)
	res.edges = deps
	res.notes = notes.lines()
	return res
}

// leafRepo installs leaf POMs with no dependencies of their own.
func leafRepo(t *testing.T, coords ...string) string {
	t.Helper()
	repo := t.TempDir()
	for _, c := range coords {
		parts := strings.Split(c, ":")
		writePOM(t, repo, parts[0], parts[1], parts[2], `<project><groupId>`+parts[0]+`</groupId><artifactId>`+parts[1]+`</artifactId><version>`+parts[2]+`</version></project>`)
	}
	return repo
}

func project(profiles string) string {
	return `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>base</artifactId><version>1.0</version></dependency></dependencies>
  <profiles>` + profiles + `</profiles></project>`
}

func profileDep(id, activation, artifact, version string) string {
	return `<profile><id>` + id + `</id>` + activation + `<dependencies><dependency><groupId>g</groupId><artifactId>` +
		artifact + `</artifactId><version>` + version + `</version></dependency></dependencies></profile>`
}

func TestMavenProfileActivation(t *testing.T) {
	repo := leafRepo(t, "g:base:1.0", "g:def:1.0", "g:prop:1.0", "g:other:1.0", "g:file:1.0", "g:jdk:1.0", "g:os:1.0", "g:plain:1.0")
	cases := []struct {
		name     string
		build    MavenBuildConfig
		profiles string
		files    []string // created in the project directory
		want     []string
		absent   []string
		notes    []string
	}{
		{
			name:     "activeByDefault is on when nothing else is",
			profiles: profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "def", "1.0"),
			want:     []string{"g:def@1.0"},
		},
		{
			name:  "activeByDefault is off when another profile of the POM is active",
			build: MavenBuildConfig{Properties: map[string]string{"release": "true"}},
			profiles: profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "def", "1.0") +
				profileDep("r", `<activation><property><name>release</name></property></activation>`, "prop", "1.0"),
			want:   []string{"g:prop@1.0"},
			absent: []string{"g:def@1.0"},
		},
		{
			name: "activeByDefault becomes possible when another profile may be active",
			profiles: profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "def", "1.0") +
				profileDep("j", `<activation><jdk>[17,)</jdk></activation>`, "jdk", "1.0"),
			want:  []string{"g:def@1.0", "g:jdk@1.0"},
			notes: []string{"profile d may be active", "profile j may be active (activation by JDK version"},
		},
		{
			name:     "property presence, set",
			build:    MavenBuildConfig{Properties: map[string]string{"release": "yes"}},
			profiles: profileDep("r", `<activation><property><name>release</name></property></activation>`, "prop", "1.0"),
			want:     []string{"g:prop@1.0"},
		},
		{
			name:     "property presence, unset, is inactive and stated",
			profiles: profileDep("r", `<activation><property><name>release</name></property></activation>`, "prop", "1.0"),
			absent:   []string{"g:prop@1.0"},
			notes:    []string{"profile r is inactive (property release is not set", "SYNAPSE_MAVEN_PROFILES=r"},
		},
		{
			name:     "negated property presence with the property unset is active",
			profiles: profileDep("r", `<activation><property><name>!skipExtra</name></property></activation>`, "prop", "1.0"),
			want:     []string{"g:prop@1.0"},
		},
		{
			name:     "negated property presence with the property set is inactive",
			build:    MavenBuildConfig{Properties: map[string]string{"skipExtra": "true"}},
			profiles: profileDep("r", `<activation><property><name>!skipExtra</name></property></activation>`, "prop", "1.0"),
			absent:   []string{"g:prop@1.0"},
		},
		{
			name:     "property value match",
			build:    MavenBuildConfig{Properties: map[string]string{"env": "prod"}},
			profiles: profileDep("p", `<activation><property><name>env</name><value>prod</value></property></activation>`, "prop", "1.0"),
			want:     []string{"g:prop@1.0"},
		},
		{
			name:     "property value mismatch",
			build:    MavenBuildConfig{Properties: map[string]string{"env": "dev"}},
			profiles: profileDep("p", `<activation><property><name>env</name><value>prod</value></property></activation>`, "prop", "1.0"),
			absent:   []string{"g:prop@1.0"},
		},
		{
			name:     "negated value with the property unset is active",
			profiles: profileDep("p", `<activation><property><name>env</name><value>!prod</value></property></activation>`, "prop", "1.0"),
			want:     []string{"g:prop@1.0"},
		},
		{
			name:     "negated value with a matching property is inactive",
			build:    MavenBuildConfig{Properties: map[string]string{"env": "prod"}},
			profiles: profileDep("p", `<activation><property><name>env</name><value>!prod</value></property></activation>`, "prop", "1.0"),
			absent:   []string{"g:prop@1.0"},
		},
		{
			name:     "POM properties never activate a profile",
			profiles: `<profile><id>x</id><activation><property><name>flag</name></property></activation><properties><flag>true</flag></properties></profile>` + profileDep("p", `<activation><property><name>flag</name></property></activation>`, "prop", "1.0"),
			absent:   []string{"g:prop@1.0"},
		},
		{
			name:     "a JVM or environment property is undecidable",
			profiles: profileDep("ci", `<activation><property><name>env.CI</name></property></activation>`, "prop", "1.0"),
			want:     []string{"g:prop@1.0"},
			notes:    []string{"profile ci may be active (activation by property env.CI depends on the build machine)"},
		},
		{
			name:     "file exists",
			profiles: profileDep("f", `<activation><file><exists>${basedir}/marker.txt</exists></file></activation>`, "file", "1.0"),
			files:    []string{"marker.txt"},
			want:     []string{"g:file@1.0"},
		},
		{
			name:     "file exists, relative, absent",
			profiles: profileDep("f", `<activation><file><exists>marker.txt</exists></file></activation>`, "file", "1.0"),
			absent:   []string{"g:file@1.0"},
		},
		{
			name:     "file missing, absent, is active",
			profiles: profileDep("f", `<activation><file><missing>src/legacy</missing></file></activation>`, "file", "1.0"),
			want:     []string{"g:file@1.0"},
		},
		{
			name:     "file missing, present, is inactive",
			profiles: profileDep("f", `<activation><file><missing>src/legacy</missing></file></activation>`, "file", "1.0"),
			files:    []string{"src/legacy"},
			absent:   []string{"g:file@1.0"},
		},
		{
			name:     "a file outside the scanned tree is undecidable",
			profiles: profileDep("f", `<activation><file><exists>../../outside.txt</exists></file></activation>`, "file", "1.0"),
			want:     []string{"g:file@1.0"},
			notes:    []string{"outside the scanned tree"},
		},
		{
			name:     "an absolute file path is undecidable",
			profiles: profileDep("f", `<activation><file><exists>/opt/toolchain/bin/javac</exists></file></activation>`, "file", "1.0"),
			want:     []string{"g:file@1.0"},
			notes:    []string{"absolute file path"},
		},
		{
			name:     "OS activation is undecidable",
			profiles: profileDep("w", `<activation><os><family>windows</family></os></activation>`, "os", "1.0"),
			want:     []string{"g:os@1.0"},
			notes:    []string{"profile w may be active (activation by operating system"},
		},
		{
			name:     "conditions are ANDed: a failed condition beats an undecidable one",
			profiles: profileDep("a", `<activation><jdk>17</jdk><property><name>release</name></property></activation>`, "jdk", "1.0"),
			absent:   []string{"g:jdk@1.0"},
		},
		{
			name:     "a profile with no activation needs -P",
			profiles: profileDep("plain", ``, "plain", "1.0"),
			absent:   []string{"g:plain@1.0"},
			notes:    []string{"profile plain is inactive (no activation; only an explicit -P activates it)"},
		},
		{
			name:     "explicit activation",
			build:    MavenBuildConfig{Profiles: []string{"plain"}},
			profiles: profileDep("plain", ``, "plain", "1.0"),
			want:     []string{"g:plain@1.0"},
		},
		{
			name:  "explicit deactivation beats activeByDefault and a matching condition",
			build: MavenBuildConfig{Profiles: []string{"!d", "-r"}, Properties: map[string]string{"release": "1"}},
			profiles: profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "def", "1.0") +
				profileDep("r", `<activation><property><name>release</name></property></activation>`, "prop", "1.0"),
			absent: []string{"g:def@1.0", "g:prop@1.0"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scan := t.TempDir()
			dir := filepath.Join(scan, "app")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, f := range tc.files {
				p := filepath.Join(dir, filepath.FromSlash(f))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res := parseMavenWith(t, Maven{Build: tc.build}, repo, dir, scan, project(tc.profiles))
			if !res.has("g:base@1.0") {
				t.Fatalf("the POM's own dependency must always resolve, got %v", res.names)
			}
			for _, w := range tc.want {
				if !res.has(w) {
					t.Errorf("want %s, got %v", w, res.names)
				}
			}
			for _, a := range tc.absent {
				if res.has(a) {
					t.Errorf("%s must be absent, got %v", a, res.names)
				}
			}
			for _, n := range tc.notes {
				if !res.note(n) {
					t.Errorf("want a note containing %q, got %q", n, res.notes)
				}
			}
		})
	}
}

// A possibly-active profile never overrides a determined version: its own dependency is reported beside the
// POM's, its properties do not leak into the POM's other dependencies, and the scan says both.
func TestMavenPossibleProfileReportsBothVersionsAndLeaksNoProperties(t *testing.T) {
	repo := leafRepo(t, "g:lib:1.0", "g:lib:2.0", "g:tool:3.0", "g:tool:4.0", "g:extra:5.0")
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <properties><tool.version>3.0</tool.version></properties>
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>
    <dependency><groupId>g</groupId><artifactId>tool</artifactId><version>${tool.version}</version></dependency>
  </dependencies>
  <profiles><profile><id>jdk8</id><activation><jdk>1.8</jdk></activation>
    <properties><tool.version>4.0</tool.version><extra.version>5.0</extra.version></properties>
    <dependencies>
      <dependency><groupId>g</groupId><artifactId>lib</artifactId><version>2.0</version></dependency>
      <dependency><groupId>g</groupId><artifactId>extra</artifactId><version>${extra.version}</version></dependency>
    </dependencies>
  </profile></profiles></project>`
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	for _, want := range []string{"g:lib@1.0", "g:lib@2.0", "g:tool@3.0", "g:extra@5.0"} {
		if !res.has(want) {
			t.Errorf("want %s, got %v", want, res.names)
		}
	}
	if res.has("g:tool@4.0") {
		t.Errorf("a possible profile's property must not change the POM's own dependency, got %v", res.names)
	}
	if !res.note("g:lib resolves to 1.0, or to 2.0 when g:app:1.0 profile jdk8 is active") {
		t.Errorf("both versions must be stated, got %q", res.notes)
	}
	if !res.note("overrides are not applied") {
		t.Errorf("the unapplied overrides must be stated, got %q", res.notes)
	}
}

// Profiles in the parent lineage are evaluated in their own POM and inherited: an active parent profile's
// dependencyManagement pins the child's version, and the parent's activeByDefault is not switched off by a
// profile the child activates, because the rule is per POM.
func TestMavenNestedParentProfiles(t *testing.T) {
	repo := leafRepo(t, "g:managed:1.0", "g:managed:2.0", "g:fromparent:1.0", "g:childprof:1.0")
	scan := t.TempDir()
	parent := `<project><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version><packaging>pom</packaging>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>managed</artifactId><version>1.0</version></dependency></dependencies></dependencyManagement>
  <profiles>
    <profile><id>pin</id><activation><property><name>pin2</name></property></activation>
      <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>managed</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement>
    </profile>
    <profile><id>dflt</id><activation><activeByDefault>true</activeByDefault></activation>
      <dependencies><dependency><groupId>g</groupId><artifactId>fromparent</artifactId><version>1.0</version></dependency></dependencies>
    </profile>
  </profiles></project>`
	if err := os.WriteFile(filepath.Join(scan, "pom.xml"), []byte(parent), 0o644); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(scan, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	childPOM := `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version></parent>
  <artifactId>child</artifactId>
  <dependencies><dependency><groupId>g</groupId><artifactId>managed</artifactId></dependency></dependencies>
  <profiles><profile><id>c</id><activation><property><name>pin2</name></property></activation>
    <dependencies><dependency><groupId>g</groupId><artifactId>childprof</artifactId><version>1.0</version></dependency></dependencies>
  </profile></profiles></project>`

	off := parseMavenWith(t, Maven{}, repo, child, scan, childPOM)
	if !off.has("g:managed@1.0") || !off.has("g:fromparent@1.0") || off.has("g:childprof@1.0") {
		t.Errorf("without pin2: want managed 1.0 and the parent's default profile, got %v", off.names)
	}
	on := parseMavenWith(t, Maven{Build: MavenBuildConfig{Properties: map[string]string{"pin2": "true"}}}, repo, child, scan, childPOM)
	if !on.has("g:managed@2.0") || on.has("g:managed@1.0") {
		t.Errorf("the parent's active profile must pin managed to 2.0, got %v", on.names)
	}
	if !on.has("g:childprof@1.0") {
		t.Errorf("the child's own profile must be active, got %v", on.names)
	}
	if on.has("g:fromparent@1.0") {
		t.Errorf("the parent's activeByDefault must yield to the parent's own active profile, got %v", on.names)
	}
}

// The project's .mvn/maven.config is the -P and -D every build receives, found from a module up to the scan
// root and never above it.
func TestMavenConfigFromProjectDirectory(t *testing.T) {
	repo := leafRepo(t, "g:base:1.0", "g:plain:1.0", "g:prop:1.0")
	scan := t.TempDir()
	if err := os.MkdirAll(filepath.Join(scan, ".mvn"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scan, ".mvn", "maven.config"), []byte("-B -Pplain\n-Drelease=true --threads 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(scan, "svc")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	pom := project(profileDep("plain", ``, "plain", "1.0") + profileDep("r", `<activation><property><name>release</name></property></activation>`, "prop", "1.0"))
	res := parseMavenWith(t, Maven{}, repo, module, scan, pom)
	if !res.has("g:plain@1.0") || !res.has("g:prop@1.0") {
		t.Errorf("maven.config -P and -D must apply, got %v", res.names)
	}
	// Scanning the module alone puts .mvn above the scan root, where it is not read.
	res = parseMavenWith(t, Maven{}, repo, module, module, pom)
	if res.has("g:plain@1.0") || res.has("g:prop@1.0") {
		t.Errorf("a .mvn above the scan root must not be read, got %v", res.names)
	}
}

func TestParseMavenConfigArgs(t *testing.T) {
	profiles, props := parseMavenConfigArgs(`-Pa,b --activate-profiles c -P !d --activate-profiles=e -Dx=1 -D y=2 --define z=3 --define=w "-Dq=4" -T 4`)
	if strings.Join(profiles, ",") != "a,b,c,!d,e" {
		t.Errorf("profiles = %v", profiles)
	}
	want := map[string]string{"x": "1", "y": "2", "z": "3", "w": "true", "q": "4"}
	for k, v := range want {
		if props[k] != v {
			t.Errorf("props[%s] = %q, want %q (all %v)", k, props[k], v, props)
		}
	}
}

// Explicit activation applies to the project's lineage only. Maven builds a dependency's model without the
// build's -P list, so naming a profile must not switch on the same-named profile of a library.
func TestMavenExplicitProfileDoesNotReachDependencyPOMs(t *testing.T) {
	repo := t.TempDir()
	writePOM(t, repo, "g", "lib", "1.0", `<project><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version>
  <profiles><profile><id>extra</id><dependencies><dependency><groupId>g</groupId><artifactId>libextra</artifactId><version>1.0</version></dependency></dependencies></profile>
  <profile><id>dflt</id><activation><activeByDefault>true</activeByDefault></activation><dependencies><dependency><groupId>g</groupId><artifactId>libdefault</artifactId><version>1.0</version></dependency></dependencies></profile></profiles></project>`)
	writePOM(t, repo, "g", "libextra", "1.0", `<project><groupId>g</groupId><artifactId>libextra</artifactId><version>1.0</version></project>`)
	writePOM(t, repo, "g", "libdefault", "1.0", `<project><groupId>g</groupId><artifactId>libdefault</artifactId><version>1.0</version></project>`)
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`
	res := parseMavenWith(t, Maven{Build: MavenBuildConfig{Profiles: []string{"extra"}}}, repo, t.TempDir(), "", pom)
	if res.has("g:libextra@1.0") {
		t.Errorf("-Pextra must not activate a dependency POM's profile, got %v", res.names)
	}
	if !res.has("g:libdefault@1.0") {
		t.Errorf("a dependency POM's activeByDefault profile still applies, got %v", res.names)
	}
}

// With no local repository and no fetcher, the literal floor still honours the project's own profiles.
func TestMavenLiteralFloorAppliesProfiles(t *testing.T) {
	pom := project(profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "def", "1.0") +
		profileDep("plain", ``, "plain", "1.0"))
	res := parseMavenWith(t, Maven{}, filepath.Join(t.TempDir(), "absent"), t.TempDir(), "", pom)
	if !res.has("g:base@1.0") || !res.has("g:def@1.0") || res.has("g:plain@1.0") {
		t.Errorf("literal floor = %v", res.names)
	}
	if !res.note("profile plain is inactive") {
		t.Errorf("the floor's notes must reach the scan, got %q", res.notes)
	}
}
