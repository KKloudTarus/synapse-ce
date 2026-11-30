package ownsbom

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A possibly-active profile's dependency must not take nearest-wins from the version the build ships when
// the profile is off. The determined c@1.0 sits deeper than the conditional c@2.0, and both are reported.
func TestMavenConditionalDependencyNeverHidesADeterminedOne(t *testing.T) {
	repo := leafRepo(t, "g:c:1.0", "g:c:2.0")
	writePOM(t, repo, "g", "a", "1.0", `<project><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>c</artifactId><version>1.0</version></dependency></dependencies></project>`)
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0</version></dependency></dependencies>
  <profiles>` + profileDep("j", `<activation><jdk>[17,)</jdk></activation>`, "c", "2.0") + `</profiles></project>`
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if !res.has("g:c@1.0") || !res.has("g:c@2.0") {
		t.Fatalf("both the determined and the conditional version must be reported, got %v", res.names)
	}
	for _, e := range res.edges {
		for _, to := range e.DependsOn {
			if e.Ref == "pkg:maven/g/a@1.0" && to == "pkg:maven/g/c@2.0" {
				t.Error("a depends on c@1.0; an edge to the conditional version is false")
			}
		}
	}
}

// A conditional dependency deeper than the determined version of the same artifact can never win, so it adds
// no alternate.
func TestMavenDeeperConditionalVersionAddsNoAlternate(t *testing.T) {
	repo := leafRepo(t, "g:x:1.0", "g:x:2.0")
	writePOM(t, repo, "g", "lib", "1.0", `<project><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version>
  <profiles>`+profileDep("j", `<activation><jdk>17</jdk></activation>`, "x", "2.0")+`</profiles></project>`)
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version><dependencies>
  <dependency><groupId>g</groupId><artifactId>x</artifactId><version>1.0</version></dependency>
  <dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if res.has("g:x@2.0") {
		t.Errorf("the root's x@1.0 is nearer in every build, got %v", res.names)
	}
}

// An inherited possibly-active profile resolves against the child's effective model: Maven interpolates after
// inheritance, so the child's property wins.
func TestMavenInheritedPossibleProfileUsesChildProperties(t *testing.T) {
	repo := leafRepo(t, "g:x:1.0", "g:x:2.0", "g:base:1.0")
	writePOM(t, repo, "g", "parent", "1.0", `<project><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version>
  <properties><x.version>1.0</x.version></properties>
  <profiles><profile><id>j</id><activation><jdk>17</jdk></activation>
    <dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId><version>${x.version}</version></dependency></dependencies>
  </profile></profiles></project>`)
	pom := `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version><relativePath/></parent>
  <artifactId>app</artifactId><properties><x.version>2.0</x.version></properties>
  <dependencies><dependency><groupId>g</groupId><artifactId>base</artifactId><version>1.0</version></dependency></dependencies></project>`
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if !res.has("g:x@2.0") || res.has("g:x@1.0") {
		t.Errorf("want g:x@2.0 from the child's property, got %v", res.names)
	}
}

// A possibly-active profile that imports a BOM resolves its unversioned dependencies from it.
func TestMavenPossibleProfileImportsABOM(t *testing.T) {
	repo := leafRepo(t, "g:m:3.0", "g:base:1.0")
	writePOM(t, repo, "g", "bom", "1.0", `<project><groupId>g</groupId><artifactId>bom</artifactId><version>1.0</version>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>3.0</version></dependency></dependencies></dependencyManagement></project>`)
	pom := project(`<profile><id>j</id><activation><jdk>17</jdk></activation>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>bom</artifactId><version>1.0</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>
  <dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId></dependency></dependencies></profile>`)
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if !res.has("g:m@3.0") {
		t.Errorf("want g:m@3.0 from the profile's imported BOM, got %v %q", res.names, res.notes)
	}
}

// Ranges on a <parent> and on a BOM import resolve like any other range, and are stated when they do not.
func TestMavenParentAndImportRanges(t *testing.T) {
	repo := leafRepo(t, "g:y:1.0", "g:z:2.0")
	writePOM(t, repo, "g", "parent", "1.5", `<project><groupId>g</groupId><artifactId>parent</artifactId><version>1.5</version>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>y</artifactId><version>1.0</version></dependency></dependencies></dependencyManagement></project>`)
	writePOM(t, repo, "g", "bom", "2.1", `<project><groupId>g</groupId><artifactId>bom</artifactId><version>2.1</version>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>z</artifactId><version>2.0</version></dependency></dependencies></dependencyManagement></project>`)
	pom := `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>[1.0,2.0)</version><relativePath/></parent>
  <artifactId>app</artifactId><version>1.0</version>
  <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>bom</artifactId><version>[2.0,3.0)</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>
  <dependencies><dependency><groupId>g</groupId><artifactId>y</artifactId></dependency><dependency><groupId>g</groupId><artifactId>z</artifactId></dependency></dependencies></project>`
	meta := &metadataStub{versions: map[string][]string{"g:parent": {"1.0", "1.5", "2.0"}, "g:bom": {"2.0", "2.1", "3.0"}}}
	res := parseMavenWith(t, Maven{Fetcher: meta}, repo, t.TempDir(), "", pom)
	if !res.has("g:y@1.0") || !res.has("g:z@2.0") {
		t.Errorf("the parent and BOM ranges must resolve, got %v %q", res.names, res.notes)
	}
	off := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if !off.note("g:parent declares version range [1.0,2.0)") || !off.note("g:bom declares version range [2.0,3.0)") {
		t.Errorf("offline, both ranges must be stated, got %q", off.notes)
	}
}

// When a repository could not be asked, the versions the others list may not include the highest, so the
// range is unresolved instead of resolved to a possibly lower version.
func TestMavenRangeWithPartialMetadataIsUnresolved(t *testing.T) {
	notes := &producerNotes{}
	stub := &metadataStub{versions: map[string][]string{"g:a": {"1.0", "1.5"}}, partial: true}
	r := newRangeResolver(context.Background(), stub, nil, notes)
	if v, ok := r.resolve("g", "a", "[1.0,)"); ok {
		t.Fatalf("a partial version list must not resolve, got %q", v)
	}
	if !strings.Contains(strings.Join(notes.lines(), " "), "could not be asked") {
		t.Errorf("the reason must be stated, got %q", notes.lines())
	}
}

// The HTTP fetcher reports an incomplete answer when one repository fails, and does not cache it.
func TestFetcherVersionsReportsPartialAnswers(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	hits := 0
	answering := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte(`<metadata><versioning><versions><version>1.5</version></versions></versioning></metadata>`))
	}))
	defer answering.Close()
	f := newTestFetcher(t, "")
	repos := []MavenRepository{{ID: "internal", URL: failing.URL}, {ID: "public", URL: answering.URL}}
	for range 2 {
		_, answered, complete := f.FetchVersions(context.Background(), "g", "a", repos)
		if !answered || complete {
			t.Fatalf("answered=%v complete=%v, want answered and incomplete", answered, complete)
		}
	}
	if hits != 2 {
		t.Errorf("a partial answer must not be cached, got %d requests", hits)
	}
}

// A dependency POM's possibly-active profile that only changes properties is still stated: Maven evaluates
// JDK activation on dependency POMs too, so the build may ship another version.
func TestMavenDependencyPOMPossibleOverrideIsStated(t *testing.T) {
	repo := leafRepo(t, "g:gu:20.0")
	writePOM(t, repo, "g", "lib", "1.0", `<project><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version>
  <properties><gu.version>20.0</gu.version></properties>
  <dependencies><dependency><groupId>g</groupId><artifactId>gu</artifactId><version>${gu.version}</version></dependency></dependencies>
  <profiles><profile><id>j17</id><activation><jdk>[17,)</jdk></activation><properties><gu.version>32.0</gu.version></properties></profile></profiles></project>`)
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`
	res := parseMavenWith(t, Maven{}, repo, t.TempDir(), "", pom)
	if !res.note("g:lib:1.0 profile j17 may be active") || !res.note("overrides are not applied") {
		t.Errorf("the dependency POM's possible override must be stated, got %q", res.notes)
	}
}

// A child's own declaration, and its active profile's, replace the parent's entry for the same artifact.
func TestMavenChildDeclarationOverridesInheritedDependency(t *testing.T) {
	repo := leafRepo(t, "g:x:1.0", "g:x:2.0", "g:y:1.0", "g:z:1.0")
	writePOM(t, repo, "g", "y", "1.0", `<project><groupId>g</groupId><artifactId>y</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>z</artifactId><version>1.0</version></dependency></dependencies></project>`)
	scan := t.TempDir()
	parent := `<project><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId><version>1.0</version></dependency></dependencies></project>`
	if err := os.WriteFile(filepath.Join(scan, "pom.xml"), []byte(parent), 0o644); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(scan, "child")
	if err := os.MkdirAll(child, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, pom := range map[string]string{
		"direct": `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>child</artifactId>
  <dependencies><dependency><groupId>g</groupId><artifactId>x</artifactId><version>2.0</version></dependency>
  <dependency><groupId>g</groupId><artifactId>y</artifactId><version>1.0</version></dependency></dependencies></project>`,
		"profile": `<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>child</artifactId>
  <dependencies><dependency><groupId>g</groupId><artifactId>y</artifactId><version>1.0</version></dependency></dependencies>
  <profiles>` + profileDep("d", `<activation><activeByDefault>true</activeByDefault></activation>`, "x", "2.0") + `</profiles></project>`,
	} {
		res := parseMavenWith(t, Maven{}, repo, child, scan, pom)
		if !res.has("g:x@2.0") || res.has("g:x@1.0") {
			t.Errorf("%s: the child's x@2.0 must replace the parent's, got %v", name, res.names)
		}
	}
}

func TestProfileSelectionAcceptsPlusPrefix(t *testing.T) {
	sel := newProfileSelection(MavenBuildConfig{Profiles: []string{"+a", "!b", "-c", "d"}})
	if !sel.on["a"] || !sel.on["d"] || !sel.off["b"] || !sel.off["c"] || sel.on["+a"] {
		t.Errorf("selection = %+v", sel)
	}
}
