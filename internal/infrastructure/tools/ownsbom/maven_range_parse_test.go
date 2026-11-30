package ownsbom

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rangeProject depends on lib through a range, and on mid, whose own POM declares a range on deep. The
// project also manages pinned through a range.
const rangeProject = `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencyManagement><dependencies>
    <dependency><groupId>g</groupId><artifactId>pinned</artifactId><version>[2.0,3.0)</version></dependency>
    <dependency><groupId>g</groupId><artifactId>steered</artifactId><version>[2.0,3.0)</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>g</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency>
    <dependency><groupId>g</groupId><artifactId>mid</artifactId><version>1.0</version></dependency>
    <dependency><groupId>g</groupId><artifactId>pinned</artifactId></dependency>
  </dependencies></project>`

func rangeRepo(t *testing.T) string {
	repo := leafRepo(t, "g:lib:1.9.3", "g:deep:4.2", "g:pinned:2.7", "g:steered:1.0", "g:steered:2.5")
	// mid declares steered at a literal 1.0, and the project's managed range overrides it: the managed range
	// decides, and offline it is unresolved rather than replaced by mid's 1.0.
	writePOM(t, repo, "g", "mid", "1.0", `<project><groupId>g</groupId><artifactId>mid</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>deep</artifactId><version>(,5.0)</version></dependency>
  <dependency><groupId>g</groupId><artifactId>steered</artifactId><version>1.0</version></dependency></dependencies></project>`)
	return repo
}

// Online, every range resolves to the highest published version it contains, and the edge into the
// component keeps the declared range as provenance.
func TestMavenRangesResolveAgainstMetadata(t *testing.T) {
	meta := &metadataStub{versions: map[string][]string{
		"g:lib":     {"0.9", "1.0", "1.9.3", "2.0"},
		"g:deep":    {"4.0", "4.2", "5.0"},
		"g:pinned":  {"1.9", "2.7", "3.0"},
		"g:steered": {"1.0", "2.5", "3.0"},
	}}
	res := parseMavenWith(t, Maven{Fetcher: meta}, rangeRepo(t), t.TempDir(), "", rangeProject)
	for _, want := range []string{"g:lib@1.9.3", "g:mid@1.0", "g:deep@4.2", "g:pinned@2.7", "g:steered@2.5"} {
		if !res.has(want) {
			t.Errorf("want %s, got %v", want, res.names)
		}
	}
	ranges := map[string]string{}
	for _, e := range res.edges {
		for to, r := range e.RequestedRanges {
			ranges[e.Ref+" -> "+to] = r
		}
	}
	for edge, want := range map[string]string{
		"pkg:maven/g/app@1.0 -> pkg:maven/g/lib@1.9.3":   "[1.0,2.0)",
		"pkg:maven/g/app@1.0 -> pkg:maven/g/pinned@2.7":  "[2.0,3.0)",
		"pkg:maven/g/mid@1.0 -> pkg:maven/g/deep@4.2":    "(,5.0)",
		"pkg:maven/g/mid@1.0 -> pkg:maven/g/steered@2.5": "[2.0,3.0)",
	} {
		if ranges[edge] != want {
			t.Errorf("edge %s must carry the declared range %q, got %q (all %v)", edge, want, ranges[edge], ranges)
		}
	}
	if len(res.notes) != 0 {
		t.Errorf("resolved ranges are not notes, got %q", res.notes)
	}
}

// Offline, no range resolves and none is guessed: the lower bound is never emitted, the component is absent,
// and each unresolved range is stated. A hard pin still resolves.
func TestMavenRangesOfflineAreUnresolved(t *testing.T) {
	pom := strings.Replace(rangeProject, `<artifactId>mid</artifactId><version>1.0</version>`,
		`<artifactId>mid</artifactId><version>[1.0]</version>`, 1)
	res := parseMavenWith(t, Maven{}, rangeRepo(t), t.TempDir(), "", pom)
	if !res.has("g:mid@1.0") {
		t.Errorf("a hard pin needs no metadata, got %v", res.names)
	}
	for _, name := range res.names {
		if strings.HasPrefix(name, "g:lib@") || strings.HasPrefix(name, "g:deep@") || strings.HasPrefix(name, "g:pinned@") || strings.HasPrefix(name, "g:steered@") {
			t.Errorf("an offline range must not resolve, got %s", name)
		}
	}
	for _, want := range []string{"g:lib declares version range [1.0,2.0)", "g:deep declares version range (,5.0)", "g:pinned declares version range [2.0,3.0)", "g:steered declares version range [2.0,3.0)"} {
		if !res.note(want) {
			t.Errorf("want a note %q, got %q", want, res.notes)
		}
	}
}

// The literal floor resolves a direct range too when it is the result that stands.
func TestMavenLiteralFloorResolvesRanges(t *testing.T) {
	meta := &metadataStub{versions: map[string][]string{"g:lib": {"1.0", "1.4"}}}
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1.0</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency></dependencies></project>`
	absent := filepath.Join(t.TempDir(), "absent")
	res := parseMavenWith(t, Maven{Fetcher: meta}, absent, t.TempDir(), "", pom)
	if !res.has("g:lib@1.4") {
		t.Errorf("want g:lib@1.4, got %v", res.names)
	}
	res = parseMavenWith(t, Maven{}, absent, t.TempDir(), "", pom)
	if len(res.names) != 0 || !res.note("g:lib declares version range") {
		t.Errorf("offline floor: names %v notes %q", res.names, res.notes)
	}
}

// Notes belong to one generation. A long-running server reuses the registry, so the second scan of a
// project with no ranges must not inherit the first scan's unresolved coordinates.
func TestRegistryNotesArePerGeneration(t *testing.T) {
	t.Setenv("MAVEN_REPO_LOCAL", filepath.Join(t.TempDir(), "absent"))
	reg, err := DefaultRegistryWith(RegistryOptions{MavenBuild: &MavenBuildConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	withRange := t.TempDir()
	if err := os.WriteFile(filepath.Join(withRange, "pom.xml"), []byte(`<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>[1.0,2.0)</version></dependency></dependencies></project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "pom.xml"), []byte(`<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	first, err := reg.Generate(t.Context(), withRange)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Warnings) != 1 || !strings.Contains(first.Warnings[0], "g:lib declares version range [1.0,2.0)") {
		t.Fatalf("first generation warnings = %q", first.Warnings)
	}
	second, err := reg.Generate(t.Context(), clean)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Warnings) != 0 {
		t.Errorf("the second generation must not carry the first's notes, got %q", second.Warnings)
	}
}

func TestProducerNotesAreBounded(t *testing.T) {
	n := &producerNotes{}
	for i := range maxProducerNotes + 5 {
		n.add(strings.Repeat("x", i+1))
	}
	n.add("x") // a duplicate is not counted twice
	lines := n.lines()
	if len(lines) != maxProducerNotes+1 || !strings.HasPrefix(lines[len(lines)-1], "5 further") {
		t.Errorf("got %d lines ending %q", len(lines), lines[len(lines)-1])
	}
	var nilNotes *producerNotes
	nilNotes.add("ignored")
	if nilNotes.lines() != nil {
		t.Error("a nil collector holds nothing")
	}
}
