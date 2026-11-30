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

// A committed symlink must not turn <file> activation into an oracle for files on the scanning host, and a
// committed .mvn symlink must not make the scan read a maven.config from outside the tree.
func TestMavenSymlinksDoNotEscapeTheScanRoot(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "maven.config"), []byte("-Pplain"), 0o600); err != nil {
		t.Fatal(err)
	}
	scan := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(scan, "l")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(scan, ".mvn")); err != nil {
		t.Fatal(err)
	}
	repo := leafRepo(t, "g:base:1.0", "g:file:1.0", "g:plain:1.0")
	pom := project(profileDep("f", `<activation><file><missing>l/secret.txt</missing></file></activation>`, "file", "1.0") +
		profileDep("plain", ``, "plain", "1.0"))
	res := parseMavenWith(t, Maven{}, repo, scan, scan, pom)
	// Decided against the host the answer would be "inactive", revealing the file. Undecidable keeps the
	// dependency and says why, whichever way the file is.
	if !res.has("g:file@1.0") || !res.note("outside the scanned tree") {
		t.Errorf("a symlinked path out of the tree must be undecidable, got %v %q", res.names, res.notes)
	}
	if res.has("g:plain@1.0") {
		t.Errorf("a symlinked .mvn must not be read, got %v", res.names)
	}
}

// Notes quote untrusted POM text, so a newline or terminal escape cannot reach a CI log and a note is bounded.
func TestProducerNotesAreSanitized(t *testing.T) {
	n := &producerNotes{}
	n.add("maven: g:a profile x\n::error::forged\x1b[31m" + strings.Repeat("y", 4096))
	got := n.lines()[0]
	if strings.ContainsAny(got, "\n\r\x1b") {
		t.Errorf("control characters must be removed, got %q", got[:80])
	}
	if len(got) > maxNoteBytes+3 {
		t.Errorf("a note must be bounded, got %d bytes", len(got))
	}
}

// An untrusted range of any length is refused before it is scanned.
func TestMavenRangeSpecIsBounded(t *testing.T) {
	if _, ok := parseMavenVersionRange(strings.Repeat("[1],", 100000) + "[1]"); ok {
		t.Error("a megabyte range must be refused")
	}
	if _, ok := parseMavenVersionRange("[" + strings.Repeat("1.", 100000) + "1]"); ok {
		t.Error("a single restriction with a megabyte bound must be refused")
	}
	if _, ok := parseMavenVersionRange(strings.Repeat("[1],", maxRangeRestrictions) + "[1]"); ok {
		t.Error("more restrictions than the bound must be refused")
	}
	if _, ok := parseMavenVersionRange("[1.0,1.1),[1.2,1.3),[1.4,1.5)"); !ok {
		t.Error("an ordinary multi-range must still parse")
	}
}

// Generate takes a scan-scoped fetcher and carries its warnings on the document, so the shared fetcher holds
// nothing between scans and SBOMWarnings has nothing to leak.
func TestRegistryCarriesScanFetcherWarningsOnTheDocument(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	t.Setenv("MAVEN_REPO_LOCAL", filepath.Join(t.TempDir(), "absent"))
	shared := newTestFetcher(t, "")
	reg, err := DefaultRegistryWith(RegistryOptions{MavenPOMFetcher: shared, MavenBuild: &MavenBuildConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pom := `<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>
  <repositories><repository><id>private</id><url>` + srv.URL + `</url></repository></repositories>
  <dependencies><dependency><groupId>g</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(pom), 0o644); err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(doc.Warnings, " "), "requires authentication") {
		t.Errorf("the scan's fetcher warning must be on its document, got %q", doc.Warnings)
	}
	if len(reg.SBOMWarnings()) != 0 || len(shared.Warnings()) != 0 {
		t.Errorf("the shared fetcher must hold no scan's warnings: %q %q", reg.SBOMWarnings(), shared.Warnings())
	}
}
