package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// gemPlatformAdvisoryJSON are the report's three synthetic RubyGems advisories for nokogiri, in OSV form: one
// fixed in 1.16.5, one introduced in 1.16.5, and one that lists 1.16.4 by name.
var gemPlatformAdvisoryJSON = map[string]string{
	"GHSA-gem-fixed.json": `{"id":"GHSA-gem-fixed","modified":"2026-12-01T00:00:00Z","summary":"fixed in 1.16.5",
"affected":[{"package":{"ecosystem":"RubyGems","name":"nokogiri"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.16.5"}]}]}],
"database_specific":{"severity":"HIGH"}}`,
	"GHSA-gem-intro.json": `{"id":"GHSA-gem-intro","modified":"2026-12-01T00:00:00Z","summary":"introduced in 1.16.5",
"affected":[{"package":{"ecosystem":"RubyGems","name":"nokogiri"},
"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.16.5"}]}]}],
"database_specific":{"severity":"HIGH"}}`,
	"GHSA-gem-listed.json": `{"id":"GHSA-gem-listed","modified":"2026-12-01T00:00:00Z","summary":"lists 1.16.4",
"affected":[{"package":{"ecosystem":"RubyGems","name":"nokogiri"},"versions":["1.16.4"]}],
"database_specific":{"severity":"HIGH"}}`,
}

// gemPlatformBuilds are the locked builds of one nokogiri version across Linux (glibc and musl), macOS,
// Windows and Java, plus the plain ruby build.
var gemPlatformBuilds = []string{"", "x86_64-linux", "aarch64-linux-musl", "arm64-darwin", "x64-mingw-ucrt", "java"}

func writeGemPlatformProject(t *testing.T, dir, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var specs, platforms strings.Builder
	for _, platform := range gemPlatformBuilds {
		locked := version
		if platform != "" {
			locked += "-" + platform
			platforms.WriteString("  " + platform + "\n")
		}
		specs.WriteString("    nokogiri (" + locked + ")\n")
	}
	lock := "GEM\n  remote: https://rubygems.org/\n  specs:\n" + specs.String() +
		"\nPLATFORMS\n  ruby\n" + platforms.String() +
		"\nDEPENDENCIES\n  nokogiri (= " + version + ")\n\nBUNDLED WITH\n   2.5.6\n"
	files := map[string]string{
		"Gemfile":      "source \"https://rubygems.org\"\ngem \"nokogiri\", \"" + version + "\"\n",
		"Gemfile.lock": lock,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

type gemPlatformVuln struct {
	ID           string
	Component    string
	Version      string
	FixedVersion string
}

// TestOfflineScanMatchesGemPlatformBuildsByGemVersion is the end-to-end check for platform builds: the
// three advisories are loaded into the owned store with the real `sync-advisories`, then the real CLI scans
// a Gemfile.lock whose nokogiri is locked for several platforms. Every build must get exactly the
// advisories of its plain version, keep its own version in the report, and get the same fix.
func TestOfflineScanMatchesGemPlatformBuildsByGemVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI and needs PostgreSQL")
	}
	dsn := offlineScanDSN(t)
	bin := buildCLI(t)
	work := t.TempDir()
	advisories := filepath.Join(work, "osv")
	if err := os.MkdirAll(advisories, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range gemPlatformAdvisoryJSON {
		if err := os.WriteFile(filepath.Join(advisories, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	env := append(os.Environ(),
		"HOME="+work,
		"XDG_CACHE_HOME="+filepath.Join(work, ".cache"),
		"SYNAPSE_DB_DSN="+dsn,
		"SYNAPSE_SCAN_CACHE_ENABLED=false",
		"SYNAPSE_DETECTION_SOURCES=advisory-store",
	)
	sync := exec.Command(bin, "sync-advisories", advisories)
	sync.Env = env
	if out, err := sync.CombinedOutput(); err != nil {
		t.Fatalf("sync-advisories: %v\n%s", err, out)
	}

	want := map[string]struct {
		ids   string
		fixed string
	}{
		"1.16.5": {ids: "GHSA-GEM-INTRO"},
		"1.16.4": {ids: "GHSA-GEM-FIXED,GHSA-GEM-LISTED", fixed: "1.16.5"},
	}
	// The owned store canonicalises a GHSA id to upper case.
	for base, expected := range want {
		t.Run(base, func(t *testing.T) {
			project := filepath.Join(work, "app-"+base)
			writeGemPlatformProject(t, project, base)
			scan := exec.Command(bin, "scan", project, "--offline", "--mode", "vulnerabilities", "--json")
			scan.Env = env
			out, err := scan.Output()
			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatalf("scan: %v", err)
			}
			var report struct {
				Vulnerabilities []gemPlatformVuln `json:"vulnerabilities"`
			}
			if err := json.Unmarshal(out, &report); err != nil {
				stderr := ""
				if exitErr != nil {
					stderr = string(exitErr.Stderr)
				}
				t.Fatalf("decode --json report: %v\nstdout: %.2000s\nstderr: %.2000s", err, out, stderr)
			}
			byVersion := map[string][]string{}
			for _, v := range report.Vulnerabilities {
				if v.Component != "nokogiri" {
					continue
				}
				id := strings.ToUpper(v.ID)
				byVersion[v.Version] = append(byVersion[v.Version], id)
				if id == "GHSA-GEM-FIXED" && v.FixedVersion != expected.fixed {
					t.Errorf("nokogiri %s: fixed version %q, want %q", v.Version, v.FixedVersion, expected.fixed)
				}
			}
			for _, platform := range gemPlatformBuilds {
				version := base
				if platform != "" {
					version += "-" + platform
				}
				ids := byVersion[version]
				sort.Strings(ids)
				if got := strings.Join(ids, ","); got != expected.ids {
					t.Errorf("nokogiri %s: advisories %q, want %q (the plain %s)", version, got, expected.ids, base)
				}
				delete(byVersion, version)
			}
			if len(byVersion) != 0 {
				t.Errorf("findings on versions that are not locked builds: %v", byVersion)
			}
		})
	}
}
