package sca

import (
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// bunPackageJSON declares a range, as a real project does, so a resolver that ignored bun.lock would pick
// today's newest match rather than the version Bun installed.
const bunPackageJSON = `{"name":"bunapp","version":"1.0.0","dependencies":{"lodash":"^4.17.20"}}`

// bunTextLock is a bun.lock as Bun writes it, trailing commas included, pinning the version Bun installed.
const bunTextLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "bunapp",
      "dependencies": {
        "lodash": "^4.17.20",
      },
    },
  },
  "packages": {
    "lodash": ["lodash@4.17.20", "", {}, "sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA=="],
  }
}
`

// bunBinaryLock starts the way Bun's binary lockfile does; what follows is opaque to everything but Bun.
const bunBinaryLock = "#!/usr/bin/env bun\nbun-lockfile-format-v0\n\x00\x01\x02\x03\xfa\xfb\xfc\xfd"

// A Bun project's completeness has to follow what the scan actually read. Before this, a project with a
// committed bun.lock listed no lockfile and was not confident although every component came from that
// lockfile, and a project with only bun.lockb got no word that its lockfile was never read.
func TestBunLockfileCompletenessFollowsWhatWasRead(t *testing.T) {
	t.Run("text lockfile is read and the result is confident", func(t *testing.T) {
		c := scanWithRealInventory(t, map[string]string{"package.json": bunPackageJSON, "bun.lock": bunTextLock}).Completeness
		if !slices.Contains(c.Lockfiles, "bun.lock") || !c.Confident || c.ComponentsTotal != 1 {
			t.Fatalf("completeness = %+v, want bun.lock listed, confident, one component", c)
		}
		if c.Warning != "" {
			t.Fatalf("a committed bun.lock must carry no caveat, got %q", c.Warning)
		}
	})

	t.Run("binary lockfile alone says it was not read and how to fix it", func(t *testing.T) {
		c := scanWithRealInventory(t, map[string]string{"package.json": bunPackageJSON, "bun.lockb": bunBinaryLock}).Completeness
		if c.Confident {
			t.Fatalf("completeness = %+v: nothing read bun.lockb, so the result cannot be confident", c)
		}
		if slices.Contains(c.Lockfiles, "bun.lockb") {
			t.Fatalf("lockfiles = %v: bun.lockb was not read and must not be listed as a resolving source", c.Lockfiles)
		}
		for _, want := range []string{"bun", "bun.lockb", "bun install --save-text-lockfile"} {
			if !strings.Contains(c.Warning, want) {
				t.Errorf("warning %q does not mention %q", c.Warning, want)
			}
		}
	})

	t.Run("binary lockfile beside a text one is covered by the text one", func(t *testing.T) {
		c := scanWithRealInventory(t, map[string]string{
			"package.json": bunPackageJSON, "bun.lock": bunTextLock, "bun.lockb": bunBinaryLock,
		}).Completeness
		if !slices.Contains(c.Lockfiles, "bun.lock") || !c.Confident || c.Warning != "" {
			t.Fatalf("completeness = %+v, want the text lockfile to make the result confident with no caveat", c)
		}
	})
}

// The remediation names the command that writes the text lockfile, and does not send a Bun user to the
// Maven or Gradle advice.
func TestUnresolvedRemediationForBun(t *testing.T) {
	tip := unresolvedRemediation([]string{"bun"})
	if !strings.Contains(tip, "bun install --save-text-lockfile") || !strings.Contains(tip, "bun.lock") {
		t.Errorf("bun guidance must name the command and the file to commit, got %q", tip)
	}
	if strings.Contains(tip, "mvn") || strings.Contains(tip, "gradle") {
		t.Errorf("bun guidance must not carry another ecosystem's advice, got %q", tip)
	}
	// Running Bun inside a workspace member writes the root lockfile, so the member's leftover has to go.
	if !strings.Contains(tip, "delete a leftover bun.lockb in a workspace member") {
		t.Errorf("bun guidance must name the workspace-member fix, got %q", tip)
	}
}

// Beside a lone bun.lockb the npm resolver supplies the versions. The warning names bun as unresolved, and
// also has to say the versions are npm's scan-time resolution, which only troubleshooting.md said before.
func TestUnresolvedWarningCarriesTheScanTimeResolution(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "lodash", Version: "4.18.1", PURL: "pkg:npm/lodash@4.18.1"}}}
	tests := []struct {
		name         string
		lockfiles    []string
		wantScanTime bool
	}{
		{"npm resolved the components", []string{"npm-resolved-tree"}, true},
		{"a committed lockfile supplied them", []string{"package-lock.json"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := computeCompleteness(doc, tt.lockfiles, []string{"bun"})
			if c.Confident {
				t.Fatalf("completeness = %+v: an unresolved ecosystem keeps the scan incomplete", c)
			}
			for _, want := range []string{"Unresolved build system(s) present: bun", "bun install --save-text-lockfile"} {
				if !strings.Contains(c.Warning, want) {
					t.Errorf("warning %q does not contain %q", c.Warning, want)
				}
			}
			got := strings.Contains(c.Warning, "Versions for npm were resolved at scan time")
			if got != tt.wantScanTime {
				t.Errorf("warning %q carries the scan-time sentence = %v, want %v", c.Warning, got, tt.wantScanTime)
			}
		})
	}
}
