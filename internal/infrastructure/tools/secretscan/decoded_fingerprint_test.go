package secretscan

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// rawFindings scans files in a temp dir and returns the full raw findings, fingerprint included.
func rawFindings(t *testing.T, files map[string]string) []ports.SecretRawFinding {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().ScanFiles(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanFiles: %v", err)
	}
	return report.Findings
}

// assertNoRawValue fails when a finding carries the credential in any string field. The failure message names
// the field only, so a regression cannot print the value into test logs.
func assertNoRawValue(t *testing.T, findings []ports.SecretRawFinding, secret string) {
	t.Helper()
	for _, f := range findings {
		for name, v := range map[string]string{"Match": f.Match, "Title": f.Title, "Fingerprint": f.Fingerprint, "File": f.File} {
			if strings.Contains(v, secret) {
				t.Errorf("finding %s/%s carries the raw credential in %s", f.RuleID, f.File, name)
			}
		}
	}
}

// A credential found by the decode pass carries the same fingerprint as the same credential found in plain
// text, so the finding layer can recognise every copy as one value to rotate.
func TestDecodePassFingerprintMatchesPlainCredential(t *testing.T) {
	findings := rawFindings(t, map[string]string{
		"plain.env":  "GH_TOKEN=" + ghToken + "\n",
		"b64.yaml":   "data:\n  token: " + base64.StdEncoding.EncodeToString([]byte(ghToken)) + "\n",
		"b64url.env": "GH=" + base64.RawURLEncoding.EncodeToString([]byte(ghToken)) + "\n",
		"hex.txt":    "credential = " + hex.EncodeToString([]byte(ghToken)) + "\n",
	})
	byFile := map[string]ports.SecretRawFinding{}
	for _, f := range findings {
		if f.RuleID == "github-token" {
			byFile[f.File] = f
		}
	}
	plain, ok := byFile["plain.env"]
	if !ok || plain.Fingerprint == "" {
		t.Fatalf("the plain token must be found with a fingerprint (found=%v)", ok)
	}
	if plain.Fingerprint != secretFingerprint(ghToken) {
		t.Fatalf("the plain fingerprint must be the digest of the credential")
	}
	for _, file := range []string{"b64.yaml", "b64url.env", "hex.txt"} {
		f, ok := byFile[file]
		if !ok {
			t.Errorf("%s: the encoded token must be found by the decode pass", file)
			continue
		}
		if !strings.Contains(f.Title, "-encoded)") {
			t.Errorf("%s: expected a decode-pass finding, got title %q", file, f.Title)
		}
		if f.Fingerprint == "" {
			t.Errorf("%s: a decode-pass finding must carry a fingerprint", file)
		} else if f.Fingerprint != plain.Fingerprint {
			t.Errorf("%s: the decoded credential's fingerprint must equal the plain one's", file)
		}
	}
	assertNoRawValue(t, findings, ghToken)
	assertNoRawValue(t, findings, base64.StdEncoding.EncodeToString([]byte(ghToken)))
	assertNoRawValue(t, findings, hex.EncodeToString([]byte(ghToken)))
}

// Two different credentials found by the decode pass keep different fingerprints, so the history grouping
// never merges two leaks into one.
func TestDecodePassFingerprintSeparatesDistinctCredentials(t *testing.T) {
	other := "ghp_" + strings.Repeat("Zx9Qw2", 7)
	findings := rawFindings(t, map[string]string{
		"one.yaml": "token: " + base64.StdEncoding.EncodeToString([]byte(ghToken)) + "\n",
		"two.yaml": "token: " + base64.StdEncoding.EncodeToString([]byte(other)) + "\n",
	})
	fps := map[string]string{}
	for _, f := range findings {
		if f.RuleID == "github-token" {
			fps[f.File] = f.Fingerprint
		}
	}
	if fps["one.yaml"] == "" || fps["two.yaml"] == "" {
		t.Fatalf("both encoded tokens must be found with a fingerprint, got %d", len(fps))
	}
	if fps["one.yaml"] == fps["two.yaml"] {
		t.Errorf("two different credentials must not share a fingerprint")
	}
}

// The same base64-wrapped credential committed in two files, in two commits, comes out of the history scan as
// two sightings that share one fingerprint: the key the finding layer groups history sightings by.
func TestScanHistoryDecodedSightingsShareFingerprint(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	encoded := base64.StdEncoding.EncodeToString([]byte(ghToken))

	writeFile(t, dir, "first.yaml", "data:\n  token: "+encoded+"\n")
	gitRun(t, dir, "add", "first.yaml")
	gitRun(t, dir, "commit", "-q", "-m", "first")
	firstCommit := gitOut(t, dir, "rev-parse", "HEAD")

	writeFile(t, dir, "second.yaml", "data:\n  other: x\n  token: "+encoded+"\n")
	gitRun(t, dir, "add", "second.yaml")
	gitRun(t, dir, "commit", "-q", "-m", "second")
	secondCommit := gitOut(t, dir, "rev-parse", "HEAD")

	report, err := New().ScanHistory(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanHistory: %v", err)
	}
	var sightings []ports.SecretRawFinding
	for _, f := range report.Findings {
		if f.RuleID == "github-token" {
			sightings = append(sightings, f)
		}
	}
	if len(sightings) != 2 {
		t.Fatalf("expected 2 history sightings of the encoded token, got %d", len(sightings))
	}
	commits := map[string]bool{}
	for _, f := range sightings {
		if !f.FromHistory {
			t.Errorf("%s: a history sighting must be marked FromHistory", f.File)
		}
		if f.Fingerprint == "" {
			t.Errorf("%s: a decoded history sighting must carry a fingerprint", f.File)
		}
		commits[f.Commit] = true
	}
	if !commits[firstCommit] || !commits[secondCommit] {
		t.Errorf("each sighting must be attributed to the commit that introduced its file")
	}
	if sightings[0].Fingerprint != sightings[1].Fingerprint {
		t.Errorf("two sightings of one encoded credential must share a fingerprint")
	}
	assertNoRawValue(t, report.Findings, ghToken)
	assertNoRawValue(t, report.Findings, encoded)
}
