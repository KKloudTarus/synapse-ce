package secretscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// scanText scans one file and returns the full findings, so a test can check the line and the identity.
func scanText(t *testing.T, name, body string) []ports.SecretRawFinding {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := New().ScanFiles(context.Background(), dir)
	if err != nil {
		t.Fatalf("ScanFiles: %v", err)
	}
	return report.Findings
}

func linesOf(findings []ports.SecretRawFinding, rule string) []int {
	var lines []int
	for _, f := range findings {
		if f.RuleID == rule {
			lines = append(lines, f.Line)
		}
	}
	return lines
}

// requireWholeValue checks that rule reported value once, as one complete credential, and that no part of it is
// shown.
func requireWholeValue(t *testing.T, findings []ports.SecretRawFinding, rule, value string, line int) {
	t.Helper()
	if got := linesOf(findings, rule); len(got) != 1 || got[0] != line {
		t.Fatalf("%s lines = %v, want [%d]", rule, got, line)
	}
	for _, f := range findings {
		if f.RuleID != rule {
			continue
		}
		if f.Fingerprint != secretFingerprint(value) {
			t.Errorf("%s did not capture the whole value", rule)
		}
		if strings.Trim(f.Match, "*") != "" {
			t.Errorf("%s shows part of the value: %q", rule, f.Match)
		}
	}
}

func findingKeys(findings []ports.SecretRawFinding) string {
	keys := make([]string, 0, len(findings))
	for _, f := range findings {
		keys = append(keys, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	slices.Sort(keys)
	return "[" + strings.Join(keys, " ") + "]"
}

func TestHighEntropyAdjacentTokens(t *testing.T) {
	tokens := make([]string, 6)
	for i := range tokens {
		tokens[i] = highEntropyLine(i)
	}
	for name, tc := range map[string]struct{ body, want string }{
		"adjacent lines":            {strings.Join(tokens, "\n") + "\n", "[1 2 3 4 5 6]"},
		"last line without a break": {strings.Join(tokens, "\n"), "[1 2 3 4 5 6]"},
		"windows line breaks":       {strings.Join(tokens, "\r\n") + "\r\n", "[1 2 3 4 5 6]"},
		"empty lines between":       {strings.Join(tokens, "\n\n") + "\n", "[1 3 5 7 9 11]"},
		"after a hash on the line":  {syntheticHex(64) + "," + tokens[0] + "\n", "[1]"},
		"too long to be a token":    {tokens[0] + tokens[1] + "\n" + tokens[2] + "\n", "[2]"},
	} {
		if got := fmt.Sprint(linesOf(scanText(t, "list.txt", tc.body), "generic-high-entropy")); got != tc.want {
			t.Errorf("%s: lines = %s, want %s", name, got, tc.want)
		}
	}
}

func TestHistoryReportsAdjacentTokens(t *testing.T) {
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q")
	body := highEntropyLine(1) + "\n" + highEntropyLine(2) + "\n" + highEntropyLine(3) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "list.txt"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, dir, "add", "list.txt")
	gitRun(t, dir, "commit", "-q", "-m", "add list")
	report, err := New().ScanHistory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(linesOf(report.Findings, "generic-high-entropy")); got != "[1 2 3]" {
		t.Errorf("lines = %s, want [1 2 3]", got)
	}
}

// puttyKey builds a key file whose bodies are 64-character lines with a shorter last one, as PuTTY writes them.
func puttyKey(version, publicLines, privateLines int) string {
	half := func(name string, n int) string {
		body := synthBody(name, 64*(n-1)+40, alnum+"+/")
		out := fmt.Sprintf("%s-Lines: %d\n", name, n)
		for ; len(body) > 64; body = body[64:] {
			out += body[:64] + "\n"
		}
		return out + body + "\n"
	}
	return fmt.Sprintf("PuTTY-User-Key-File-%d: ssh-rsa\nEncryption: none\nComment: fixture\n", version) +
		half("Public", publicLines) + half("Private", privateLines) + "Private-MAC: " + syntheticHex(40) + "\n"
}

func TestPuTTYKeyIsReportedOnce(t *testing.T) {
	key := puttyKey(2, 6, 14)
	for name, body := range map[string]string{
		"unix":           key,
		"windows":        strings.ReplaceAll(key, "\n", "\r\n"),
		"version 3":      puttyKey(3, 2, 1),
		"in a yaml file": "key: |\n  " + strings.ReplaceAll(key, "\n", "\n  "),
	} {
		got := scanText(t, "id.ppk", body)
		if len(got) != 1 || got[0].RuleID != "putty-private-key" {
			t.Errorf("%s: want one putty-private-key finding, got %s", name, findingKeys(got))
		}
	}
}

// Masking a key body must not hide a credential around it, even when the stated line count is too large.
func TestPuTTYKeyDoesNotHideOtherSecrets(t *testing.T) {
	key := puttyKey(2, 6, 14)
	loose := highEntropyLine(9)
	lines := strings.Count(key, "\n")
	for name, tc := range map[string]struct {
		body string
		line int
	}{
		"before":                {loose + "\n" + key, 1},
		"after":                 {key + loose + "\n", lines + 1},
		"wrong count":           {strings.Replace(key, "Private-Lines: 14", "Private-Lines: 900", 1) + loose + "\n", lines + 1},
		"key without a trailer": {strings.Split(strings.Replace(key, "Private-Lines: 14", "Private-Lines: 900", 1), "Private-MAC")[0] + loose + "\n", lines},
	} {
		got := scanText(t, "keys.txt", tc.body)
		if want := []int{tc.line}; fmt.Sprint(linesOf(got, "generic-high-entropy")) != fmt.Sprint(want) || len(got) != 2 {
			t.Errorf("%s: want the key and the token on line %d, got %s", name, tc.line, findingKeys(got))
		}
	}
	// Only a header that the key rule reports starts a key, and a key ends with its private half.
	list := strings.Repeat(synthBody("list", 64, alnum)+"\n", 3)
	fake := "PuTTY-User-Key-File-x: ssh-rsa\nPrivate-Lines: 3\n" + list
	if got := findingKeys(scanText(t, "keys.txt", fake)); got != "[generic-high-entropy:3 generic-high-entropy:4 generic-high-entropy:5]" {
		t.Errorf("not a key: got %s", got)
	}
	if got := linesOf(scanText(t, "keys.txt", key+"Public-Lines: 3\n"+list), "generic-high-entropy"); len(got) != 3 {
		t.Errorf("list after a key: got lines %v, want three", got)
	}
	both := scanText(t, "keys.txt", key+"password = \""+highEnt+"\"\n"+puttyKey(3, 2, 2))
	if got := findingKeys(both); got != fmt.Sprintf("[generic-secret:%d putty-private-key:1 putty-private-key:%d]", lines+1, lines+2) {
		t.Errorf("two keys and a password: got %s", got)
	}
}
