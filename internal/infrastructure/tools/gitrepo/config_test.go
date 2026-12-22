package gitrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The reader has to agree with git on every form a value can take.
func TestReadConfigAgreesWithGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	path := filepath.Join(t.TempDir(), "config")
	body := "\ufeff# comment\n[core]\n\tautocrlf = true ; trailing\n\tbare\n  eol=lf#x\n[Extensions] objectFormat = \"sha\"256\n" +
		"[remote \"Or\\\"i.gin\"]\n\tfetch = +refs/heads/*:refs/remotes/o/*\n\turl = \"a b  \" \t\n\tnote = one \\\n  two\\tthree\\\\\n" +
		"[branch.Main]\r\n\tmerge = refs/heads/Main\r\n[empty]\n\tvalue =\n[core] quotePath = false"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "config", "--file", path, "--null", "--list")
	cmd.Dir = filepath.Dir(path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var want []setting
	for entry := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		key, value, ok := strings.Cut(entry, "\n")
		if !ok {
			value = "true"
		}
		want = append(want, setting{key, value})
	}
	if got := readConfig(path); len(want) != 10 || !slices.Equal(got, want) {
		t.Fatalf("settings = %q\nwant %q", got, want)
	}
	for _, broken := range []string{"[core", "[a \"b]\n", "x = 1\n", "[a]\nb = \"c\n", "[a]\nb = \\q\n", "[a]\n= 1", "[a]\nb = \\", "[a \"\\"} {
		if got := parseConfig(broken); len(got) != 0 {
			t.Errorf("parseConfig(%q) = %q", broken, got)
		}
	}
}
