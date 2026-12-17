package rulecatalog

import (
	"bytes"
	"context"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLangPackGeneratedCodeMatchesSpecs regenerates the language packs from
// scripts/langpack/specs_*.py and requires the committed Go to match byte for byte. A hand edit
// to a generated file (as happened to python-redundant-u-prefix in #1639) is lost on the next
// regeneration, so it must be made in the spec instead.
func TestLangPackGeneratedCodeMatchesSpecs(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The generated files are platform-independent and Linux CI checks them. On Windows a
		// CRLF checkout and the python3 Store alias make the comparison meaningless.
		t.Skip("language-pack drift guard runs on Linux and macOS")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		if runtime.GOOS == "linux" && os.Getenv("CI") != "" {
			t.Fatalf("python3 is required for the language-pack drift guard on Linux CI: %v", err)
		}
		t.Skipf("python3 not available: %v", err)
	}

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, filepath.Join(root, "scripts", "langpack", "genrules.py"), "--out-dir", out)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("genrules.py --out-dir: %v\n%s", err, b)
	}

	for _, tc := range []struct {
		generated string
		committed string
	}{
		{"patterns_langpack.go", filepath.Join("internal", "infrastructure", "tools", "sast", "patterns_langpack.go")},
		{"langpacks.go", filepath.Join("internal", "infrastructure", "rulecatalog", "langpacks.go")},
	} {
		t.Run(tc.generated, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(out, tc.generated))
			if err != nil {
				t.Fatal(err)
			}
			want, err := format.Source(raw)
			if err != nil {
				t.Fatalf("format generated %s: %v", tc.generated, err)
			}
			got, err := os.ReadFile(filepath.Join(root, tc.committed))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%s differs from genrules.py output; edit scripts/langpack/specs_*.py and rerun `python3 scripts/langpack/genrules.py`\nfirst difference:\n%s",
					tc.committed, firstDiff(string(got), string(want)))
			}
		})
	}
}

// firstDiff reports the first differing line so the failure names the drifted rule.
func firstDiff(committed, generated string) string {
	a, b := strings.Split(committed, "\n"), strings.Split(generated, "\n")
	for i := 0; i < len(a) || i < len(b); i++ {
		var la, lb string
		if i < len(a) {
			la = a[i]
		}
		if i < len(b) {
			lb = b[i]
		}
		if la != lb {
			return "line " + strconv.Itoa(i+1) + "\n  committed: " + la + "\n  generated: " + lb
		}
	}
	return "(no line difference)"
}
