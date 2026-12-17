package api_test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	playgroundGenerator = "../web/scripts/gen-playground-fixtures.py"
	playgroundFixtures  = "../web/src/mocks/generated.ts"
)

// TestPlaygroundFixturesMatchOpenAPI regenerates the playground fallback fixtures from
// openapi.yaml and requires the committed web/src/mocks/generated.ts to match byte for byte.
// The playground promises that no route is unmocked; a spec change without a regeneration
// silently breaks that promise for every new operation.
func TestPlaygroundFixturesMatchOpenAPI(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The fixtures are platform-independent and Linux CI checks them. On Windows a CRLF
		// checkout and the python3 Store alias make the comparison meaningless.
		t.Skip("playground fixture drift guard runs on Linux and macOS")
	}
	requireCI := runtime.GOOS == "linux" && os.Getenv("CI") != ""
	python, err := exec.LookPath("python3")
	if err != nil {
		if requireCI {
			t.Fatalf("python3 is required for the playground fixture drift guard on Linux CI: %v", err)
		}
		t.Skipf("python3 not available: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", "import yaml")
	if b, err := probe.CombinedOutput(); err != nil {
		if requireCI {
			t.Fatalf("PyYAML is required for the playground fixture drift guard on Linux CI: %v\n%s", err, b)
		}
		t.Skipf("PyYAML not available: %v", err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, python, playgroundGenerator)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v\n%s", filepath.Base(playgroundGenerator), err, stderr.String())
	}

	committed, err := os.ReadFile(playgroundFixtures)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, stdout.Bytes()) {
		t.Fatalf("web/src/mocks/generated.ts differs from the generator output; run `pnpm playground:fixtures` in web/ after changing api/openapi.yaml\nfirst difference:\n%s",
			firstFixtureDiff(string(committed), stdout.String()))
	}
}

// firstFixtureDiff reports the first differing line so the failure names the drifted operation.
func firstFixtureDiff(committed, generated string) string {
	a, b := strings.Split(committed, "\n"), strings.Split(generated, "\n")
	for i := 0; i < len(a) || i < len(b); i++ {
		var got, want string
		if i < len(a) {
			got = a[i]
		}
		if i < len(b) {
			want = b[i]
		}
		if got != want {
			return "line " + strconv.Itoa(i+1) + "\n  committed: " + got + "\n  generated: " + want
		}
	}
	return "(no line difference; check trailing bytes)"
}
