package grype

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// fakeGrype logs each scan. Like the real one it lists a configuration file in the home folder and reads .grype.yaml
// from its working folder.
func fakeGrype(t *testing.T) (bin, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake grype is a shell script")
	}
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "grype"), filepath.Join(dir, "log")
	script := `#!/bin/sh
if [ "$2" = locations ]; then echo "$HOME/.grype.yaml"; exit 0; fi
[ -f "${1#sbom:}" ] || exit 1
echo "app=$GRYPE_CHECK_FOR_APP_UPDATE db=$GRYPE_DB_AUTO_UPDATE dir=$GRYPE_DB_CACHE_DIR cwd=$(cat .grype.yaml 2>/dev/null) config=$(cat "$GRYPE_CONFIG")" >> '` + log + `'
echo '{"matches":[]}'
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	for _, name := range []string{"GRYPE_CONFIG", "GRYPE_DB_AUTO_UPDATE", "GRYPE_DB_CACHE_DIR"} {
		t.Setenv(name, "")
	}
	t.Setenv("GRYPE_CHECK_FOR_APP_UPDATE", "true")
	return bin, log
}

func TestGrypeStart(t *testing.T) {
	for name, tc := range map[string]struct {
		dbDir   string
		offline bool
		setup   func(t *testing.T, repo string)
		want    string
	}{
		"online":            {want: "app=false db= dir= cwd= config="},
		"offline":           {offline: true, want: "app=false db=false dir= cwd= config="},
		"relative database": {dbDir: "db", want: "app=false db=false dir=REPO/db cwd= config="},
		"operator file": {setup: func(t *testing.T, _ string) {
			write(t, filepath.Join(os.Getenv("HOME"), ".grype.yaml"), "operator")
		}, want: "app=false db= dir= cwd= config=operator"},
		"home is the scanned folder": {setup: func(t *testing.T, repo string) { t.Setenv("HOME", repo) }, want: "app=false db= dir= cwd= config="},
		"operator database setting":  {setup: func(t *testing.T, _ string) { t.Setenv("GRYPE_DB_AUTO_UPDATE", "true") }, want: "app=false db=true dir= cwd= config="},
	} {
		t.Run(name, func(t *testing.T) {
			bin, log := fakeGrype(t)
			repo, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(repo, ".grype.yaml"), "hostile")
			if tc.setup != nil {
				tc.setup(t, repo)
			}
			t.Chdir(repo)
			if _, err := New(bin, tc.dbDir).WithOffline(tc.offline).Scan(t.Context(), inventory(repo)); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(log)
			if want := strings.ReplaceAll(tc.want, "REPO", repo); err != nil || strings.TrimSpace(string(got)) != want {
				t.Fatalf("start = %q, err = %v, want %q", got, err, want)
			}
		})
	}
}

type recordingRunner struct{ spec ports.ToolSpec }

func (r *recordingRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	r.spec = spec
	return ports.ToolResult{Stdout: []byte(`{"matches":[]}`)}, nil
}

// In the sandbox nothing of this process's environment, which holds secrets, may reach Grype.
func TestSandboxedGrypeStart(t *testing.T) {
	repo, runner := t.TempDir(), &recordingRunner{}
	if _, err := New("grype", "").WithRunner(runner).WithOffline(true).Scan(t.Context(), inventory(repo)); err != nil {
		t.Fatal(err)
	}
	if want := []string{"GRYPE_CHECK_FOR_APP_UPDATE=false", "GRYPE_DB_AUTO_UPDATE=false"}; !slices.Equal(runner.spec.Env, want) {
		t.Errorf("environment = %v, want %v", runner.spec.Env, want)
	}
	if !filepath.IsAbs(runner.spec.Workdir) || strings.HasPrefix(runner.spec.Workdir, repo) {
		t.Errorf("working folder = %q", runner.spec.Workdir)
	}
}

func inventory(repo string) *sbom.SBOM {
	return &sbom.SBOM{TargetRef: repo, Components: []sbom.Component{{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0"}}}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
