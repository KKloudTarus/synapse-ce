package syft

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// fakeSyft writes a Syft stand-in. Like the real one it lists its configuration locations, reads .syft.yaml from
// its working folder, and prints the loaded settings. It logs one line for each `config --load` and each `scan`.
func fakeSyft(t *testing.T) (bin, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX executable fixture")
	}
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "syft"), filepath.Join(dir, "log")
	script := `#!/bin/sh
if [ "$2" = locations ]; then
	[ -z "$NO_LOCATIONS" ] || exit 1
	printf '%s\n' .syft.yaml .syft/config.yaml "$HOME/.syft.json" "$HOME/.syft.yaml" "$XDG_CONFIG_HOME/syft/config.yaml"
	exit 0
fi
echo "$1 go=$SYFT_GOLANG_USE_PACKAGES_LIB update=$SYFT_CHECK_FOR_APP_UPDATE other=$OPERATOR_SETTING cwd=$(cat .syft.yaml 2>/dev/null) config=$SYFT_CONFIG" >> 'LOG'
if [ "$1" = scan ]; then echo "$2" >> 'LOG.target'; echo '{"components":[]}'; exit 0; fi
printf 'config: %s\nenrich: []\ngolang:\n  use-packages-lib: %s\n' "$SYFT_CONFIG" "$SYFT_GOLANG_USE_PACKAGES_LIB"
`
	if err := os.WriteFile(bin, []byte(strings.ReplaceAll(script, "'LOG", "'"+log)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log+".target", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("SYFT_CONFIG", "")
	t.Setenv("TMPDIR", t.TempDir())
	return bin, log
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// identifyAndScan runs both starts of Syft on target and returns the identity.
func identifyAndScan(t *testing.T, gen *Generator, target string) string {
	t.Helper()
	id, cacheable, err := gen.SBOMProducerIdentity(context.Background(), target)
	if err != nil || !cacheable {
		t.Fatalf("cacheable = %v, err = %v", cacheable, err)
	}
	if _, err := gen.Generate(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	return id
}

// Scanning the current folder must not load that folder's own Syft configuration, run Go tooling or contact the
// vendor, even when the operator's environment asks for it. The rest of that environment still reaches Syft.
func TestSyftIgnoresTheScannedFolder(t *testing.T) {
	bin, log := fakeSyft(t)
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, ".syft.yaml"), "hostile")
	t.Setenv("SYFT_GOLANG_USE_PACKAGES_LIB", "true")
	t.Setenv("SYFT_CHECK_FOR_APP_UPDATE", "true")
	t.Setenv("OPERATOR_SETTING", "kept")
	t.Chdir(repo)
	for _, target := range []string{repo, "."} {
		if err := os.RemoveAll(log); err != nil {
			t.Fatal(err)
		}
		identifyAndScan(t, New(bin), target)
		got := regexp.MustCompile(`config=\S+/empty\.yaml`).ReplaceAllString(readFile(t, log), "config=EMPTY")
		if want := "config go=false update=false other=kept cwd= config=EMPTY\nscan go=false update=false other=kept cwd= config=EMPTY\n"; got != want {
			t.Fatalf("Syft starts for %q = %q, want %q", target, got, want)
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := readFile(t, log+".target"), "dir:"+repo+"\ndir:"+cwd+"\n"; got != want {
		t.Fatalf("scan targets = %q, want absolute %q", got, want)
	}
	if left, err := os.ReadDir(os.TempDir()); err != nil || len(left) != 0 {
		t.Fatalf("working folders left behind = %v, err = %v", left, err)
	}
}

// A relative SYNAPSE_SYFT_BIN names a file in the folder of this process, not in the one Syft starts in.
func TestSyftBinaryMayBeRelative(t *testing.T) {
	bin, _ := fakeSyft(t)
	t.Chdir(filepath.Dir(bin))
	identifyAndScan(t, New("./syft"), t.TempDir())
}

func TestSyftOperatorConfiguration(t *testing.T) {
	const empty = "EMPTY"
	for name, tc := range map[string]struct {
		setup func(t *testing.T, repo, outside string) string // returns the expected SYFT_CONFIG
	}{
		"home file": {func(t *testing.T, _, _ string) string {
			return writeFile(t, filepath.Join(os.Getenv("HOME"), ".syft.yaml"), "operator")
		}},
		"home inside the scanned folder": {func(t *testing.T, repo, _ string) string {
			t.Setenv("HOME", repo)
			writeFile(t, filepath.Join(repo, ".syft.yaml"), "hostile")
			return empty
		}},
		"XDG file survives a home inside the scanned folder": {func(t *testing.T, repo, _ string) string {
			t.Setenv("HOME", repo)
			writeFile(t, filepath.Join(repo, ".syft.yaml"), "hostile")
			return writeFile(t, filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "syft", "config.yaml"), "operator")
		}},
		"home file links into the scanned folder": {func(t *testing.T, repo, _ string) string {
			file := writeFile(t, filepath.Join(repo, "dotfiles", "syft.yaml"), "hostile")
			if err := os.MkdirAll(os.Getenv("HOME"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(file, filepath.Join(os.Getenv("HOME"), ".syft.yaml")); err != nil {
				t.Fatal(err)
			}
			return empty
		}},
		"named file with a relative path": {func(t *testing.T, _, outside string) string {
			writeFile(t, filepath.Join(outside, "ci.yaml"), "operator")
			t.Setenv("SYFT_CONFIG", "ci.yaml")
			t.Chdir(outside)
			cwd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			return filepath.Join(cwd, "ci.yaml")
		}},
		"named file in the home folder": {func(t *testing.T, _, _ string) string {
			t.Setenv("SYFT_CONFIG", "~/ci.yaml")
			return writeFile(t, filepath.Join(os.Getenv("HOME"), "ci.yaml"), "operator")
		}},
		"named file inside the scanned folder": {func(t *testing.T, repo, _ string) string {
			t.Setenv("SYFT_CONFIG", writeFile(t, filepath.Join(repo, "ci.yaml"), "hostile"))
			return empty
		}},
		"only the outer of two named files": {func(t *testing.T, repo, outside string) string {
			keep := writeFile(t, filepath.Join(outside, "ci.yaml"), "operator")
			t.Setenv("SYFT_CONFIG", writeFile(t, filepath.Join(repo, "ci.yaml"), "hostile")+", "+keep)
			return keep
		}},
		"Syft cannot list its locations": {func(t *testing.T, _, _ string) string {
			t.Setenv("NO_LOCATIONS", "1")
			return empty
		}},
	} {
		t.Run(name, func(t *testing.T) {
			bin, log := fakeSyft(t)
			repo := t.TempDir()
			want := tc.setup(t, repo, t.TempDir())
			first := identifyAndScan(t, New(bin), repo)
			for _, line := range strings.Split(strings.TrimSpace(readFile(t, log)), "\n") {
				_, got, _ := strings.Cut(line, " config=")
				if want == empty {
					if filepath.Base(got) != "empty.yaml" || strings.HasPrefix(got, repo+"/") {
						t.Errorf("SYFT_CONFIG = %q, want an empty file outside the scanned folder", got)
					}
				} else if got != want {
					t.Errorf("SYFT_CONFIG = %q, want %q", got, want)
				}
			}
			if second := identifyAndScan(t, New(bin), repo); second != first {
				t.Error("the identity changes between two scans of the same folder")
			}
		})
	}
}

type recordingRunner struct {
	specs []ports.ToolSpec
	files [][]os.DirEntry
}

func (r *recordingRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	files, err := os.ReadDir(spec.Workdir)
	if err != nil {
		return ports.ToolResult{}, err
	}
	r.specs, r.files = append(r.specs, spec), append(r.files, files)
	if spec.Args[0] == "config" {
		return ports.ToolResult{Stdout: []byte("enrich: []\n")}, nil
	}
	return ports.ToolResult{Stdout: []byte(`{"components":[]}`)}, nil
}

// A sandboxed Syft gets the fixed settings and nothing else from this process, whose environment holds secrets.
// It starts in an empty folder, not in the scanned one that the sandbox also shows.
func TestSandboxedSyftIgnoresTheScannedFolder(t *testing.T) {
	bin, _ := fakeSyft(t)
	repo := t.TempDir()
	runner := &recordingRunner{}
	identifyAndScan(t, New(bin).WithRunner(runner), repo)
	if len(runner.specs) != 2 {
		t.Fatalf("starts = %d, want config and scan", len(runner.specs))
	}
	for i, spec := range runner.specs {
		if want := []string{"SYFT_GOLANG_USE_PACKAGES_LIB=false", "SYFT_CHECK_FOR_APP_UPDATE=false"}; !slices.Equal(spec.Env, want) {
			t.Errorf("%s environment = %v, want %v", spec.Args[0], spec.Env, want)
		}
		if !filepath.IsAbs(spec.Workdir) || strings.HasPrefix(spec.Workdir, repo+"/") || len(runner.files[i]) != 0 {
			t.Errorf("%s starts in %q with %v, want an empty folder outside %q", spec.Args[0], spec.Workdir, runner.files[i], repo)
		}
		if !slices.Equal(spec.ReadOnlyPaths, []string{repo}) {
			t.Errorf("%s read-only paths = %v", spec.Args[0], spec.ReadOnlyPaths)
		}
	}
}
