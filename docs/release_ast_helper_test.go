package docs

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestReleaseArchivesCarryTheASTHelper(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".goreleaser.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Archives []struct {
			ID  string   `yaml:"id"`
			IDs []string `yaml:"ids"`
		} `yaml:"archives"`
	}
	if err := yaml.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, archive := range config.Archives {
		if !slices.Contains(archive.IDs, "synapse-cli") {
			continue
		}
		checked++
		if !slices.Contains(archive.IDs, "synapse-ast") {
			t.Errorf("archive %q ships synapse-cli without synapse-ast", archive.ID)
		}
	}
	if checked != 2 {
		t.Fatalf("checked %d archives with synapse-cli, want 2", checked)
	}
}

// TestTheActionInstallsTheASTHelperWhenTheReleaseHasIt runs the unpack lines of the action. A pinned older
// release has no helper, and its installation must keep working.
func TestTheActionInstallsTheASTHelperWhenTheReleaseHasIt(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs bash and GNU or BSD tar")
	}
	raw, err := os.ReadFile(filepath.Join("..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, unpack, found := strings.Cut(string(raw), "          members=(synapse-cli)\n")
	unpack, _, closed := strings.Cut(unpack, "        fi\n        chmod")
	if !found || !closed {
		t.Fatal("action.yml has no unpack lines for synapse-ast")
	}
	for name, members := range map[string][]string{
		"with the helper":    {"synapse-api", "synapse-ast", "synapse-cli"},
		"without the helper": {"synapse-api", "synapse-cli"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeArchive(t, filepath.Join(dir, "release.tar.gz"), members)
			command := exec.Command(bash, "-c", "set -euo pipefail\nmembers=(synapse-cli)\n"+unpack)
			command.Env = append(os.Environ(), "BIN_DIR="+dir, "asset=release.tar.gz")
			if out, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			for _, binary := range []string{"synapse-api", "synapse-ast", "synapse-cli"} {
				_, err := os.Stat(filepath.Join(dir, binary))
				if want := binary != "synapse-api" && slices.Contains(members, binary); (err == nil) != want {
					t.Errorf("%s installed=%v, want %v", binary, err == nil, want)
				}
			}
		})
	}
}

func writeArchive(t *testing.T, path string, members []string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	archive := tar.NewWriter(compressed)
	for _, name := range members {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(name))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	for _, closer := range []interface{ Close() error }{archive, compressed, file} {
		if err := closer.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
