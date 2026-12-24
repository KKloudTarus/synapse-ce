package anchore

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeTool lists two configuration locations in the home folder and prints how it was started.
func fakeTool(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake tool is a shell script")
	}
	bin := filepath.Join(t.TempDir(), "tool")
	script := "#!/bin/sh\nif [ \"$2\" = locations ]; then printf '%s\\n' .tool.yaml \"$HOME/.tool.yaml\" \"$HOME/.tool/config.yaml\"; [ -z \"$LATE\" ] || echo late > \"$HOME/.tool.yaml\"; exit 0; fi\n" +
		"echo \"$TOOL_CONFIG\"; pwd; echo \"$TMPDIR\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOOL_CONFIG", "")
	return bin
}

func runTool(t *testing.T, bin, scanned string) (config, cwd, tmp string) {
	t.Helper()
	dir, err := WorkFolder("tool")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	res, err := Run(t.Context(), "tool", bin, dir, scanned, nil, "scan")
	if err != nil {
		t.Fatalf("%v: %s", err, res.Stderr)
	}
	lines := strings.Split(string(res.Stdout), "\n")
	for _, file := range strings.Split(lines[0], ",") {
		if _, err := os.Stat(file); !filepath.IsAbs(file) || err != nil {
			t.Errorf("configuration file %q: err = %v, want an existing absolute path", file, err)
		}
	}
	return lines[0], lines[1], lines[2]
}

func TestBothHomeFilesStay(t *testing.T) {
	bin, home := fakeTool(t), t.TempDir()
	t.Setenv("HOME", home)
	one, two := filepath.Join(home, ".tool.yaml"), filepath.Join(home, ".tool", "config.yaml")
	if err := os.Mkdir(filepath.Dir(two), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{one, two} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if config, _, _ := runTool(t, bin, t.TempDir()); config != one+","+two {
		t.Fatalf("configuration = %q", config)
	}
}

// The scanned folder may change during the scan, so the tool must not search for files after the check.
func TestLateFileIsNotLoaded(t *testing.T) {
	bin, repo := fakeTool(t), t.TempDir()
	t.Setenv("HOME", repo)
	t.Setenv("LATE", "1")
	if config, _, _ := runTool(t, bin, repo); filepath.Base(config) != "empty.yaml" {
		t.Fatalf("configuration = %q, want the empty file", config)
	}
}

func TestRelativeTemporaryFolder(t *testing.T) {
	bin, parent := fakeTool(t), t.TempDir()
	t.Setenv("HOME", t.TempDir())
	t.Chdir(parent)
	if err := os.Mkdir("tmp", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", "tmp")
	_, cwd, tmp := runTool(t, bin, t.TempDir())
	if !filepath.IsAbs(tmp) || filepath.Dir(cwd) != tmp {
		t.Fatalf("working folder = %q, TMPDIR = %q", cwd, tmp)
	}
}

func TestInsideFolderFollowsEveryLink(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, home := filepath.Join(root, "repo"), filepath.Join(root, "home")
	for _, dir := range []string{filepath.Join(repo, "sub"), home} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outside := filepath.Join(home, "real.yaml")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, link := range [][2]string{ // target, name
		{outside, filepath.Join(repo, "back.yaml")},
		{filepath.Join(repo, "back.yaml"), filepath.Join(home, "through.yaml")},
		{home, filepath.Join(repo, "sub", "home")},
		{filepath.Join(repo, "sub", "home"), filepath.Join(home, "dir")},
		{"real.yaml", filepath.Join(home, "plain.yaml")},
		{"../home/plain.yaml", filepath.Join(home, "twice.yaml")},
		{"loop.yaml", filepath.Join(home, "loop.yaml")},
	} {
		if err := os.Symlink(link[0], link[1]); err != nil {
			t.Skip("symbolic links are not available")
		}
	}
	for path, want := range map[string]bool{
		"real.yaml": false, "plain.yaml": false, "twice.yaml": false, "missing.yaml": false,
		"through.yaml": true, "dir/real.yaml": true, "loop.yaml": true, "../repo/sub/x.yaml": true,
	} {
		if got := insideFolder(filepath.Join(home, filepath.FromSlash(path)), repo); got != want {
			t.Errorf("insideFolder(%s) = %v, want %v", path, got, want)
		}
	}
	if insideFolder(outside, "") {
		t.Error("no scanned folder, but the file counts as inside")
	}
}
