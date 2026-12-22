package syft

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// fakeSyft writes a Syft stand-in that logs its Go tooling setting on every start, reports it from
// `config --load` like the real one, and returns an empty document from `scan`.
func fakeSyft(t *testing.T) (bin, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX executable fixture")
	}
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "syft"), filepath.Join(dir, "log")
	script := "#!/bin/sh\necho \"$1 $SYFT_GOLANG_USE_PACKAGES_LIB $OPERATOR_SETTING\" >> '" + log + "'\n" +
		"if [ \"$1\" = config ]; then printf 'enrich: []\\ngolang:\\n  use-packages-lib: %s\\n' \"$SYFT_GOLANG_USE_PACKAGES_LIB\"; else echo '{\"components\":[]}'; fi\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

// Syft must not run Go tooling in the scanned folder, even when the operator's environment turns it on. The rest
// of that environment still reaches Syft.
func TestSyftNeverRunsGoTooling(t *testing.T) {
	bin, log := fakeSyft(t)
	t.Setenv("SYFT_GOLANG_USE_PACKAGES_LIB", "true")
	t.Setenv("OPERATOR_SETTING", "kept")
	gen := New(bin)
	if _, cacheable, err := gen.SBOMProducerIdentity(context.Background(), t.TempDir()); err != nil || !cacheable {
		t.Fatalf("cacheable = %v, err = %v", cacheable, err)
	}
	if _, err := gen.Generate(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if want := "config false kept\nscan false kept\n"; string(got) != want {
		t.Fatalf("Syft starts = %q, want %q", got, want)
	}
}

type envRecordingRunner struct{ envs [][]string }

func (r *envRecordingRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	r.envs = append(r.envs, spec.Env)
	if spec.Args[0] == "config" {
		return ports.ToolResult{Stdout: []byte("enrich: []\n")}, nil
	}
	return ports.ToolResult{Stdout: []byte(`{"components":[]}`)}, nil
}

// A sandboxed Syft gets the same setting and nothing else from this process, whose environment holds secrets.
func TestSandboxedSyftNeverRunsGoTooling(t *testing.T) {
	bin, _ := fakeSyft(t)
	runner := &envRecordingRunner{}
	gen := New(bin).WithRunner(runner)
	if _, cacheable, err := gen.SBOMProducerIdentity(context.Background(), t.TempDir()); err != nil || !cacheable {
		t.Fatalf("cacheable = %v, err = %v", cacheable, err)
	}
	if _, err := gen.Generate(context.Background(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	want := []string{"SYFT_GOLANG_USE_PACKAGES_LIB=false"}
	if len(runner.envs) != 2 || !slices.Equal(runner.envs[0], want) || !slices.Equal(runner.envs[1], want) {
		t.Fatalf("sandbox environments = %v, want %v for config and scan", runner.envs, want)
	}
}
