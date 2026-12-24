package manifestresolve

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestNoOpWithoutManifest(t *testing.T) {
	for _, eco := range []string{"composer", "gem", "poetry"} {
		comps, err := New(eco, "").Resolve(context.Background(), t.TempDir())
		if err != nil || comps != nil {
			t.Errorf("%s: no manifest must be a no-op; got %d comps err=%v", eco, len(comps), err)
		}
	}
}

func TestNoOpWhenLockfilePresent(t *testing.T) {
	cases := map[string][2]string{ // ecosystem -> {manifest, committed lockfile}
		"composer": {"composer.json", "composer.lock"},
		"gem":      {"Gemfile", "Gemfile.lock"},
		"poetry":   {"pyproject.toml", "poetry.lock"},
	}
	for eco, f := range cases {
		dir := t.TempDir()
		must(t, filepath.Join(dir, f[0]), "{}")
		must(t, filepath.Join(dir, f[1]), "{}")
		// Bad bin proves the tool is never invoked when a lockfile already exists.
		comps, err := New(eco, "/nonexistent/tool").Resolve(context.Background(), dir)
		if err != nil || comps != nil {
			t.Errorf("%s: committed lockfile must short-circuit; got %d comps err=%v", eco, len(comps), err)
		}
	}
}

func TestUnknownEcosystemIsNoOp(t *testing.T) {
	dir := t.TempDir()
	must(t, filepath.Join(dir, "whatever"), "x")
	if comps, err := New("golang", "go").Resolve(context.Background(), dir); err != nil || comps != nil {
		t.Errorf("unknown ecosystem must be a no-op; got %d comps err=%v", len(comps), err)
	}
}

func TestEcosystemLabelAndSpecs(t *testing.T) {
	for eco, want := range map[string]string{"composer": "composer", "gem": "gem", "poetry": "poetry"} {
		if got := New(eco, "").Ecosystem(); got != want {
			t.Errorf("Ecosystem() = %q, want %q", got, want)
		}
	}
	// Per-ecosystem invocation safety. composer runs on inert JSON with scripts+plugins DISABLED; poetry
	// runs on inert TOML in lock (resolve-only) mode. gem is DIFFERENT: `bundle lock` evaluates the Gemfile
	// (Ruby), so it is NOT script-isolated — its safety is the trusted-local/sandbox posture, not a flag.
	for eco, s := range specs {
		joined := strings.Join(s.args, " ")
		switch eco {
		case "composer":
			if !strings.Contains(joined, "--no-scripts") || !strings.Contains(joined, "--no-plugins") || !strings.Contains(joined, "--no-install") {
				t.Errorf("composer args must be no-scripts + no-plugins + no-install: %q", joined)
			}
		case "poetry":
			if !strings.Contains(joined, "lock") || strings.Contains(joined, "install") {
				t.Errorf("poetry args must be lock-only (no install): %q", joined)
			}
		case "gem":
			// Resolve-only (no install), but note: this does NOT make it code-isolated (Gemfile is Ruby).
			if !strings.Contains(joined, "lock") || strings.Contains(joined, "install") {
				t.Errorf("gem args must be `lock` (no install): %q", joined)
			}
		}
	}
}

func TestScrubSensitiveEnv(t *testing.T) {
	out := scrubSensitiveEnv([]string{"PATH=/x", "HOME=/h", "NPM_TOKEN=s", "AWS_SECRET_ACCESS_KEY=s", "SYNAPSE_DB_DSN=s", "GITHUB_TOKEN=s"})
	if len(out) != 2 {
		t.Errorf("only PATH+HOME must survive, got %v", out)
	}
}

func must(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// lockWriter is a tool runner that writes a lockfile where the tool would.
type lockWriter struct {
	ports.ToolRunner
	name, body string
}

func (w lockWriter) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{}, os.WriteFile(filepath.Join(spec.Workdir, w.name), []byte(w.body), 0o600)
}

// A Poetry lockfile lists one digest per artifact file, and the inventory carries the smallest of them.
func TestPoetryResolveKeepsOneChecksum(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pyproject.toml"), []byte("[tool.poetry]\nname = \"svc\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	low, high := strings.Repeat("1", 64), strings.Repeat("2", 64)
	lock := "[[package]]\nname = \"idna\"\nversion = \"3.7\"\nfiles = [\n" +
		"    {file = \"idna-3.7.whl\", hash = \"sha256:" + high + "\"},\n" +
		"    {file = \"idna-3.7.tar.gz\", hash = \"sha256:" + low + "\"},\n]\n"
	comps, err := New("poetry", "").WithRunner(lockWriter{name: "poetry.lock", body: lock}).Resolve(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := sbom.Checksum{Algorithm: "SHA256", Value: low}
	if len(comps) != 1 || len(comps[0].Checksums) != 1 || comps[0].Checksums[0] != want {
		t.Fatalf("components = %+v, want idna with only %+v", comps, want)
	}
}
