package scacompose

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/capabilities"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// helperRunner answers by helper name: an exit code, or an error when the name is absent.
type helperRunner map[string]int

func (r helperRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	code, ok := r[filepath.Base(spec.Name)]
	if !ok {
		return ports.ToolResult{}, errors.New("/opt/private/helper: exec format error")
	}
	return ports.ToolResult{ExitCode: code, Stdout: []byte(`{"functions":[]}`)}, nil
}

func TestCheckHelpersReportsEachHelperAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("helper fixtures require POSIX execute bits")
	}
	const (
		passed    = "The helper passed its startup check in this API process. A worker host is not checked."
		failed    = "The helper failed its startup check in this API process."
		notFound  = "This API process did not find the helper at startup."
		noBackend = "The helper this API process found was built without its parser."
	)
	installed := func(names ...string) string {
		dir := t.TempDir()
		for _, name := range names {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	cfg := config.Config{ASTBin: "synapse-ast", SandboxEnabled: true, MisconfigEnabled: true}
	ok, off := capabilities.ReadinessAvailable, capabilities.ReadinessUnavailable
	for _, tc := range []struct {
		name   string
		path   string
		runner ports.ToolRunner
		cfg    config.Config
		want   []HelperReadiness
	}{
		{"all work", installed("synapse-ast", "helm", "kustomize"), helperRunner{"synapse-ast": 0, "helm": 0, "kustomize": 0}, cfg,
			[]HelperReadiness{{"synapse_ast", ok, passed}, {"helm", ok, passed}, {"kustomize", ok, passed}}},
		{"no parser, helm cannot run", installed("synapse-ast", "helm", "kustomize"), helperRunner{"synapse-ast": 3, "kustomize": 0}, cfg,
			[]HelperReadiness{{"synapse_ast", off, noBackend}, {"helm", off, failed}, {"kustomize", ok, passed}}},
		{"helper cannot run, kustomize missing", installed("synapse-ast", "helm"), helperRunner{"helm": 1}, cfg,
			[]HelperReadiness{{"synapse_ast", off, failed}, {"helm", off, failed}, {"kustomize", off, notFound}}},
		{"renderers never run without a sandbox", installed("helm", "kustomize"), nil,
			config.Config{ASTBin: "synapse-ast", MisconfigEnabled: true, JudgmentsEnabled: true, PythonTaintEnabled: true},
			[]HelperReadiness{{"synapse_ast", off, notFound}}},
		{"nothing uses a helper", installed(), nil, config.Config{MisconfigEnabled: true}, []HelperReadiness{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PATH", tc.path)
			if got := checkHelpers(context.Background(), tc.cfg, tc.runner); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("readiness = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestUsesASTHelperFollowsEverySwitch(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{"nothing enabled", config.Config{}, false},
		{"sandbox", config.Config{SandboxEnabled: true}, true},
		{"judgments alone", config.Config{JudgmentsEnabled: true}, false},
		{"python taint", config.Config{JudgmentsEnabled: true, PythonTaintEnabled: true}, true},
		{"javascript taint", config.Config{JudgmentsEnabled: true, JsTaintEnabled: true}, true},
		{"java taint", config.Config{JudgmentsEnabled: true, JavaTaintEnabled: true}, true},
		{"javascript reachability", config.Config{JudgmentsEnabled: true, JSReachabilityEnabled: true}, true},
		{"python reachability", config.Config{JudgmentsEnabled: true, PyReachabilityEnabled: true}, false},
		{"semantic python reachability", config.Config{JudgmentsEnabled: true, PyReachabilityEnabled: true, PySemanticReachabilityEnabled: true}, true},
		{"semantic python reachability without the first tier", config.Config{JudgmentsEnabled: true, PySemanticReachabilityEnabled: true}, false},
		{"taint without judgments", config.Config{PythonTaintEnabled: true, JsTaintEnabled: true, JavaTaintEnabled: true}, false},
	} {
		if got := UsesASTHelper(tc.cfg); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
