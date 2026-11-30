package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type actionFile struct {
	Inputs map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Runs struct {
		Steps []struct {
			Name string `yaml:"name"`
			If   string `yaml:"if"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

// TestTheActionInstallsGrypeOnlyWhenAScanSelectsIt keeps the GitHub Action's default path free of the
// third-party scanner download: with the default input Grype is installed only when
// SYNAPSE_DETECTION_SOURCES lists it, `true` and `false` force either way, and any other value stops the job
// instead of silently skipping a source the scan asked for.
func TestTheActionInstallsGrypeOnlyWhenAScanSelectsIt(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action actionFile
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	if got := action.Inputs["install-grype"].Default; got != "auto" {
		t.Fatalf("install-grype default = %q, want auto", got)
	}
	conditions := map[string]string{}
	for _, step := range action.Runs.Steps {
		conditions[step.Name] = strings.Join(strings.Fields(step.If), " ")
	}
	want := map[string]string{
		"Check install-grype": "inputs.install-grype != 'auto' && inputs.install-grype != 'true' && inputs.install-grype != 'false'",
		"Install grype":       "inputs.install-grype == 'true' || (inputs.install-grype == 'auto' && contains(env.SYNAPSE_DETECTION_SOURCES, 'grype'))",
	}
	for name, cond := range want {
		got, ok := conditions[name]
		if !ok {
			t.Fatalf("action.yml has no %q step", name)
		}
		if got != cond {
			t.Fatalf("%q runs if %q, want %q", name, got, cond)
		}
	}
	// The value check must run before the install step can be skipped on a typo.
	order := []string{}
	for _, step := range action.Runs.Steps {
		if _, ok := want[step.Name]; ok {
			order = append(order, step.Name)
		}
	}
	if len(order) != 2 || order[0] != "Check install-grype" {
		t.Fatalf("install-grype steps run in order %v, want the check first", order)
	}
}
