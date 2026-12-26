package doctor

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// helperPanelInputs is the misconfig package's helper panel: six kustomize overlays and one Helm chart, the
// same tree the misconfig tests render through configured and independent helpers.
var helperPanelInputs = filepath.Join("..", "misconfig", "testdata", "helper_panel", "inputs")

// TestHelperDeclaredSupportIsIndependent checks the declared support for each helper against every
// combination of the other two. helm, kustomize and the synapse-ast sidecar are each found, missing, or
// found but failing its check. Each helper's probe and the dimension it feeds must
// follow that helper alone, so removing or breaking one helper cannot change what another one declares.
func TestHelperDeclaredSupportIsIndependent(t *testing.T) {
	type state string
	const (
		found  state = "found"
		broken state = "broken" // on PATH, but its check fails
		gone   state = "missing"
	)
	renderers := []state{found, broken, gone}
	for _, helm := range renderers {
		for _, kustomize := range renderers {
			for _, ast := range renderers {
				name := "helm " + string(helm) + ", kustomize " + string(kustomize) + ", ast " + string(ast)
				t.Run(name, func(t *testing.T) {
					onPath := map[string]string{}
					failing := map[string]bool{}
					for tool, s := range map[string]state{"helm": helm, "kustomize": kustomize, "synapse-ast": ast} {
						if s != gone {
							onPath[tool] = "/opt/helpers/" + tool
						}
						if s == broken {
							failing["/opt/helpers/"+tool] = true
						}
					}
					rep, err := Probe(context.Background(), helperPanelInputs, Options{
						LookPath:    fakeLookPath(onPath),
						Version:     versionFailingFor(failing),
						SidecarPath: "synapse-ast",
						CheckSidecar: func(_ context.Context, path string) error {
							if failing[path] {
								return errors.New("cannot run")
							}
							return nil
						},
						JavaHomePath: filepath.Join(t.TempDir(), "missing-java-home"),
					})
					if err != nil {
						t.Fatalf("Probe: %v", err)
					}
					for tool, s := range map[string]state{"helm": helm, "kustomize": kustomize, "synapse-ast": ast} {
						if got := toolByName(rep.Tools, tool).Found; got != (s != gone) {
							t.Errorf("%s probe Found = %v, want %v", tool, got, s != gone)
						}
					}

					var missing []string
					if helm != found {
						missing = append(missing, "helm")
					}
					if kustomize != found {
						missing = append(missing, "kustomize")
					}
					misconfig := dimension(rep, "misconfig")
					if len(missing) == 0 {
						if misconfig.Status != StatusFull {
							t.Errorf("misconfig = %+v, want full with both renderers usable", misconfig)
						}
					} else {
						want := "required renderers are missing or unusable: " + strings.Join(missing, ", ")
						if misconfig.Status != StatusPartial || !strings.Contains(misconfig.Reason, want) {
							t.Errorf("misconfig = %+v, want partial naming exactly %q", misconfig, want)
						}
						if strings.Contains(misconfig.Reason, "synapse-ast") {
							t.Errorf("misconfig readiness names the AST sidecar: %q", misconfig.Reason)
						}
					}

					quality := dimension(rep, "code-quality")
					wantQuality := StatusPartial
					if ast == found {
						wantQuality = StatusFull
					}
					if quality.Status != wantQuality {
						t.Errorf("code-quality = %+v, want %s from the sidecar alone", quality, wantQuality)
					}
					if strings.Contains(quality.Reason, "helm") || strings.Contains(quality.Reason, "kustomize") {
						t.Errorf("code-quality readiness names a renderer: %q", quality.Reason)
					}
				})
			}
		}
	}
}

// TestHelperPanelDeclaresBothRenderInputs pins that doctor sees the panel's chart and overlays, so the
// matrix above exercises both renderer requirements rather than passing on a tree that needs neither.
func TestHelperPanelDeclaresBothRenderInputs(t *testing.T) {
	rep, err := Probe(context.Background(), helperPanelInputs, Options{
		LookPath:     fakeLookPath(nil),
		Version:      fakeVersion("v0"),
		SidecarPath:  "synapse-ast",
		JavaHomePath: filepath.Join(t.TempDir(), "missing-java-home"),
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	misconfig := dimension(rep, "misconfig")
	if !strings.Contains(misconfig.Reason, "helm, kustomize") {
		t.Fatalf("misconfig = %+v, want both renderers required by the panel", misconfig)
	}
}

// versionFailingFor fails the version command for the listed binary paths and answers v1 for the rest.
func versionFailingFor(failing map[string]bool) func(context.Context, string, ...string) (string, error) {
	return func(_ context.Context, path string, _ ...string) (string, error) {
		if failing[path] {
			return "", errors.New("version command failed")
		}
		return "v1", nil
	}
}
