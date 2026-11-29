package tests

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// renderedContainer is the part of a rendered workload this test reads.
type renderedContainer struct {
	Env []struct {
		Name      string  `yaml:"name"`
		Value     *string `yaml:"value"`
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `yaml:"name"`
			} `yaml:"secretKeyRef"`
		} `yaml:"valueFrom"`
	} `yaml:"env"`
}

type renderedObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				Containers []renderedContainer `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// secretStandIns gives every Secret-backed variable a value of the right shape. The DSNs use three
// distinct users, as the separate Secrets do in a real install.
var secretStandIns = map[string]string{
	"SYNAPSE_DB_DSN":                       "postgres://synapse_app@db.example/synapse",
	"SYNAPSE_DB_HALT_WRITER_DSN":           "postgres://synapse_halt@db.example/synapse",
	"SYNAPSE_DB_MIGRATION_DSN":             "postgres://synapse_owner@db.example/synapse",
	"SYNAPSE_API_TOKEN":                    "api-token-0123456789abcdef0123456789",
	"SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN":    "issuer-token-0123456789abcdef012345",
	"SYNAPSE_EGRESS_GRANT_SIGNING_SEED":    "Z3JhbnQtc2lnbmluZy1zZWVkLTAxMjM0NTY3ODk=",
	"SYNAPSE_EVIDENCE_SIGNING_SEED":        "ZXZpZGVuY2Utc2lnbmluZy1zZWVkLTAxMjM0NTY=",
	"SYNAPSE_FLEET_SIGNER_KEY":             "fleet-signer-key-0123456789abcdef0123",
	"SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN": "authority-token-0123456789abcdef0123",
}

// TestRenderedRolesPassStartupValidation feeds each rendered API and worker environment to the startup
// checks the binaries run before they touch the database. A chart that renders an environment the
// binary refuses (the control worker once received SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only) fails
// here instead of crash-looping after the migration ran.
func TestRenderedRolesPassStartupValidation(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed; the chart render tests cover this in CI")
	}
	chart, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	inCluster := []string{
		"--set", "execution.mode=inClusterBroker", "--set", "egressBroker.enabled=true",
		"--set", "egressBroker.grantAuthorityURL=https://grant.internal.example",
		"--set", "egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw==",
		"--set", "egressBroker.privileged=true",
	}
	production := filepath.Join(chart, "tests", "production-values.yaml")
	for _, tc := range []struct {
		name    string
		args    []string
		workers int
	}{
		{
			name: "final control topology",
			args: []string{"-f", production, "-f", filepath.Join(chart, "values-production.yaml"),
				"-f", filepath.Join(chart, "tests", "control-topology-values.yaml")},
			workers: 1,
		},
		{name: "external native without a worker", args: []string{"-f", production}},
		{name: "in-cluster execution worker", args: append([]string{"-f", production}, inCluster...), workers: 1},
		{
			name: "in-cluster control worker under the legacy owner",
			args: append(append([]string{"-f", production}, inCluster...),
				"--set", "worker.profile=control", "--set", "worker.nodeSelector=null"),
			workers: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objects := renderChart(t, chart, tc.args)
			workers := 0
			for _, obj := range objects {
				if obj.Kind != "Deployment" {
					continue
				}
				switch obj.Metadata.Labels["app.kubernetes.io/component"] {
				case "api":
					cfg := loadContainerConfig(t, obj)
					for name, check := range map[string]func() error{
						"singleton owner":   func() error { return cfg.ValidateSingletonOwner(config.ProcessRoleAPI) },
						"tool execution":    func() error { _, err := cfg.ResolveToolExecution(config.ProcessRoleAPI); return err },
						"response posture":  cfg.ValidateResponseExecutionPosture,
						"egress grant":      func() error { return cfg.ValidateEgressGrantPosture(config.ProcessRoleAPI) },
						"migration posture": cfg.ValidateMigrationPosture,
						"fleet transport":   cfg.ValidateFleetTransportPosture,
						"sandbox posture":   cfg.ValidateSandboxPosture,
					} {
						if err := check(); err != nil {
							t.Errorf("API %s: %v", name, err)
						}
					}
				case "worker":
					workers++
					cfg := loadContainerConfig(t, obj)
					for name, check := range map[string]func() error{
						"singleton owner":   func() error { return cfg.ValidateSingletonOwner(config.ProcessRoleWorker) },
						"worker profile":    cfg.ValidateWorkerProfile,
						"tool execution":    func() error { _, err := cfg.ResolveToolExecution(config.ProcessRoleWorker); return err },
						"sandbox posture":   cfg.ValidateWorkerSandboxPosture,
						"migration posture": cfg.ValidateMigrationPosture,
						"launch gate":       cfg.ValidateWorkerLaunchGate,
						"egress grant":      func() error { return cfg.ValidateEgressGrantPosture(config.ProcessRoleWorker) },
						"response dispatch": cfg.ValidateResponseExecutionDispatch,
					} {
						if err := check(); err != nil {
							t.Errorf("worker %s: %v", name, err)
						}
					}
				}
			}
			if workers != tc.workers {
				t.Fatalf("rendered %d worker Deployments, want %d", workers, tc.workers)
			}
		})
	}
}

func renderChart(t *testing.T, chart string, args []string) []renderedObject {
	t.Helper()
	cmd := exec.Command("helm", append([]string{"template", "synapse", chart, "--kube-version", "1.29.0"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr.String())
	}
	var objects []renderedObject
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var obj renderedObject
		if err := dec.Decode(&obj); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode rendered chart: %v", err)
		}
		objects = append(objects, obj)
	}
	return objects
}

// loadContainerConfig sets the container's environment, with stand-ins for Secret references, and
// loads it the way the binary does.
func loadContainerConfig(t *testing.T, obj renderedObject) config.Config {
	t.Helper()
	containers := obj.Spec.Template.Spec.Containers
	if len(containers) != 1 {
		t.Fatalf("want one container, got %d", len(containers))
	}
	for _, env := range containers[0].Env {
		switch {
		case env.Value != nil:
			t.Setenv(env.Name, *env.Value)
		case env.ValueFrom != nil && env.ValueFrom.SecretKeyRef != nil:
			value, ok := secretStandIns[env.Name]
			if !ok {
				value = "stand-in-" + strings.ToLower(env.Name)
			}
			t.Setenv(env.Name, value)
		}
	}
	return config.Load()
}
