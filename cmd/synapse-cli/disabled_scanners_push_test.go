package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestProjectPushReportsDisabledSecretAndMisconfigScanners(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer stub.Close()

	work := t.TempDir()
	t.Setenv("HOME", work)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(work, ".cache"))
	t.Setenv("SYNAPSE_SCAN_CACHE_ENABLED", "false")
	t.Setenv("SYNAPSE_DB_DSN", "")
	t.Setenv("SYNAPSE_DETECTION_SOURCES", "osv")
	t.Setenv("SYNAPSE_OSV_URL", stub.URL)
	t.Setenv("SYNAPSE_DEPSDEV_URL", stub.URL)
	t.Setenv("SYNAPSE_KEV_URL", stub.URL+"/kev")
	t.Setenv("SYNAPSE_EPSS_URL", stub.URL+"/epss")
	t.Setenv("SYNAPSE_NVD_API_URL", stub.URL+"/nvd")
	t.Setenv("SYNAPSE_NPM_RESOLVE_ENABLED", "false")
	t.Setenv("SYNAPSE_MANIFEST_RESOLVE_ENABLED", "false")

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("package app\nfunc ok() int { return 1 }\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	outcomeOf := func(t *testing.T, outcomes []scanrun.EngineOutcome, engine string) scanrun.EngineOutcome {
		t.Helper()
		for _, o := range outcomes {
			if o.Engine == engine {
				return o
			}
		}
		t.Fatalf("engine %q missing from pushed outcomes: %+v", engine, outcomes)
		return scanrun.EngineOutcome{}
	}

	cases := []struct {
		name            string
		secretEnv       string
		misconfigEnv    string
		wantSecretsExec scanrun.EngineExecution
		wantSecretsReas scanrun.EngineReason
		wantIaCExec     scanrun.EngineExecution
		wantIaCReason   scanrun.EngineReason
		serverResp      string
		wantStderr      []string
		notWantStderr   []string
	}{
		{
			name:            "all scanners on",
			secretEnv:       "true",
			misconfigEnv:    "true",
			wantSecretsExec: scanrun.EngineCompleted,
			wantSecretsReas: scanrun.ReasonNone,
			wantIaCExec:     scanrun.EngineCompleted,
			wantIaCReason:   scanrun.ReasonNone,
			serverResp:      `{"gate":{"passed":true}}`,
			wantStderr:      []string{" PASSED;"},
			notWantStderr:   []string{"INCOMPLETE", "lower bound"},
		},
		{
			name:            "secret scan off",
			secretEnv:       "false",
			misconfigEnv:    "true",
			wantSecretsExec: scanrun.EngineNotRun,
			wantSecretsReas: scanrun.ReasonNotSelected,
			wantIaCExec:     scanrun.EngineCompleted,
			wantIaCReason:   scanrun.ReasonNone,
			serverResp:      `{"gate":{"incomplete":true},"rating":{"gaps":[{"dimension":"security","missing":[{"check":"secret_scan","status":"unavailable","reason":"not_selected"}]}]}}`,
			wantStderr:      []string{" INCOMPLETE;", "secret_scan unavailable (not_selected)"},
			notWantStderr:   []string{"FAILED", "synapse-ast"},
		},
		{
			name:            "misconfig scan off",
			secretEnv:       "true",
			misconfigEnv:    "false",
			wantSecretsExec: scanrun.EngineCompleted,
			wantSecretsReas: scanrun.ReasonNone,
			wantIaCExec:     scanrun.EngineNotRun,
			wantIaCReason:   scanrun.ReasonNotSelected,
			serverResp:      `{"gate":{"incomplete":true},"rating":{"gaps":[{"dimension":"security","missing":[{"check":"misconfig_scan","status":"unavailable","reason":"not_selected"}]}]}}`,
			wantStderr:      []string{" INCOMPLETE;", "misconfig_scan unavailable (not_selected)"},
			notWantStderr:   []string{"FAILED", "synapse-ast"},
		},
		{
			name:            "both secret and misconfig off",
			secretEnv:       "false",
			misconfigEnv:    "false",
			wantSecretsExec: scanrun.EngineNotRun,
			wantSecretsReas: scanrun.ReasonNotSelected,
			wantIaCExec:     scanrun.EngineNotRun,
			wantIaCReason:   scanrun.ReasonNotSelected,
			serverResp:      `{"gate":{"incomplete":true},"rating":{"gaps":[{"dimension":"security","missing":[{"check":"secret_scan","status":"unavailable","reason":"not_selected"},{"check":"misconfig_scan","status":"unavailable","reason":"not_selected"}]}]}}`,
			wantStderr:      []string{" INCOMPLETE;", "secret_scan unavailable (not_selected)", "misconfig_scan unavailable (not_selected)"},
			notWantStderr:   []string{"FAILED", "synapse-ast"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_SECRET_SCAN_ENABLED", tc.secretEnv)
			t.Setenv("SYNAPSE_MISCONFIG_ENABLED", tc.misconfigEnv)

			var received struct {
				Result scauc.ScanResult `json:"result"`
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
					t.Errorf("decode pushed result: %v", err)
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(tc.serverResp))
			}))
			defer srv.Close()

			_, stderr, err := captureOutput(t, func() error {
				return run(root, shared.SeverityCritical, scauc.ScanModeFull, "", "", "", false, false, false, "", ports.ImagePin{}, false, true, false, "", false, false, false, false, false,
					pushTarget{server: srv.URL, token: "test-token", project: "demo"})
			})
			if err != nil {
				t.Fatalf("run: %v\nstderr:\n%s", err, stderr)
			}

			sec := outcomeOf(t, received.Result.EngineOutcomes, "secrets")
			if sec.Execution != tc.wantSecretsExec || sec.Reason != tc.wantSecretsReas {
				t.Fatalf("secrets outcome = %+v, want exec=%s reason=%s", sec, tc.wantSecretsExec, tc.wantSecretsReas)
			}
			iac := outcomeOf(t, received.Result.EngineOutcomes, "iac")
			if iac.Execution != tc.wantIaCExec || iac.Reason != tc.wantIaCReason {
				t.Fatalf("iac outcome = %+v, want exec=%s reason=%s", iac, tc.wantIaCExec, tc.wantIaCReason)
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr)
				}
			}
			for _, bad := range tc.notWantStderr {
				if strings.Contains(stderr, bad) {
					t.Errorf("stderr unexpectedly contains %q:\n%s", bad, stderr)
				}
			}
		})
	}
}

func TestReportPushNamesDisabledSecretAndMisconfigScanners(t *testing.T) {
	const body = `{"gate":{"incomplete":true},"rating":{"gaps":[{"dimension":"security","missing":[{"check":"secret_scan","status":"unavailable","reason":"not_selected"},{"check":"misconfig_scan","status":"unavailable","reason":"not_selected"}]}]}}`
	var analysis pushedAnalysis
	if err := json.Unmarshal([]byte(body), &analysis); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	reportPush(&out, analysis, "https://console.example")
	got := out.String()
	for _, want := range []string{" INCOMPLETE;", "secret_scan unavailable (not_selected)", "misconfig_scan unavailable (not_selected)"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "synapse-ast") {
		t.Errorf("unexpected synapse-ast hint in:\n%s", got)
	}
}
