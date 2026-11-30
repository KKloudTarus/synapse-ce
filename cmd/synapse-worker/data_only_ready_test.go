package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestMarkDataOnlyReady covers the control worker's readiness signal (#1559 section 6): a data-only role
// writes the marker, and a role that runs the launch gate never gets one without passing it.
func TestMarkDataOnlyReady(t *testing.T) {
	for _, tt := range []struct {
		profile    config.WorkerProfile
		wantMarker bool
	}{
		{config.WorkerProfileControl, true},
		{config.WorkerProfileIntegrations, true},
		{config.WorkerProfileLifecycle, true},
		{config.WorkerProfileNotifications, true},
		{config.WorkerProfileExecution, false},
		{config.WorkerProfileAll, false},
	} {
		t.Run(string(tt.profile), func(t *testing.T) {
			marker := launchReadyMarker{path: filepath.Join(t.TempDir(), "launch-gate.ready")}
			err := markDataOnlyReady(tt.profile, marker)
			if (err == nil) != tt.wantMarker {
				t.Fatalf("markDataOnlyReady() = %v, want error %t", err, !tt.wantMarker)
			}
			raw, statErr := os.ReadFile(marker.path)
			if (statErr == nil) != tt.wantMarker {
				t.Fatalf("marker present = %t, want %t", statErr == nil, tt.wantMarker)
			}
			// The marker must not claim a gate passed when none ran.
			if tt.wantMarker && !strings.HasPrefix(string(raw), "ready; launch gate not applicable") {
				t.Fatalf("data-only marker = %q", raw)
			}
		})
	}
	if err := markDataOnlyReady(config.WorkerProfileControl, launchReadyMarker{}); err != nil {
		t.Fatalf("an unset marker path must be a no-op: %v", err)
	}
}

// TestDataOnlyRolesMarkReadyBeforeClaiming pins the wiring: every data-only role's runtime start in
// main.go is preceded by the marker write. A data-only branch added without it would leave a control
// pod that never passes its startupProbe.
func TestDataOnlyRolesMarkReadyBeforeClaiming(t *testing.T) {
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	marks, starts := 0, 0
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "runWorkerRuntime(") {
			starts++
		}
		if trimmed != "markDataOnlyRoleReady()" {
			continue
		}
		marks++
		if i+1 >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "runWorkerRuntime(") {
			t.Errorf("main.go:%d marks ready without starting the runtime on the next line", i+1)
		}
	}
	// Exactly two runtime starts run behind the launch gate: the execution role and the all role.
	// Every other start belongs to a data-only role and must be marked, so a new data-only branch
	// that forgets the marker changes the count.
	const gatedStarts = 2
	if marks != starts-gatedStarts {
		t.Fatalf("main.go has %d runtime starts and %d data-only ready marks, want %d marks", starts, marks, starts-gatedStarts)
	}
	if marks != 4 {
		t.Fatalf("main.go marks %d data-only roles ready, want 4 (notifications, lifecycle, integrations, control)", marks)
	}
}
