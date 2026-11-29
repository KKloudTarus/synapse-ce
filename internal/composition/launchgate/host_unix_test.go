//go:build !windows

package launchgate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/sandboxcheck"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// fakeHelper writes a shell script standing in for synapse-sandbox-check or systemctl. It records
// its argv one per line so the test can prove the gate passed an argv array.
func fakeHelper(t *testing.T, stdout string, exit int) (bin, argvFile string) {
	t.Helper()
	dir := t.TempDir()
	argvFile = filepath.Join(dir, "argv")
	payload := filepath.Join(dir, "stdout")
	if err := os.WriteFile(payload, []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + argvFile + "'\ncat '" + payload + "'\necho summary >&2\nexit " + string(rune('0'+exit)) + "\n"
	bin = filepath.Join(dir, "helper")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, argvFile
}

func readArgv(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func TestHelperConformance(t *testing.T) {
	exact, err := json.Marshal(exactReport())
	if err != nil {
		t.Fatal(err)
	}
	failing := exactReport()
	failing.Checks[1].Status = "fail"
	failed, err := json.Marshal(failing)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		stdout  string
		exit    int
		wantErr string
		exact   bool
	}{
		{name: "passing suite", stdout: string(exact), exact: true},
		{name: "failing suite returns its report with the exit error", stdout: string(failed), exit: 1, wantErr: "exited 1"},
		{name: "passing report with a non-zero exit is an error", stdout: string(exact), exit: 1, wantErr: "exited 1"},
		{name: "unavailable sandbox writes no report", stdout: "", exit: 3, wantErr: "exited 3: summary"},
		{name: "garbage output", stdout: "not json", wantErr: "decode conformance report"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bin, argvFile := fakeHelper(t, tt.stdout, tt.exit)
			report, err := HelperConformance{}.Run(context.Background(), bin)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Run() error = %v, want %q", err, tt.wantErr)
				}
				if tt.stdout != "" && strings.HasPrefix(tt.stdout, "{") && len(report.Checks) == 0 {
					t.Fatal("a decoded report must be returned with the exit error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}
			if got := strings.Join(readArgv(t, argvFile), " "); got != "-mode=full -strict -output=- -ready-wait=0s" {
				t.Fatalf("argv = %q", got)
			}
			if gotExact := sandboxcheck.Exact(report) == nil; gotExact != tt.exact {
				t.Fatalf("exact = %t, want %t", gotExact, tt.exact)
			}
		})
	}
}

func TestHelperConformanceRefusesRelativeBin(t *testing.T) {
	if _, err := (HelperConformance{}).Run(context.Background(), "synapse-sandbox-check"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("Run() error = %v, want absolute-path refusal", err)
	}
}

func TestSystemctlUnitsPassesUnitAfterDoubleDash(t *testing.T) {
	bin, argvFile := fakeHelper(t, "active\n", 0)
	state, err := SystemctlUnits{Path: bin}.ActiveState(context.Background(), "synapse-egress-broker.service")
	if err != nil || state != "active" {
		t.Fatalf("ActiveState() = %q, %v", state, err)
	}
	if got := strings.Join(readArgv(t, argvFile), " "); got != "show --property=ActiveState --value -- synapse-egress-broker.service" {
		t.Fatalf("argv = %q", got)
	}
}

func TestSystemctlUnitsReportsFailure(t *testing.T) {
	bin, _ := fakeHelper(t, "", 1)
	if _, err := (SystemctlUnits{Path: bin}).ActiveState(context.Background(), "x.service"); err == nil {
		t.Fatal("ActiveState() error = nil, want the systemctl failure")
	}
}

// TestSandboxRunsTheHashedPath closes the verify-then-exec gap: the helper is configured through a
// symlink, and the gate must execute the resolved file it hashed, never the symlink again.
func TestSandboxRunsTheHashedPath(t *testing.T) {
	g := passingGate(t)
	link := filepath.Join(t.TempDir(), "sandbox-check-link")
	if err := os.Symlink(g.SandboxBin, link); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.EvalSymlinks(g.SandboxBin)
	if err != nil {
		t.Fatal(err)
	}
	g.Dependencies[0].Path = link
	g.SandboxBin = link
	var ran string
	g.Sandbox = fakeSandbox{report: exactReport(), bin: &ran}
	if err := g.Run(context.Background()).Err(); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if ran != target {
		t.Fatalf("helper executed at %q, want the hashed path %q", ran, target)
	}
}

func TestNewRequiresUnitsForProductionUnderSystemd(t *testing.T) {
	cfg := config.Config{Environment: "production", SandboxCheckBin: "/opt/synapse/synapse-sandbox-check"}
	if newGate(cfg, config.LaunchGateEnforce, fakeBroker{}, false).RequireUnits {
		t.Fatal("RequireUnits set outside systemd")
	}
	if !newGate(cfg, config.LaunchGateEnforce, fakeBroker{}, true).RequireUnits {
		t.Fatal("RequireUnits not set for a production worker under systemd")
	}
	cfg.Environment = "development"
	if newGate(cfg, config.LaunchGateReport, fakeBroker{}, true).RequireUnits {
		t.Fatal("RequireUnits set in development")
	}
}

// TestUnderSystemd uses injected readers: the decision rests on the running init and the cgroup path,
// neither of which an environment variable can set.
func TestUnderSystemd(t *testing.T) {
	for _, tt := range []struct {
		name     string
		systemd  bool
		cgroup   string
		readFail bool
		want     bool
	}{
		{"worker service", true, "0::/system.slice/synapse-worker.service\n", false, true},
		{"delegated manager child", true, "0::/system.slice/synapse-worker.service/synapse-manager\n", false, true},
		{"hybrid hierarchy", true, "12:pids:/system.slice/x.service\n0::/system.slice/synapse-worker.service\n", false, true},
		{"login session scope", true, "0::/user.slice/user-1000.slice/session-3.scope\n", false, false},
		{"container cgroup", true, "0::/\n", false, false},
		{"v1 service line only", true, "12:pids:/system.slice/x.service\n", false, false},
		{"a .service lookalike segment", true, "0::/kubepods/pod.service-x/abc\n", false, false},
		{"systemd is not init", false, "0::/system.slice/synapse-worker.service\n", false, false},
		{"cgroup unreadable", true, "", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			isDir := func(p string) bool { return tt.systemd && p == "/run/systemd/system" }
			read := func(p string) ([]byte, error) {
				if tt.readFail || p != "/proc/self/cgroup" {
					return nil, errors.New("unreadable")
				}
				return []byte(tt.cgroup), nil
			}
			if got := UnderSystemd(isDir, read); got != tt.want {
				t.Fatalf("UnderSystemd() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestSystemctlRunsFromAnAbsolutePath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tt := range []struct {
		name   string
		exists []string
		want   string
	}{
		{"usr bin", []string{"/usr/bin/systemctl", "/bin/systemctl"}, "/usr/bin/systemctl"},
		{"bin fallback", []string{"/bin/systemctl"}, "/bin/systemctl"},
		{"missing", nil, ""},
	} {
		got, ok := firstExisting(systemctlPaths, func(p string) bool { return slices.Contains(tt.exists, p) })
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("%s: firstExisting() = %q, %t; want %q", tt.name, got, ok, tt.want)
		}
	}
}
