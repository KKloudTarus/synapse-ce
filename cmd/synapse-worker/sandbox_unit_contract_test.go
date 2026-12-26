package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// procOvermountKeys are the unit settings that place a mount over part of /proc. Some kernels,
// Ubuntu 24.04's among them, refuse a fresh proc mount inside a user namespace while part of the
// host /proc is overmounted, so any of these on a /proc path breaks the /proc mount Bubblewrap
// makes for every tool run.
var procOvermountKeys = map[string]bool{
	"ProtectKernelTunables": true,
	"ProtectKernelLogs":     true,
	"ReadOnlyPaths":         true,
	"InaccessiblePaths":     true,
	"BindPaths":             true,
	"BindReadOnlyPaths":     true,
	"TemporaryFileSystem":   true,
}

// sandboxUnitLines returns every key=value line in the [Service] section, keeping repeated keys.
func sandboxUnitLines(t *testing.T, path string) [][2]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out [][2]string
	section := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && section == "[Service]" {
			out = append(out, [2]string{strings.TrimSpace(key), strings.TrimSpace(value)})
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSandboxUnitsLeaveProcMountable fails when a packaged unit that runs Bubblewrap gains a
// setting that overmounts /proc, or loses the hardening that still keeps kernel tunables out of
// the worker's reach without one.
func TestSandboxUnitsLeaveProcMountable(t *testing.T) {
	// The settings that stay in force once ProtectKernelTunables is gone. The non-root user and
	// the empty bounding set are what refuse writes to /proc/sys and /sys.
	required := map[string]string{
		"User":                    "synapse-worker",
		"NoNewPrivileges":         "true",
		"CapabilityBoundingSet":   "",
		"AmbientCapabilities":     "",
		"ProtectSystem":           "strict",
		"ProtectHome":             "true",
		"PrivateTmp":              "true",
		"PrivateDevices":          "true",
		"ProtectKernelModules":    "true",
		"RestrictSUIDSGID":        "true",
		"LockPersonality":         "true",
		"MemoryDenyWriteExecute":  "true",
		"SystemCallArchitectures": "native",
	}
	for _, unit := range []string{"synapse-worker.service", "synapse-worker-sandbox-check.service"} {
		t.Run(unit, func(t *testing.T) {
			lines := sandboxUnitLines(t, filepath.Join("..", "..", "packaging", "systemd", unit))
			last := map[string]string{}
			for _, kv := range lines {
				key, value := kv[0], kv[1]
				last[key] = value
				if !procOvermountKeys[key] {
					continue
				}
				switch key {
				case "ProtectKernelTunables", "ProtectKernelLogs":
					if value != "false" && value != "no" {
						t.Errorf("%s=%s overmounts /proc and blocks the sandbox /proc mount", key, value)
					}
				default:
					for _, field := range strings.Fields(value) {
						path := strings.TrimLeft(field, "-+")
						if path == "/proc" || strings.HasPrefix(path, "/proc/") || strings.Contains(path, ":/proc") {
							t.Errorf("%s=%s overmounts /proc and blocks the sandbox /proc mount", key, value)
						}
					}
				}
			}
			for key, want := range required {
				got, ok := last[key]
				if !ok || got != want {
					t.Errorf("%s = %q (set %v), want %q", key, got, ok, want)
				}
			}
		})
	}
}
