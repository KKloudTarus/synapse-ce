package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guards the Ubuntu 24.04 worker sandbox entry in the troubleshooting guide against drift from the
// error strings and packaged unit settings it quotes, so an operator searching for the message finds
// an entry that still matches the code.

const ubuntuSandboxHeading = "### The worker refuses to start on Ubuntu 24.04: `bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted`"

const ubuntuSandboxAnchor = "troubleshooting.md#the-worker-refuses-to-start-on-ubuntu-2404-bwrap-loopback-failed-rtm_newaddr-operation-not-permitted"

// ubuntuSandboxSection returns the entry text up to the next heading of the same or a higher level.
func ubuntuSandboxSection(t *testing.T) string {
	t.Helper()
	doc := readGuideDoc(t, "guide/troubleshooting.md")
	start := strings.Index(doc, ubuntuSandboxHeading)
	if start < 0 {
		t.Fatalf("docs/guide/troubleshooting.md has no %q entry", ubuntuSandboxHeading)
	}
	rest := doc[start+len(ubuntuSandboxHeading):]
	end := len(rest)
	for _, next := range []string{"\n### ", "\n## "} {
		if i := strings.Index(rest, next); i >= 0 && i < end {
			end = i
		}
	}
	return rest[:end]
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// TestUbuntuSandboxEntryQuotesTheCodeMessages fails when a message the entry tells operators to look
// for no longer exists in the code that produces it.
func TestUbuntuSandboxEntryQuotesTheCodeMessages(t *testing.T) {
	section := ubuntuSandboxSection(t)
	cases := []struct {
		message string
		source  string
	}{
		{"synapse-worker requires the sandbox (bubblewrap) – install it", "cmd/synapse-worker/main.go"},
		{"SYNAPSE_SANDBOX_ENABLED is set but the sandbox is unavailable", "internal/composition/scacompose/scacompose.go"},
		{"construct production sandbox runner", "internal/composition/sandboxcheck/sandboxcheck.go"},
		{"bubblewrap isolation self-check failed", "internal/infrastructure/sandbox/runner.go"},
		{`"--proc", "/proc"`, "internal/infrastructure/sandbox/runner.go"},
	}
	for _, tc := range cases {
		if !strings.Contains(readRepoFile(t, tc.source), tc.message) {
			t.Errorf("%s no longer contains %q; update the Ubuntu 24.04 entry in docs/guide/troubleshooting.md", tc.source, tc.message)
		}
		if strings.HasPrefix(tc.message, `"--proc"`) {
			continue
		}
		if !strings.Contains(section, tc.message) {
			t.Errorf("the Ubuntu 24.04 entry no longer quotes %q from %s", tc.message, tc.source)
		}
	}
}

// TestUbuntuSandboxEntryMatchesThePackagedUnits fails when the worker unit's PATH, which decides the
// bwrap path the AppArmor profile attaches to, changes without the entry, or when a packaged unit sets
// ProtectKernelTunables=true again, which blocks the sandbox /proc mount on Ubuntu 24.04.
func TestUbuntuSandboxEntryMatchesThePackagedUnits(t *testing.T) {
	section := ubuntuSandboxSection(t)

	worker := readRepoFile(t, "packaging/systemd/synapse-worker.service")
	const pathPrefix = "Environment=PATH="
	var unitPath string
	for _, line := range strings.Split(worker, "\n") {
		if strings.HasPrefix(line, pathPrefix) {
			unitPath = strings.TrimPrefix(line, pathPrefix)
		}
	}
	if unitPath == "" {
		t.Fatal("packaging/systemd/synapse-worker.service sets no PATH")
	}
	if !strings.Contains(section, "`"+unitPath+"`") {
		t.Errorf("the Ubuntu 24.04 entry does not quote the worker unit PATH %q", unitPath)
	}

	for _, unit := range []string{"synapse-worker-sandbox-check", "synapse-worker"} {
		body := readRepoFile(t, "packaging/systemd/"+unit+".service")
		if strings.Contains(body, "\nProtectKernelTunables=true\n") {
			t.Errorf("%s.service sets ProtectKernelTunables=true, which blocks the sandbox /proc mount on Ubuntu 24.04", unit)
		}
		if !strings.Contains(section, unit) {
			t.Errorf("the Ubuntu 24.04 entry does not name %s", unit)
		}
	}
}

// TestUbuntuSandboxEntryStatesWhatTheProfileOpens fails when the entry presents the profile as harmless to
// the rest of the host: any program started through bwrap gets the namespace capabilities.
func TestUbuntuSandboxEntryStatesWhatTheProfileOpens(t *testing.T) {
	section := strings.Join(strings.Fields(ubuntuSandboxSection(t)), " ")
	if strings.Contains(section, "Every other binary stays restricted") || !strings.Contains(section, "the user can start any program through `bwrap`") {
		t.Error("the Ubuntu 24.04 entry must say that other programs get namespace capabilities through bwrap")
	}
}

// TestUbuntuSandboxEntryRestartsTheFailedUnits fails when the fix ends at the profile: neither unit starts
// again by itself, and the check unit must pass before the worker is started.
func TestUbuntuSandboxEntryRestartsTheFailedUnits(t *testing.T) {
	section := ubuntuSandboxSection(t)
	profile := strings.Index(section, "sudo apparmor_parser -r")
	check := strings.Index(section, "sudo systemctl restart synapse-worker-sandbox-check.service")
	worker := strings.Index(section, "sudo systemctl restart synapse-worker.service")
	if profile < 0 || check < profile || worker < check {
		t.Errorf("want the profile (%d), then the strict check (%d), then the worker (%d)", profile, check, worker)
	}
}

// TestUbuntuSandboxEntryNeverAdvisesLiftingTheRestriction fails when the entry offers the host-wide
// sysctl or disabling the sandbox as a fix rather than as something not to do.
func TestUbuntuSandboxEntryNeverAdvisesLiftingTheRestriction(t *testing.T) {
	section := ubuntuSandboxSection(t)
	for _, line := range strings.Split(section, "\n") {
		if strings.Contains(line, "apparmor_restrict_unprivileged_userns=0") && !strings.Contains(line, "Do not set") {
			t.Errorf("line offers the host-wide sysctl without the prohibition: %q", line)
		}
		if strings.Contains(line, "SYNAPSE_SANDBOX_ENABLED=false") {
			t.Errorf("line advises turning the sandbox off: %q", line)
		}
	}
	if !strings.Contains(section, "profile synapse-bwrap /usr/bin/bwrap flags=(unconfined)") || !strings.Contains(section, "  userns,") {
		t.Error("the Ubuntu 24.04 entry lost the scoped AppArmor profile")
	}
	if !strings.Contains(readGuideDoc(t, "guide/deployment.md"), ubuntuSandboxAnchor) {
		t.Errorf("docs/guide/deployment.md no longer links to %s", ubuntuSandboxAnchor)
	}
}
