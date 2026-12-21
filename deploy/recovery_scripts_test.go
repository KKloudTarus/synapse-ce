package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// recoveryScripts are the wrappers docs/guide/backup-restore-upgrade.md runs by path, so each one must
// be executable in the checkout.
var recoveryScripts = []string{"backup.sh", "restore.sh", "forward-upgrade.sh", "tests.sh"}

// TestRecoveryScripts runs the static and dry-run checks of the recovery wrappers. Nothing ran them
// before #1805, which is how the archived `mc` client and a non-executable mode both went unnoticed.
func TestRecoveryScripts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the recovery wrappers are Bash scripts for a Linux operator host")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required to run the recovery script checks")
	}
	// The wrappers call GNU coreutils options such as sha256sum --check, which BusyBox lacks.
	if err := exec.Command("sha256sum", "--version").Run(); err != nil {
		t.Skip("GNU coreutils sha256sum is required to run the recovery script checks")
	}
	dir := filepath.Join("operations", "recovery")
	for _, name := range recoveryScripts {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s is not executable; the runbook invokes it by path", name)
		}
	}
	cmd := exec.Command("bash", filepath.Join(dir, "tests.sh"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("recovery script checks failed: %v\n%s", err, output)
	}
}
