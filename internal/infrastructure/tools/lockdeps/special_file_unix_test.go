//go:build unix

package lockdeps

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Opening a named pipe waits for a writer.
func TestANamedPipeIsNoLockFile(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "Cargo.lock"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan bool, 1)
	go func() {
		got, err := Reader{}.Dependents(t.Context(), root, "cargo", newDependencyBudget())
		done <- err == nil && !got.Complete
	}()
	select {
	case incomplete := <-done:
		if !incomplete {
			t.Fatal("a named pipe counts as read")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a named pipe holds up the scan")
	}
}
