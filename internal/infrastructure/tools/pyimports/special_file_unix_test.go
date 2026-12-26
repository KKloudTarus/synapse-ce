//go:build unix

package pyimports

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenRegularRejectsNamedPipe(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "script")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	tr := &tree{dir: dir, root: root}
	done := make(chan error, 1)
	go func() {
		f, err := tr.openRegular(path)
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("opened pipe as a regular file")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("opening pipe blocked")
	}
}
