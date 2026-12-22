package gitrepo

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCopierStops(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "from"), filepath.Join(t.TempDir(), "to")
	if err := os.WriteFile(from, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&copier{ctx: t.Context(), left: 9}).file(from, to); err == nil {
		t.Error("a file above the limit was copied")
	}
	if exists(to) {
		t.Error("a file above the limit was started")
	}
	// The file can grow while it is read.
	if _, err := io.ReadAll(&copier{ctx: t.Context(), left: 9, from: strings.NewReader("0123456789")}); err == nil {
		t.Error("more than the limit was read")
	}
	if err := (&copier{ctx: t.Context(), left: 10}).file(from, to); err != nil || !exists(to) {
		t.Errorf("err = %v, want a copy", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&copier{ctx: ended, left: 10}).file(from, to); !errors.Is(err, context.Canceled) {
		t.Errorf("file: err = %v", err)
	}
	if _, err := io.ReadAll(&copier{ctx: ended, left: 10, from: strings.NewReader("0")}); !errors.Is(err, context.Canceled) {
		t.Errorf("read: err = %v", err)
	}
}
