package ast

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCheckTellsHelperFaultsApart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("helper fixtures require POSIX executable scripts")
	}
	errOther := errors.New("any other error")
	for _, tc := range []struct {
		name, body string // an empty body writes no file
		want       error
	}{
		{"missing", "", ErrMissing},
		{"cannot run", "not an executable image\n", errOther},
		{"missing loader", "#!/nonexistent/loader\n", errOther},
		{"no parser", "#!/bin/sh\nexit 3\n", ErrNoBackend},
		{"fails", "#!/bin/sh\nexit 1\n", errOther},
		{"hangs", "#!/bin/sh\nexec sleep 10\n", errOther},
		{"another program", "#!/bin/sh\nexit 0\n", errOther},
		{"works", "#!/bin/sh\n[ \"$1\" = metrics ] && [ -d \"$2\" ] && echo '{\"functions\":[]}'\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := filepath.Join(t.TempDir(), "synapse-ast")
			if tc.body != "" {
				if err := os.WriteFile(bin, []byte(tc.body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := New(bin).Check(ctx)
			if tc.want == errOther {
				if err == nil || errors.Is(err, ErrMissing) || errors.Is(err, ErrNoBackend) || errors.Is(err, ErrNotChecked) {
					t.Fatalf("err = %v, want a plain failure", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	t.Run("no temporary directory", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "synapse-ast")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
		if err := New(bin).Check(context.Background()); !errors.Is(err, ErrNotChecked) {
			t.Fatalf("err = %v, want ErrNotChecked", err)
		}
	})
}
