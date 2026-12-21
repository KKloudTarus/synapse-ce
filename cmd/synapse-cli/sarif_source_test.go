package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSARIFSourceLines(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pkg", "keys.py"), []byte("data = {\r\n    'a': 1,\r\n    'a': 2,\r\n}\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside.py")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(outside) })

	read := sarifSourceLines(root)
	for _, tc := range []struct {
		name, file string
		line       int
		want       string
		ok         bool
	}{
		{"line without its terminator", "pkg/keys.py", 3, "    'a': 2,", true},
		{"last line", "pkg/keys.py", 4, "}", true},
		{"past the end", "pkg/keys.py", 5, "", false},
		{"line zero", "pkg/keys.py", 0, "", false},
		{"missing file", "pkg/none.py", 1, "", false},
		{"parent traversal", "../" + filepath.Base(outside), 1, "", false},
		{"absolute path", outside, 1, "", false},
	} {
		got, ok := read(tc.file, tc.line)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: got %q, %v; want %q, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
