package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIBareHelpAndInventoryPath(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	dir := filepath.Join(work, "help")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hello.go"), []byte("package fixture\n\nfunc Hello() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"directory", []string{"inventory", "help"}, "Synapse code inventory"},
		{"directory for another command", []string{"duplication", "help"}, "Synapse code duplication"},
		{"top-level alias", []string{"help"}, "synapse-cli inventory <path>"},
		{"top-level flag", []string{"--help"}, "synapse-cli inventory <path>"},
		{"subcommand flag", []string{"inventory", "--help"}, "synapse-cli inventory <path>"},
		{"explicit short flag after path", []string{"inventory", "help", "-h"}, "synapse-cli inventory <path>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bin, tc.args...)
			cmd.Dir = work
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("%v returned %v, want %q in output:\n%s", tc.args, err, tc.want, out)
			}
		})
	}
}
