package scaprepare

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGenerateSBOM_DisablesGoTooling(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX executable fixture")
	}
	dir := t.TempDir()
	syft, seen := filepath.Join(dir, "syft"), filepath.Join(dir, "seen")
	script := "#!/bin/sh\nprintf '%s' \"$SYFT_GOLANG_USE_PACKAGES_LIB\" > '" + seen + "'\n"
	if err := os.WriteFile(syft, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := generateSBOM(t.Context(), syft, "example.invalid/image", filepath.Join(dir, "out", "sbom.json")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(seen); err != nil || string(got) != "false" {
		t.Fatalf("SYFT_GOLANG_USE_PACKAGES_LIB = %q, err = %v, want false", got, err)
	}
}
