package scaprepare

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Syft must not read .syft.yaml from the current folder, run Go tooling or ask its vendor for a new version.
func TestGenerateSBOM_IgnoresTheCurrentFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX executable fixture")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	script := "#!/bin/sh\nprintf '%s' \"$SYFT_GOLANG_USE_PACKAGES_LIB $SYFT_CHECK_FOR_APP_UPDATE $(cat .syft.yaml 2>/dev/null)\" > \"${4#cyclonedx-json=}\"\n"
	if err := os.WriteFile("syft", []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".syft.yaml", []byte("hostile"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := generateSBOM(t.Context(), "./syft", "example.invalid/image", filepath.Join("out", "sbom.json")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "out", "sbom.json")); err != nil || string(got) != "false false " {
		t.Fatalf("Syft saw %q, err = %v, want no Go tooling, no update check and no configuration", got, err)
	}
}
