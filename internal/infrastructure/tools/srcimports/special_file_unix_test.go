//go:build unix

package srcimports

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe that looks like a project file has no writer, so opening it would block the scan for good.
func TestANamedPipeDoesNotBlockTheScan(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "app.csproj"), `<Project><ItemGroup><PackageReference Include="Dapper" /></ItemGroup></Project>`)
	writeFile(t, filepath.Join(root, "a.cs"), "using Dapper;\nclass A {}\n")
	if err := os.Mkdir(filepath.Join(root, "packages"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pipe.csproj", "packages/pipe.csproj", "pipe.cs"} {
		if err := syscall.Mkfifo(filepath.Join(root, name), 0o600); err != nil {
			t.Skipf("named pipes are not available: %v", err)
		}
	}
	done := make(chan string, 1)
	go func() {
		graph, err := NewDotNetScanner().ScanImports(t.Context(), root)
		deps, ok := DirectDependencies(t.Context(), root, "nuget")
		if err != nil || !contains(graph.ImportedPackages, "dapper") || !ok || !deps["dapper"] {
			done <- "the source beside the pipes was not read"
		}
		close(done)
	}()
	select {
	case problem := <-done:
		if problem != "" {
			t.Fatal(problem)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the scan opened a named pipe")
	}
}
