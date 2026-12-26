package srcimports

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A small project file must not take long, however its references combine.
func TestProjectReferencesAreBounded(t *testing.T) {
	list := func(n int, format string) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, format, i)
		}
		return out.String()
	}
	for name, references := range map[string]string{
		"references and exclusions": `<ProjectReference Include="` + strings.Repeat("p/a1.csproj;", 1_000) + `" Exclude="` + strings.Repeat("*;", 2_000) + `" />`,
		"one long exclusion":        `<ProjectReference Include="p/a1.csproj;p/a2.csproj" Exclude="` + strings.Repeat("**/", 698_000) + `x" />`,
		"long exclusions":           `<ProjectReference Include="p/a1.csproj" Exclude="` + strings.Repeat(strings.Repeat("*a", 2_000)+";", 480) + `" />`,
		"patterns and exclusions":   strings.Repeat(`<ProjectReference Include="**/*.csproj" Exclude="p/*.csproj" />`, 200),
		"patterns and removals":     strings.Repeat(`<ProjectReference Include="$(X)p/a1.csproj" />`, 1_000) + strings.Repeat(`<ProjectReference Remove="p/*.csproj" />`, 1_000),
		"removals":                  strings.Repeat(`<ProjectReference Remove="p/a1.csproj" />`, 40_000),
		"metadata":                  `<ProjectReference Include="` + strings.Repeat("p/a1.csproj;", 60_000) + `">` + strings.Repeat("<ReferenceOutputAssembly>false</ReferenceOutputAssembly>", 20_000) + `</ProjectReference>`,
		"different projects":        `<ProjectReference Include="` + list(20_000, "p/a%d.csproj;") + `" Exclude="` + list(20_000, "p/a%d.csproj;") + `" />`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"main.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>` + references + `</ItemGroup></Project>`}
			for i := range 500 {
				files[fmt.Sprintf("p/a%d.csproj", i)] = `<Project Sdk="Microsoft.NET.Sdk" />`
			}
			if err := os.Mkdir(filepath.Join(dir, "p"), 0o700); err != nil {
				t.Fatal(err)
			}
			for file, content := range files {
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(file)), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			start := time.Now()
			ReadDotNetBuild(t.Context(), dir)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %v", d)
			} else {
				t.Log(d)
			}
		})
	}
}
