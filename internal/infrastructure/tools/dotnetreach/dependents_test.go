package dotnetreach_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/dotnetreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/nugetreach"
)

const (
	dapper  = `"Dapper/2.0.0":{"type":"package","compile":{"lib/net8.0/Dapper.dll":{}}}`
	wrapper = `"Wrapper/1.0.0":{"type":"package","dependencies":{"dapper":"2.0.0"}}`
	core    = `"Core/1.0.0":{"type":"project","dependencies":{"Dapper":"2.0.0"}}`
	bare    = `"Core/1.0.0":{"type":"project"}`
	project = `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Dapper" Version="2.0.0" /></ItemGroup></Project>`
	none    = `<Project Sdk="Microsoft.NET.Sdk" />`
)

// The analysis runs as in production, with the real scanner, dependency reader and loader. A package that nothing in the
// source names gets a negative verdict only when no other package and no project out of sight can use it.
func TestAPackageThatOthersUseGetsNoNegativeVerdict(t *testing.T) {
	cache := t.TempDir()
	largeURI := "urn:" + strings.Repeat("a", 16384-4)
	write(t, filepath.Join(cache, "dapper", "2.0.0", "lib", "net8.0", "Dapper.dll"), string(dotnetreach.AssemblyWithNamespaces(t, "Dapper"))+
		"XmlnsDefinitionAttribute\x01\x00\x10http://dapper/ui\x09Dapper.UI\x00\x00\x01\x00\xc0\x00\x40\x00"+largeURI+"\x09Dapper.UI\x00\x00")
	// assets describes the restore of the project at projectPath. Each target is one framework.
	assets := func(projectPath, corePath string, targets ...string) string {
		var frameworks, asked []string
		for i, target := range targets {
			name := `"net` + string(rune('6'+i)) + `.0":{`
			frameworks = append(frameworks, name+target+`}`)
			asked = append(asked, name+`"dependencies":{"Dapper":{"target":"Package","version":"[2.0.0, )"}}}`)
		}
		quoted, _ := json.Marshal(corePath)
		return `{"version":3,"targets":{` + strings.Join(frameworks, ",") + `},
		  "libraries":{"Dapper/2.0.0":{"type":"package","path":"dapper/2.0.0"},"Wrapper/1.0.0":{"type":"package","path":"wrapper/1.0.0"},
		    "Core/1.0.0":{"type":"project","path":` + string(quoted) + `}},
		  "packageFolders":{"` + filepath.ToSlash(cache) + `":{}},
		  "project":{"restore":{"projectPath":"` + projectPath + `"},"frameworks":{` + strings.Join(asked, ",") + `}}}`
	}
	type verdict string
	const (
		unused  verdict = "not reachable"
		unknown verdict = "no verdict"
	)
	plain := assets("/src/a/a.csproj", "", dapper)
	with := func(item string) string {
		return strings.Replace(project, "</ItemGroup>", item+"</ItemGroup>", 1)
	}
	versioned := func(version string) string {
		return strings.Replace(project, "2.0.0", version, 1)
	}
	// asked is the restore of a project that asks for 1.9.0 and gets 2.0.0.
	asked := func(projectPath string) string {
		return strings.Replace(assets(projectPath, "", dapper), "[2.0.0, )", "[1.9.0, )", 1)
	}
	unversioned := strings.Replace(project, ` Version="2.0.0"`, "", 1)
	// two is a project for two frameworks that asks for 2.0.0 in the first and for later in the second, and its restore.
	two := func(later string) string {
		return `<Project><PropertyGroup><TargetFrameworks>net6.0;net7.0</TargetFrameworks></PropertyGroup><ItemGroup>
			<PackageReference Include="Dapper" Version="2.0.0" Condition="'$(TargetFramework)' == 'net6.0'" />
			<PackageReference Include="Dapper" Version="` + later + `" Condition="'$(TargetFramework)' == 'net7.0'" /></ItemGroup></Project>`
	}
	twoAssets := strings.Replace(assets("/src/a/a.csproj", "", dapper, dapper), `"net7.0":{"dependencies":{"Dapper":{"target":"Package","version":"[2.0.0, )"`, `"net7.0":{"dependencies":{"Dapper":{"target":"Package","version":"[1.9.0, )"`, 1)
	recordedAlso := func(other string) string {
		return strings.Replace(plain, `"dependencies":{"Dapper"`, `"dependencies":{"Other":`+other+`,"Dapper"`, 1)
	}
	manyFrameworks := func(names string) string {
		return strings.NewReplacer("TargetFramework>", "TargetFrameworks>", "net6.0", names).Replace(project)
	}
	const pins = `<Project><PropertyGroup><CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled></PropertyGroup></Project>`
	for name, tc := range map[string]struct {
		files map[string]string // a/a.csproj is always there
		want  verdict
	}{
		"conditional transitive version changed": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper+`,"Wrapper/1.0.0":{"type":"package"}`),
			"a/a.csproj":                with(`<PackageReference Include="Wrapper" Version="2.0.0" Condition="'$(CI)' == 'true'" />`),
		}, unknown},
		"inactive transitive reference": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper+`,"Wrapper/1.0.0":{"type":"package"}`),
			"a/a.csproj":                with(`<PackageReference Include="Wrapper" Version="2.0.0" Condition="'$(TargetFramework)' == 'net7.0'" />`),
		}, unused},
		"nothing uses it": {map[string]string{"a/obj/project.assets.json": plain}, unused},
		"other package in the project": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper+","+wrapper),
		}, unknown},
		"other package for another framework": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper, dapper+","+wrapper),
		}, unknown},
		"other package in another project": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/b.csproj":                project, "b/obj/project.assets.json": assets("/src/b/b.csproj", "", dapper+","+wrapper),
		}, unknown},
		"pruned dependency": {map[string]string{
			"a/obj/project.assets.json": strings.Replace(plain, `"net6.0":{"dependencies"`, `"net6.0":{"packagesToPrune":{"Dapper":"(,2.0.32767]"},"dependencies"`, 1),
		}, unknown},
		"scanned project": {map[string]string{
			"a/obj/project.assets.json": assets(`C:\\src\\a\\a.csproj`, `..\Core\core.csproj`, dapper+","+core),
			"core/Core.csproj":          project, "core/obj/project.assets.json": assets(`C:\\src\\core\\Core.csproj`, "", dapper),
		}, unused},
		"project outside the scan": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "../../core/Core.csproj", dapper+","+bare),
		}, unknown},
		"project outside the scan, build output in one place": {map[string]string{
			"artifacts/obj/a/project.assets.json": assets("/src/a/a.csproj", "../../core/Core.csproj", dapper+","+bare),
			"core/Core.csproj":                    none,
		}, unknown},
		"project without a path": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper+","+bare),
		}, unknown},
		"project with a long path": {map[string]string{
			"a/obj/project.assets.json": assets("/src/a/a.csproj", strings.Repeat("x/../", 1000)+"../core/Core.csproj", dapper+","+bare),
			"core/Core.csproj":          none,
		}, unknown},
		"build output in one place": {map[string]string{
			"artifacts/obj/a/project.assets.json":    assets("/src/a/a.csproj", "../core/Core.csproj", dapper+","+core),
			"artifacts/obj/Core/project.assets.json": assets("/src/core/Core.csproj", "", dapper),
			"core/Core.csproj":                       project,
		}, unused},
		"project that is not restored":          {map[string]string{"a/obj/project.assets.json": plain, "b/b.vbproj": project}, unknown},
		"such a project without references":     {map[string]string{"a/obj/project.assets.json": plain, "b/b.vbproj": none}, unused},
		"such a project in a hidden directory":  {map[string]string{"a/obj/project.assets.json": plain, ".tools/t.csproj": project}, unused},
		"such a project in an unpacked package": {map[string]string{"a/obj/project.assets.json": plain, "packages/X.1.0/X.1.0.nupkg": "", "packages/X.1.0/content/t.csproj": project}, unused},
		"misplaced graph with matching basename": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/shared.csproj":           project, "b/obj/project.assets.json": assets("/src/c/shared.csproj", "", dapper),
			"c/shared.csproj": project, "c/obj/project.assets.json": assets("/src/c/shared.csproj", "", dapper),
		}, unknown},
		"old graph for a project with that name": {map[string]string{"a/obj/project.assets.json": plain, "artifacts/obj/a/project.assets.json": plain, "tools/a.csproj": project}, unknown},
		"null dependencies": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/b.csproj":                project, "b/obj/project.assets.json": assets("/src/b/b.csproj", "", `"Wrapper/1.0.0":{"type":"package","dependencies":null}`),
		}, unknown},
		"null targets": {map[string]string{
			"a/obj/project.assets.json": plain, "b/b.csproj": project,
			"b/obj/project.assets.json": `{"targets":null,"project":{"restore":{"projectPath":"/src/b/b.csproj"}}}`,
		}, unknown},
		"missing targets": {map[string]string{
			"a/obj/project.assets.json": plain, "b/b.csproj": project,
			"b/obj/project.assets.json": `{"project":{"restore":{"projectPath":"/src/b/b.csproj"}}}`,
		}, unknown},
		"empty targets": {map[string]string{
			"a/obj/project.assets.json": plain, "b/b.csproj": project,
			"b/obj/project.assets.json": `{"targets":{},"project":{"restore":{"projectPath":"/src/b/b.csproj"}}}`,
		}, unknown},
		"missing entry type": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/b.csproj":                project, "b/obj/project.assets.json": assets("/src/b/b.csproj", "", `"Wrapper/1.0.0":{}`),
		}, unknown},
		"unexpected entry type": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/b.csproj":                project, "b/obj/project.assets.json": assets("/src/b/b.csproj", "", `"Wrapper/1.0.0":{"type":"unknown"}`),
		}, unknown},
		"empty framework": {map[string]string{
			"a/obj/project.assets.json": plain, "b/b.csproj": project,
			"b/obj/project.assets.json": `{"targets":{"net8.0":{}},"project":{"restore":{"projectPath":"/src/b/b.csproj"}}}`,
		}, unknown},
		"null framework": {map[string]string{
			"a/obj/project.assets.json": plain, "b/b.csproj": project,
			"b/obj/project.assets.json": `{"targets":{"net8.0":null},"project":{"restore":{"projectPath":"/src/b/b.csproj"}}}`,
		}, unknown},
		"unreadable dependencies": {map[string]string{
			"a/obj/project.assets.json": plain,
			"b/b.csproj":                project, "b/obj/project.assets.json": assets("/src/b/b.csproj", "", `"Wrapper/1.0.0":{"type":"package","dependencies":["Dapper"]}`),
		}, unknown},
		"package added after the restore": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<PackageReference Include="Wrapper" Version="1.0.0" />`)}, unknown},
		"such a package with a condition": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<PackageReference Include="Wrapper" Condition="false" />`)}, unused},
		"such a package in shared file":   {map[string]string{"a/obj/project.assets.json": plain, "build/common.props": with(`<PackageReference Include="Wrapper" />`), "a/a.csproj": with(`</ItemGroup><Import Project="../build/common.props" /><ItemGroup>`)}, unknown},
		"changed version":                 {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": versioned("3.0")}, unknown},
		"version of another project": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": versioned("1.9.0"),
			"b/b.csproj": versioned("1.9.0"), "b/obj/project.assets.json": asked("/src/b/b.csproj")}, unknown},
		"another version for each project": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": versioned("2.0.0"),
			"b/b.csproj": versioned("1.9.0"), "b/obj/project.assets.json": asked("/src/b/b.csproj")}, unused},
		"same version": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": versioned("2.0")}, unused},
		"range of the graph": {map[string]string{"a/a.csproj": versioned("1.9.0"),
			"a/obj/project.assets.json": asked("/src/a/a.csproj")}, unused},
		"changed range":                {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": versioned("[2.0.0, 3.0.0)")}, unknown},
		"range that excludes":          {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, "[2.0.0, )", "(2.0.0, )", 1), "a/a.csproj": versioned("2.0.0")}, unknown},
		"wildcard":                     {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, "[2.0.0, )", "[2.*, )", 1), "a/a.csproj": versioned("2.*")}, unused},
		"version as text":              {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `{"target":"Package","version":"[2.0.0, )"}`, `"[2.0.0, )"`, 1)}, unused},
		"no asked versions":            {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"dependencies":{"Dapper"`, `"other":{"Dapper"`, 1)}, unknown},
		"unclear version":              {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": unversioned}, unknown},
		"two frameworks":               {map[string]string{"a/obj/project.assets.json": twoAssets, "a/a.csproj": two("1.9.0")}, unused},
		"version of another framework": {map[string]string{"a/obj/project.assets.json": twoAssets, "a/a.csproj": two("2.0.0")}, unknown},
		"framework by its alias": {map[string]string{"a/a.csproj": strings.Replace(project, "net6.0", "net6.0-Windows", 1),
			"a/obj/project.assets.json": strings.Replace(plain, `"net6.0":{"dependencies"`, `"net6.0-windows7.0":{"targetAlias":"net6.0-Windows","dependencies"`, 1)}, unused},
		"changed framework": {map[string]string{"a/obj/project.assets.json": plain,
			"a/a.csproj": strings.Replace(project, "net6.0", "net8.0", 1)}, unknown},
		"pinned versions":           {map[string]string{"a/obj/project.assets.json": plain, "Directory.Packages.props": pins}, unknown},
		"versions no longer pinned": {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"restore":{`, `"restore":{"CentralPackageTransitivePinningEnabled":true,`, 1)}, unknown},
		"framework added":           {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": manyFrameworks("net6.0;net7.0")}, unknown},
		"framework removed":         {map[string]string{"a/obj/project.assets.json": assets("/src/a/a.csproj", "", dapper, dapper)}, unknown},
		"conditional framework changed after restore": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                strings.Replace(two("3.0.0"), "<TargetFrameworks>net6.0;net7.0</TargetFrameworks>", `<TargetFramework>net6.0</TargetFramework><TargetFramework Condition="'$(CI)' == 'true'">net7.0</TargetFramework>`, 1),
		}, unknown},
		"inactive framework": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                strings.Replace(two("3.0.0"), "<TargetFrameworks>net6.0;net7.0</TargetFrameworks>", `<TargetFramework>net6.0</TargetFramework><TargetFramework Condition="false">net7.0</TargetFramework>`, 1),
		}, unused},
		"framework that a system adds": {map[string]string{"a/obj/project.assets.json": plain,
			"a/a.csproj": strings.Replace(project, "</PropertyGroup>", `<TargetFramework Condition="'$(OS)' == 'Windows_NT'">net6.0-windows</TargetFramework></PropertyGroup>`, 1)}, unknown},
		"framework from a property": {map[string]string{"a/obj/project.assets.json": plain, "Directory.Build.props": `<Project><PropertyGroup><Tfm>net6.0</Tfm></PropertyGroup></Project>`,
			"a/a.csproj": strings.Replace(project, "net6.0", "$(Tfm)", 1)}, unused},
		"changed framework in a property": {map[string]string{"a/obj/project.assets.json": plain, "Directory.Build.props": `<Project><PropertyGroup><Tfm>net8.0</Tfm></PropertyGroup></Project>`,
			"a/a.csproj": strings.Replace(project, "net6.0", "$(Tfm)", 1)}, unknown},
		"unknown framework": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": strings.Replace(project, "net6.0", "$(Tfm)", 1)}, unknown},
		"unknown framework, no packages": {map[string]string{"a/obj/project.assets.json": plain, "b/b.csproj": strings.Replace(none, " />", ">"+`<PropertyGroup><TargetFramework>$(Tfm)</TargetFramework></PropertyGroup></Project>`, 1),
			"b/obj/project.assets.json": `{"targets":{"net8.0":{"NETStandard.Library/2.0.3":{"type":"package"}}},"project":{"restore":{"projectPath":"/src/b/b.csproj"},"frameworks":{"net8.0":{"dependencies":{"NETStandard.Library":{"version":"[2.0.3, )","autoReferenced":true}}}}}}`}, unused},
		"reference for one framework": {map[string]string{"a/obj/project.assets.json": strings.Replace(assets("/src/a/a.csproj", "", dapper+`,"Other/1.0.0":{"type":"package"}`, dapper), `"dependencies":{"Dapper":{"t`, `"dependencies":{"Other":{"version":"[1.0.0, )"},"Dapper":{"t`, 1),
			"a/a.csproj": strings.Replace(manyFrameworks("net6.0;net7.0"), "</ItemGroup>", `<PackageReference Include="Other" Version="1.0.0" Condition="$([MSBuild]::IsTargetFrameworkCompatible('$(TargetFramework)', 'net8.0'))" /></ItemGroup>`, 1)}, unknown},
		"no frameworks": {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"frameworks":`, `"other":`, 1)}, unknown},
		"framework of the shared file": {map[string]string{"a/obj/project.assets.json": plain, "Directory.Build.props": "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>",
			"a/a.csproj": project}, unused},
		"removed reference":         {map[string]string{"a/obj/project.assets.json": recordedAlso(`{"target":"Package","version":"[1.0.0, )"}`)}, unknown},
		"package of the SDK":        {map[string]string{"a/obj/project.assets.json": recordedAlso(`{"target":"Package","version":"[1.0.0, )","autoReferenced":true}`)}, unused},
		"unreadable asked version":  {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"version":"[2.0.0, )"`, `"version":7`, 1)}, unknown},
		"override":                  {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"version":"[2.0.0, )"`, `"version":"[1.0.0, )","versionOverride":"[2.0.0, )"`, 1)}, unused},
		"invalid version":           {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, "[2.0.0, )", "[]", 1), "a/a.csproj": versioned("[]")}, unknown},
		"one alias twice":           {map[string]string{"a/obj/project.assets.json": strings.Replace(assets("/src/a/a.csproj", "", dapper, dapper), `{"dependencies"`, `{"targetAlias":"net6.0","dependencies"`, 2)}, unknown},
		"names that differ in case": {map[string]string{"a/obj/project.assets.json": plain, "A/a.csproj": versioned("3.0.0")}, unknown},
		"changed central version": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": unversioned,
			"Directory.Packages.props": `<Project><ItemGroup><PackageVersion Include="Dapper" Version="3.0.0" /></ItemGroup></Project>`}, unknown},
		"unused central version": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": unversioned,
			"Directory.Packages.props": `<Project><ItemGroup><PackageVersion Include="Dapper" Version="2.0.0" /><PackageVersion Include="Other" Version="3.0.0" /></ItemGroup></Project>`}, unused},
		"such a project":                  {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<ProjectReference Include="..\..\core\Core.csproj" />`)}, unknown},
		"such a project in the scan":      {map[string]string{"a/obj/project.assets.json": strings.Replace(plain, `"restore":{`, `"restore":{"frameworks":{"net6.0":{"projectReferences":{"/src/core/Core.csproj":{}}}},`, 1), "core/Core.csproj": none, "a/a.csproj": with(`<ProjectReference Include="..\Core\core.csproj" />`)}, unused},
		"binary":                          {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<Reference Include="Acme"><HintPath>lib/Acme.dll</HintPath></Reference>`)}, unknown},
		"binary as a file of the project": {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<None Include="lib\Acme.dll" CopyToOutputDirectory="Always" />`)}, unknown},
		"explicit source in build output": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                with(`<Compile Include="..\a\bin\Shared.cs" />`),
			"a/bin/Shared.cs":           "using Dapper;\nclass Shared {}\n",
		}, unknown},
		"inactive missing import": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                strings.Replace(project, "</Project>", `<Import Project="missing.props" Condition="false" /></Project>`, 1),
		}, unused},
		"removed implicit dependency": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                with(`<PackageReference Remove="Wrapper" />`),
			"Directory.Build.props":     `<Project><ItemGroup><PackageReference Include="Wrapper" /></ItemGroup></Project>`,
		}, unused},
		"added after remove before import": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                with(`<PackageReference Remove="Wrapper" /></ItemGroup><Import Project="../build/common.props" /><ItemGroup>`),
			"build/common.props":        `<Project><ItemGroup><PackageReference Include="Wrapper" /></ItemGroup></Project>`,
		}, unknown},
		"other project has wrapper": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                with(`<PackageReference Include="Wrapper" />`),
			"b/b.csproj":                with(`<PackageReference Include="Wrapper" />`),
			"b/obj/project.assets.json": assets("/src/b/b.csproj", "", `"Wrapper/1.0.0":{"type":"package"}`),
		}, unknown},
		"binary then project": {map[string]string{
			"a/obj/project.assets.json": plain,
			"a/a.csproj":                with(`<Reference Include="Acme"><HintPath>lib/Acme.dll</HintPath></Reference><ProjectReference Include="../core/core.csproj" />`),
			"core/core.csproj":          none,
		}, unknown},
		"assembly of .NET":             {map[string]string{"a/obj/project.assets.json": plain, "a/a.csproj": with(`<Reference Include="System.Web" />`)}, unused},
		"broken project file":          {map[string]string{"a/obj/project.assets.json": plain, "Directory.Build.targets": "<Project>"}, unknown},
		"XAML with the library by URL": {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window xmlns:x="http://dapper/ui" />`}, unknown},
		"XAML with a large URI":        {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window xmlns:x="` + largeURI + `" />`}, unknown},
		"XAML with another library":    {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window xmlns:x="http://example.com/controls" />`}, unused},
		"XAML with a resource of it":   {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window Source="/Dapper;component/a.xaml" />`}, "reachable"},
		"XAML that cannot be read":     {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": "<Window Title=\"\xfc\" />"}, unknown},
		"XAML without another library": {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:l="clr-namespace:App.Views" />`}, unused},
		"XAML that names the package":  {map[string]string{"a/obj/project.assets.json": plain, "a/a.xaml": `<Window xmlns:d='clr-namespace:Dapper;assembly=Dapper' />`}, "reachable"},
		"XAML that uses it":            {map[string]string{"a/obj/project.assets.json": plain, "a/a.axaml": `<Window xmlns:d="using:Dapper.Controls" />`}, "reachable"},
	} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "repo")
			write(t, filepath.Join(root, "a", "a.csproj"), project)
			for file, body := range tc.files {
				write(t, filepath.Join(root, filepath.FromSlash(file)), body)
			}
			source := filepath.Join(root, "a", "a.cs")
			write(t, source, "using System.Text;\nclass A {}\n")
			if got := verdict(analyze(t, root)); got != tc.want {
				t.Errorf("without a reference: %s, want %s", got, tc.want)
			}
			// What stays out of sight never takes a reference away. An unreadable graph can, because the namespaces are unknown.
			write(t, source, "using Dapper;\nclass A {}\n")
			if got := analyze(t, root); got != "reachable" {
				t.Errorf("with a reference: %s", got)
			}
		})
	}
}

func analyze(t *testing.T, root string) string {
	t.Helper()
	analyzer, err := nugetreach.New(srcimports.NewDotNetScanner(), dotnetreach.Loader{}, func(ctx context.Context, dir string) (map[string]bool, bool) {
		return srcimports.DirectDependencies(ctx, dir, "nuget")
	})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(t.Context(), root, []string{"Dapper"})
	switch {
	case err != nil:
		t.Fatal(err)
	case len(analysis.Results) == 0:
		return "no verdict"
	case analysis.Results[0].Reachable:
		return "reachable"
	}
	return "not reachable"
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
