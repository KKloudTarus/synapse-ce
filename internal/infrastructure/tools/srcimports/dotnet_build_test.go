package srcimports

import (
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReadDotNetBuild(t *testing.T) {
	const net8 = `<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>`
	when := func(condition string) string {
		return `<ItemGroup Condition="` + condition + `"><PackageReference Include="A" /></ItemGroup>`
	}
	a := []string{"a"}
	const shared = `<PropertyGroup><Shared>$(MSBuildThisFileDirectory)..\eng\</Shared></PropertyGroup>`
	const outside = `<PropertyGroup><Shared>..\..\shared\</Shared></PropertyGroup>`
	for name, tc := range map[string]struct {
		body     string
		packages []string
		other    bool
	}{
		"list":                      {`<ItemGroup><PackageReference Include="A; B.C" /><GlobalPackageReference Include='D' /></ItemGroup>`, []string{"a", "b.c", "d"}, false},
		"version only":              {`<ItemGroup><PackageVersion Include="A" /><PackageReference Update="B" Version="2" /></ItemGroup>`, nil, false},
		"target":                    {`<Target Name="x"><ItemGroup><PackageReference Include="A" /></ItemGroup></Target>`, nil, false},
		"comment":                   {`<!-- <PackageReference Include="A" /> <HintPath>a.dll</HintPath> -->`, nil, false},
		"expression":                {`<ItemGroup><PackageReference Include="$(A)" /></ItemGroup>`, nil, true},
		"condition of unknown use":  {when("'$(X)' == ''"), a, false},
		"true":                      {when("true"), a, false},
		"false":                     {when("false"), nil, false},
		"this framework":            {net8 + when("'$(TargetFramework)' == 'net8.0'"), a, false},
		"other framework":           {net8 + when("'$(TargetFramework)' == 'NET9.0'"), nil, false},
		"not this framework":        {net8 + when("'$(TargetFramework)' != 'net8.0'"), nil, false},
		"not another framework":     {net8 + when("'$(TargetFramework)' != 'net9.0'"), a, false},
		"one of two frameworks":     {`<PropertyGroup><TargetFrameworks>net8.0; net48</TargetFrameworks></PropertyGroup>` + when("'$(TargetFramework)' != 'net8.0'"), a, false},
		"added frameworks":          {net8 + `<PropertyGroup><TargetFrameworks>$(TargetFrameworks);$(More)</TargetFrameworks></PropertyGroup>` + when("'$(TargetFramework)' == 'net48'"), a, false},
		"framework not known":       {when("'$(TargetFramework)' == 'net48'"), a, false},
		"start of the framework":    {net8 + when("$(TargetFramework.StartsWith('net4'))"), nil, false},
		"such a start":              {net8 + when("$(TargetFramework.StartsWith('net8'))"), a, false},
		"other family":              {net8 + when("'$(TargetFrameworkIdentifier)' == '.NETFramework'"), nil, false},
		"this family":               {net8 + when("'$(TargetFrameworkIdentifier)' == '.NETCoreApp'"), a, false},
		"both":                      {net8 + when("'$(X)' == '' and '$(TargetFramework)' == 'net48'"), nil, false},
		"either":                    {net8 + when("'$(TargetFramework)' == 'net48' or '$(X)' == ''"), a, false},
		"not all":                   {net8 + when("!('$(X)' == '' and '$(TargetFramework)' == 'net48' and '$(X)' == '')"), a, false},
		"condition around it":       {net8 + `<Choose><When Condition="'$(TargetFramework)' == 'net48'"><ItemGroup><PackageReference Include="A" Condition="true" /></ItemGroup></When><Otherwise><ItemGroup><PackageReference Include="B" /></ItemGroup></Otherwise></Choose>`, []string{"b"}, false},
		"project by expression":     {`<ItemGroup><ProjectReference Include="$(Root)x.csproj" /></ItemGroup>`, nil, true},
		"scanned one":               {`<ItemGroup><ProjectReference Include="$(Root)\src/app.csproj;$(MSBuildThisFileDirectory)..\src\app.csproj;..\src\APP.csproj;%61pp.csproj" /></ItemGroup>`, nil, false},
		"all projects":              {`<ItemGroup><ProjectReference Include="..\**\*.csproj" /></ItemGroup>`, nil, false},
		"all projects around":       {`<ItemGroup><ProjectReference Include="..\..\**\*.csproj" /></ItemGroup>`, nil, true},
		"project of a web client":   {`<ItemGroup><ProjectReference Include="..\client\client.esproj" /></ItemGroup>`, nil, false},
		"project not in use":        {`<ItemGroup Condition="false"><ProjectReference Include="..\..\x.csproj" /></ItemGroup>`, nil, false},
		"project under one":         {`<ItemGroup Condition="'$(X)' == ''"><ProjectReference Include="..\..\x.csproj" /></ItemGroup>`, nil, true},
		"source outside":            {`<ItemGroup><Compile Include="..\..\x\*.cs" /></ItemGroup>`, nil, true},
		"source of the tree":        {`<ItemGroup><Compile Include="..\x\*.cs" /></ItemGroup>`, nil, false},
		"hint path":                 {`<ItemGroup><Reference Include="System.X"><Private>true</Private><HintPath>x</HintPath></Reference></ItemGroup>`, nil, true},
		"hint path attribute":       {`<ItemGroup><Reference Include="System.X" HintPath="x" /></ItemGroup>`, nil, true},
		"hint path of another":      {`<ItemGroup><Reference Include="System.X" /><X><HintPath>x</HintPath></X></ItemGroup>`, nil, false},
		"binary with a condition":   {`<ItemGroup Condition="'$(X)' == ''"><Content Include="x/A.DLL;b.txt" /></ItemGroup>`, nil, true},
		"binary not in use":         {`<ItemGroup Condition="false"><Content Include="x/A.dll" /></ItemGroup>`, nil, false},
		"escaped binary":            {`<ItemGroup><Content Include="x/A%2edll" /></ItemGroup>`, nil, true},
		"files with a binary":       {`<ItemGroup><Content Include="..\lib\**" /></ItemGroup>`, nil, true},
		"files without one":         {`<ItemGroup><Content Include="..\lib\*.json;..\doc\**" /></ItemGroup>`, nil, false},
		"output of the build":       {`<ItemGroup><None Include="$(OutputPath)\$(AssemblyName).dll" Pack="true" /></ItemGroup><Target Name="x"><ItemGroup><F Include="$(OutDir)*.dll" /></ItemGroup></Target>`, nil, false},
		"analyzer":                  {`<ItemGroup><Analyzer Include="x/A.dll" /></ItemGroup>`, nil, false},
		"many binaries":             {`<ItemGroup><Reference Include="lib/*" /></ItemGroup>`, nil, true},
		"by strong name":            {`<ItemGroup><Reference Include="System.Web, Version=4.0.0.0, Culture=neutral" /><Reference Include="PresentationCore" /></ItemGroup>`, nil, false},
		"name without a path":       {`<ItemGroup><Reference Include="Microsoft.Practices.X" /></ItemGroup>`, nil, true},
		"not closed":                {`<ItemGroup>`, nil, true},
		"characters":                {"<PropertyGroup><A>\xfc</A></PropertyGroup>" + when("true"), a, false},
		"import":                    {`<Import Project="..\eng\A.props" />`, a, false},
		"imports":                   {`<Import Project="..\eng\*.props" />`, a, false},
		"import by expression":      {`<Import Project="$(Root)eng/a.props" />`, a, false},
		"import from above":         {`<Import Project="$([MSBuild]::GetPathOfFileAbove('b.props', '$(MSBuildThisFileDirectory)../'))" />`, []string{"b"}, false},
		"import from nowhere":       {`<Import Project="$([MSBuild]::GetPathOfFileAbove('c.props'))" />`, nil, true},
		"import in a chain":         {`<Import Project="../eng/chain.xml" />`, []string{"b"}, false},
		"import of hidden files":    {`<Import Project="..\.build\deps.props" />`, []string{"c"}, false},
		"import from outside":       {`<Import Project="..\..\a.props" Condition="Exists('..\..\a.props')" />`, nil, true},
		"import of a missing file":  {`<Import Project="x.props" />`, nil, true},
		"import if it exists":       {`<Import Project="x.props" Condition="Exists('x.props')" />`, nil, false},
		"import of the toolchain":   {`<Import Project="$(MSBuildExtensionsPath)\$(MSBuildToolsVersion)\Microsoft.Common.props" /><Import Project="$(MSBuildToolsPath)\Microsoft.CSharp.targets" /><Import Project="Sdk.props" Sdk="X" />`, nil, false},
		"import by a property":      {`<PropertyGroup><DirectoryBuildPropsPath>..\eng\a.props</DirectoryBuildPropsPath></PropertyGroup>`, a, false},
		"import by a set property":  {shared + `<Import Project="$(Shared)a.props" />`, a, false},
		"set by a property":         {shared + `<PropertyGroup><Eng>$(Shared)/x/..</Eng></PropertyGroup><Import Project="$(Eng)/a.props" />`, a, false},
		"set to the outside":        {outside + `<Import Project="$(Shared)a.props" />`, nil, true},
		"set twice":                 {shared + outside + `<Import Project="$(Shared)a.props" />`, nil, true},
		"set to itself":             {`<PropertyGroup><A>$(A)</A></PropertyGroup><Import Project="$(A)a.props" />`, nil, true},
		"set in a later file":       {`<Import Project="$(Later)a.props" /><Import Project="../eng/later.xml" />`, a, false},
		"set by an imported file":   {`<Import Project="$(DepsFile)" Condition="Exists('$(DepsFile)')" /><Import Project="$(MSBuildThisFileDirectory)..\eng\paths.xml" />`, a, false},
		"set twice, once later":     {shared + `<Import Project="$(Shared)a.props" /><Import Project="$(MSBuildThisFileDirectory)..\eng\paths.xml" />`, nil, true},
		"name of the project":       {`<Import Project="..\names\$(MSBuildProjectName).props" Condition="Exists('x')" />`, []string{"e"}, false},
		"path of the project":       {`<Import Project="$(MSBuildProjectFullPath).local.props" Condition="Exists('x')" />`, []string{"f"}, false},
		"path of the file":          {`<Import Project="$(MSBuildThisFileFullPath).local.props" /><Import Project="$(MSBuildThisFile).local.props" />`, []string{"f"}, false},
		"other property of MSBuild": {`<Import Project="$(MSBuildStartupDirectory)/a.props" Condition="Exists('x')" />`, nil, true},
		"property of the SDK":       {`<PropertyGroup><AfterMicrosoftNETSdkTargets>..\eng\a.props</AfterMicrosoftNETSdkTargets></PropertyGroup>`, a, false},
		"files by a parent":         {`<ItemGroup><Content Include="$(SolutionDir)..\lib\**" /></ItemGroup>`, nil, true},
		"outside files by name":     {`<ItemGroup><None Include="..\..\lib\Acme.*" /></ItemGroup>`, nil, true},
		"hidden files":              {`<ItemGroup><Content Include="..\.lib\**" /></ItemGroup>`, nil, true},
		"files of the output":       {`<ItemGroup><Content Include="bin\x\**" /></ItemGroup>`, nil, true},
		"list of imports":           {`<Import Project="..\eng\a.props;..\b.props" />`, []string{"a", "b"}, false},
		"removed package":           {`<Import Project="..\eng\a.props" /><ItemGroup><PackageReference Remove="A" /></ItemGroup>`, nil, false},
		"replaced package":          {`<Import Project="..\eng\a.props" /><ItemGroup><PackageReference Remove="A" /><PackageReference Include="A" /></ItemGroup>`, a, false},
		"removed at times":          {`<Import Project="..\eng\a.props" /><ItemGroup Condition="'$(X)' == ''"><PackageReference Remove="A" /></ItemGroup>`, a, false},
		"unset with a parent":       {`<Import Project="$(Root)/../../a.props" />`, nil, true},
		"unset and not there":       {`<Import Project="$(SolutionDir)\.nuget\NuGet.targets" Condition="Exists('$(SolutionDir)\.nuget\NuGet.targets')" />`, nil, false},
		"all below a directory":     {`<Import Project="..\eng\**\*.props" />`, []string{"a", "d"}, false},
		"all kinds of files":        {`<Import Project="..\eng\*.*" />`, nil, true},
		"above, from its directory": {`<Import Project="$([MSBuild]::GetPathOfFileAbove('own.props'))" />`, a, false},
		"above, from the parent":    {`<Import Project="$([MSBuild]::GetPathOfFileAbove('own.props', '$(MSBuildThisFileDirectory)..'))" />`, []string{"b"}, false},
		"directory above":           {`<Import Project="$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), 'global.json'))\eng\a.props" Condition="'$(X)' != 'y'" />`, a, false},
		"root by a file":            {`<PropertyGroup><RepoRoot>$([MSBuild]::GetDirectoryNameOfFileAbove('$(MSBuildThisFileDirectory)', 'global.json'))\</RepoRoot></PropertyGroup><Import Project="$(RepoRoot)eng\a.props" />`, a, false},
		"outside project by one":    {outside + `<ItemGroup><ProjectReference Include="$(Shared)app.csproj" /></ItemGroup>`, nil, true},
		"outside source by one":     {outside + `<ItemGroup><Compile Include="$(Shared)*.cs" /></ItemGroup>`, nil, true},
		"generated source":          {`<ItemGroup><Compile Include="$(IntermediateOutputPath)a.cs" /></ItemGroup>`, nil, false},
		"outside XAML":              {`<ItemGroup><Page Include="..\..\x\a.xaml" /></ItemGroup>`, nil, true},
		"hidden projects":           {`<ItemGroup><ProjectReference Include="..\.deps\**\*.csproj" /></ItemGroup>`, nil, true},
		"outside files":             {`<ItemGroup><Content Include="..\..\lib\**" /></ItemGroup>`, nil, true},
		"outside text":              {`<ItemGroup><Content Include="..\..\lib\*.txt" /></ItemGroup>`, nil, false},
		"files by a property":       {`<ItemGroup><Content Include="$(SolutionDir)lib\**" /></ItemGroup>`, nil, true},
		"other files by one":        {`<ItemGroup><Content Include="$(SolutionDir)doc\**" /></ItemGroup>`, nil, false},
		"operator in a string":      {when("'$(X)' != 'a and false'"), a, false},
		"operators without a space": {net8 + when("('$(X)'=='')or ('$(Y)'=='')and('$(TargetFramework)'=='net48')"), a, false},
		"nested parentheses":        {net8 + when("('$(X)'=='' And ('$(TargetFramework)'=='net48' Or false))"), nil, false},
		"open parenthesis":          {when("(false"), a, false},
		"early choice":              {net8 + `<Choose><When Condition="'$(TargetFramework)' != 'net8.0'"><ItemGroup><PackageReference Include="A" /></ItemGroup></When></Choose>`, a, false},
		"import of itself":          {`<Import Project="app.csproj" />`, nil, false},
	} {
		heads := []string{""}
		if name == "list" || name == "characters" {
			heads = append(heads, "\ufeff", `<?xml version="1.0" encoding="windows-1252"?>`)
		}
		for _, head := range heads {
			dir := t.TempDir()
			for file, body := range map[string]string{
				"src/app.csproj":             head + "<Project>" + tc.body + "</Project>",
				"eng/A.props":                `<Project><ItemGroup><PackageReference Include="A" /></ItemGroup></Project>`,
				"b.props":                    `<Project><ItemGroup><PackageReference Include="B" /></ItemGroup></Project>`,
				"eng/chain.xml":              `<Project><Import Project="$(MSBuildThisFileDirectory)..\b.props" /></Project>`,
				".build/deps.props":          `<Project><ItemGroup><PackageReference Include="C" /></ItemGroup></Project>`,
				"broken.targets":             "<Project>",
				"lib/x/Acme.dll":             "",
				"eng/x/y/d.props":            `<Project><ItemGroup><PackageReference Include="D" /></ItemGroup></Project>`,
				"eng/later.xml":              `<Project><PropertyGroup><Later>$(MSBuildThisFileDirectory)</Later></PropertyGroup></Project>`,
				"eng/paths.xml":              `<Project><PropertyGroup><DepsFile>$(MSBuildThisFileDirectory)a.props</DepsFile><Shared>..\x\</Shared></PropertyGroup></Project>`,
				"names/app.props":            `<Project><ItemGroup><PackageReference Include="E" /></ItemGroup></Project>`,
				"src/app.csproj.local.props": `<Project><ItemGroup><PackageReference Include="F" /></ItemGroup></Project>`,
				"src/own.props":              `<Project><ItemGroup><PackageReference Include="A" /></ItemGroup></Project>`,
				"own.props":                  `<Project><ItemGroup><PackageReference Include="B" /></ItemGroup></Project>`,
				"global.json":                "{}",
			} {
				writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
			}
			build := ReadDotNetBuild(t.Context(), dir)
			if packages := slices.Sorted(maps.Keys(build.Packages)); build.OtherCode != tc.other || len(build.Projects) != 1 || !tc.other && !slices.Equal(packages, tc.packages) {
				t.Errorf("%s: %+v, want %q and %v", name, build, tc.packages, tc.other)
			}
		}
	}
	if build := ReadDotNetBuild(t.Context(), filepath.Join(t.TempDir(), "missing")); !build.OtherCode {
		t.Error("a missing directory counts as read")
	}
}

// MSBuild reads some files without an import, and only for the projects below them.
func TestReadDotNetBuildOfFilesWithoutAnImport(t *testing.T) {
	const reference = `<Project><ItemGroup><PackageReference Include="A" /></ItemGroup></Project>`
	for file, want := range map[string]bool{
		"src/Directory.Build.props": true, "Directory.Build.targets": true, "directory.packages.props": true,
		"src/app/app.csproj.user": true, "other/Directory.Build.props": false, "src/build.props": false, "src/app/app.targets": false,
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "src", "app", "app.csproj"), "<Project />")
		writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), reference)
		if build := ReadDotNetBuild(t.Context(), dir); build.OtherCode || build.Packages["a"] != want {
			t.Errorf("%s: %+v, want %v", file, build, want)
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "src", "app", "app.csproj"), "<Project />")
	writeFile(t, filepath.Join(dir, "Directory.Build.props"), reference)
	writeFile(t, filepath.Join(dir, "src", "Directory.Build.props"), "<Project />")
	if build := ReadDotNetBuild(t.Context(), dir); build.OtherCode || build.Packages["a"] {
		t.Errorf("MSBuild takes the nearest file only: %+v", build)
	}
}

// The scan reads the projects of the repository below packages/.
func TestReadDotNetBuildBelowPackages(t *testing.T) {
	for pattern, other := range map[string]bool{`wwwroot\**`: false, `..\web2\**`: false, `..\..\packages\X\**`: false, `..\..\src\packages\**`: true, `bin\**`: true} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "packages", "web", "web.csproj"), `<Project><ItemGroup><Content Include="`+pattern+`" /></ItemGroup></Project>`)
		if build := ReadDotNetBuild(t.Context(), dir); build.OtherCode != other {
			t.Errorf("%s: %+v, want %v", pattern, build, other)
		}
	}
}

func TestReadDotNetBuildIsBounded(t *testing.T) {
	longPattern := map[string]string{"a.csproj": `<Project><ItemGroup><Content Include="*` + strings.Repeat("a", 1_900_000) + `" /></ItemGroup></Project>`}
	for i := range 200 {
		longPattern[fmt.Sprintf("%d.dll", i)] = ""
	}
	manyDirectories := map[string]string{"a.csproj": `<Project><Import Project="` + strings.Repeat("**/", 1_300) + `b.props" /></Project>`}
	for i := range 300 {
		manyDirectories[strings.Repeat(strings.Repeat("d", 200)+"/", 15)+fmt.Sprintf("%d.props", i)] = ""
	}
	deep := strings.Repeat(strings.Repeat("d", 200)+"/", 15)
	for name, files := range map[string]map[string]string{
		"many references":               {deep + "a.csproj": `<Project><ItemGroup><ProjectReference Include="` + strings.Repeat("a.csproj;", 200_000) + `" /></ItemGroup></Project>`},
		"many conditions":               {"a.csproj": "<Project>" + strings.Repeat(`<A Condition="'$(X)' == ''"><PackageReference Include="a" />`, 20_000) + strings.Repeat("</A>", 20_000) + "</Project>"},
		"long condition":                {"a.csproj": `<Project><ItemGroup Condition="` + strings.Repeat("( and or ", 200_000) + `"><PackageReference Include="a" /></ItemGroup></Project>`},
		"long pattern":                  longPattern,
		"long import":                   {"a.csproj": `<Project><Import Project="*` + strings.Repeat("a", 1_900_000) + `.props" /></Project>`, "b.props": "<Project />"},
		"pattern at the limit":          {"a.csproj": `<Project><ItemGroup>` + strings.Repeat(`<Content Include="`+strings.Repeat("*a", 2_000)+`" />`, 400) + `</ItemGroup></Project>`, strings.Repeat(strings.Repeat("a", 200)+"/", 15) + "a.dll": ""},
		"directories above":             {"a.csproj": "<Project>" + strings.Repeat(`<Import Project="$([MSBuild]::GetDirectoryNameOfFileAbove('`+strings.Repeat("a/", 1_950)+`', 'x.props'))/y.props" Condition="Exists('x')" />`, 400) + "</Project>", "x.props": "<Project />"},
		"many directories in a pattern": manyDirectories,
		"missing imports":               {"a.csproj": `<Project><ImportGroup Condition="'` + strings.Repeat("a", 1_000_000) + `' == Exists('x')">` + strings.Repeat(`<Import Project="x.props" />`, 30_000) + `</ImportGroup></Project>`},
		"many imports":                  {"a.csproj": "<Project>" + strings.Repeat(`<Import Project="*.props" />`, 60_000) + "</Project>", "b.props": "<Project />"},
	} {
		dir := t.TempDir()
		for file, body := range files {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), body)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		ReadDotNetBuild(t.Context(), dir)
		runtime.ReadMemStats(&after)
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s took %v", name, d)
		}
		if size := (after.TotalAlloc - before.TotalAlloc) >> 20; size > 2_000 {
			t.Errorf("%s allocated %d MB", name, size)
		}
	}
}

func TestReadDotNetBuildStopsWithTheContext(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.csproj"), "<Project />")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if build := ReadDotNetBuild(ctx, dir); !build.OtherCode {
		t.Errorf("a cancelled scan counts as complete: %+v", build)
	}
}

// What a hidden directory has in XAML can only add a reference.
func TestXAMLInAHiddenDirectory(t *testing.T) {
	for file, complete := range map[string]bool{".vs/a.xaml": true, ".vs/a.cs": false} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.cs"), "using System;\n")
		writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), "")
		graph, err := NewDotNetScanner().ScanImports(t.Context(), dir)
		if err != nil || graph.Complete() != complete || graph.AnyPackage != complete {
			t.Errorf("%s: %+v, %v", file, graph, err)
		}
	}
}

func TestXAMLReferences(t *testing.T) {
	const maui = "http://schemas.microsoft.com/dotnet/maui/global" // implied when a file has no default namespace
	for name, tc := range map[string]struct {
		body                      string
		namespace, assembly, urls string
		any                       bool
	}{
		"one segment":         {body: `<A xmlns:c="clr-namespace:Dapper" />`, namespace: "dapper"},
		"with an assembly":    {body: `<A xmlns:c = 'clr-namespace:Acme.Controls;assembly=Acme' />`, namespace: "acme.controls", assembly: "acme"},
		"assembly only":       {body: `<A xmlns:c="clr-namespace:;assembly=Dapper" />`, assembly: "dapper"},
		"using":               {body: `<A xmlns:c="using:Acme" />`, namespace: "acme"},
		"other letters":       {body: `<A xmlns:é="using:D&#97;pper" />`, namespace: "dapper"},
		"resource":            {body: `<ResourceDictionary Source="/Acme.Metro;component/a.xaml" />`, namespace: "acme.metro", assembly: "acme.metro"},
		"pack resource":       {body: `<A Source="pack://application:,,,/Fluent;V1.0;Component/a.xaml" />`, assembly: "fluent"},
		"Avalonia resource":   {body: `<A Source="avares://AvaloniaEdit/a.xaml" />`, assembly: "avaloniaedit"},
		"library":             {body: `<A xmlns="https://github.com/avaloniaui/" />`, urls: "https://github.com/avaloniaui"},
		"with a condition":    {body: `<A xmlns:c="http://example.com/x?IsApiContractPresent(a,1)" />`, urls: "http://example.com/x http://example.com/x?IsApiContractPresent(a,1)"},
		"comment":             {body: `<!-- <A xmlns:c="http://example.com/x" /> -->`},
		"UTF-16":              {body: "<\x00A\x00", any: true},
		"another encoding":    {body: "<A Title=\"M\xfc\" />", any: true},
		"more than the limit": {body: strings.Repeat(" ", defaultMaxFileBytes+1), any: true},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a.axaml"), tc.body)
		writeFile(t, filepath.Join(dir, "a.cs"), "using System;\n")
		graph, err := NewDotNetScanner().ScanImports(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if graph.AnyPackage != tc.any || tc.namespace != "" && !slices.Contains(graph.ImportedPackages, tc.namespace) || !graph.Complete() ||
			strings.Join(graph.Assemblies, " ") != tc.assembly || strings.TrimSpace(strings.ReplaceAll(strings.Join(graph.XMLNamespaces, " "), maui, "")) != tc.urls ||
			!tc.any && slices.Contains(graph.XMLNamespaces, maui) == strings.Contains(tc.body, "xmlns=") {
			t.Errorf("%s: %+v, want %+v", name, graph, tc)
		}
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.cs"), "using System;\n[assembly: XmlnsDefinition(\"http://my/x\", \"Dapper\", AssemblyName = \"Dapper.Core\")]\n")
	writeFile(t, filepath.Join(dir, "b.cs"), "var uri = new Uri(\"pack://application:,,,/Fluent;component/a.xaml\");\n")
	graph, err := NewDotNetScanner().ScanImports(t.Context(), dir)
	if err != nil || !slices.Contains(graph.Assemblies, "fluent") || !slices.Contains(graph.ImportedPackages, "dapper") || !slices.Contains(graph.Assemblies, "dapper.core") {
		t.Errorf("definition of an XML namespace: %+v, %v", graph, err)
	}
}

func TestMSBuildFrameworkAndFileBudgets(t *testing.T) {
	f := readMSBuildFile([]byte("<Project><PropertyGroup><TargetFramework>"+strings.Repeat("x", maxMSBuildValue+1)+"</TargetFramework></PropertyGroup></Project>"), "a.csproj", maxMSBuildItems)
	if f == nil || !f.unknownFramework || len(f.frameworks) != 0 {
		t.Fatal("oversized framework must remain unknown")
	}
	dir := t.TempDir()
	body := "<Project />"
	writeFile(t, filepath.Join(dir, "a.csproj"), body)
	writeFile(t, filepath.Join(dir, "b.csproj"), body)
	limits := defaultScanLimits()
	limits.maxSourceBytes = int64(len(body))
	own := newOwnPackages(dir, limits)
	defer own.close()
	b := msbuildReader{own: own, limits: limits, files: map[string]*msbuildFile{}}
	first := b.file("a.csproj")
	if first == nil || b.file("a.csproj") != first || b.unclear {
		t.Fatal("reusing a cached file consumed the byte budget")
	}
	if b.file("b.csproj") != nil || !b.unclear {
		t.Fatal("exceeding the byte budget must leave the scan unknown")
	}
}

func TestMSBuildRemoveWithMultipleImports(t *testing.T) {
	for _, tc := range []struct {
		name, project, targets string
		want                   bool
	}{
		{"imports before removal", `<Import Project="../first.props"/><Import Project="../other.props"/><ItemGroup><PackageReference Remove="A"/></ItemGroup>`, "", false},
		{"import after removal", `<ItemGroup><PackageReference Remove="A"/></ItemGroup><Import Project="../first.props"/>`, "", true},
		{"implicit targets can add later", `<Import Project="../first.props"/><ItemGroup><PackageReference Remove="A"/></ItemGroup>`, `<Project><ItemGroup><PackageReference Include="A"/></ItemGroup></Project>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "src", "app.csproj"), "<Project>"+tc.project+"</Project>")
			writeFile(t, filepath.Join(dir, "first.props"), `<Project><ItemGroup><PackageReference Include="A"/></ItemGroup></Project>`)
			writeFile(t, filepath.Join(dir, "other.props"), "<Project/>")
			if tc.targets != "" {
				writeFile(t, filepath.Join(dir, "Directory.Build.targets"), tc.targets)
			}
			build := ReadDotNetBuild(t.Context(), dir)
			if build.OtherCode || build.Packages["a"] != tc.want {
				t.Fatalf("build = %+v, want package A = %v", build, tc.want)
			}
		})
	}
}

func TestMSBuildCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, body        string
		unknown, packageA bool
	}{
		{"relative skipped source", `<ItemGroup><Compile Include="bin/Shared.cs"/></ItemGroup>`, true, false},
		{"conditional missing import", `<Import Project="missing.props" Condition="false"/>`, false, false},
		{"inactive import group", `<ImportGroup Condition="false And '$(TargetFramework)' == 'net9.0'"><Import Project="missing.props"/></ImportGroup>`, false, false},
		{"framework set after import", `<Import Project="missing.props" Condition="'$(TargetFramework)' != 'net8.0'"/><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>`, true, false},
		{"implicit props removed", `<ItemGroup><PackageReference Remove="A"/></ItemGroup>`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "app.csproj"), "<Project>"+tc.body+"</Project>")
			if tc.name == "implicit props removed" {
				writeFile(t, filepath.Join(dir, "Directory.Build.props"), `<Project><ItemGroup><PackageReference Include="A"/></ItemGroup></Project>`)
			}
			got := ReadDotNetBuild(t.Context(), dir)
			if got.OtherCode != tc.unknown || got.Packages["a"] != tc.packageA {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestMSBuildCancelledDuringLookup(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "app.csproj"), "<Project/>")
	writeFile(t, filepath.Join(dir, "Directory.Build.props"), "<Project/>")
	limits := defaultScanLimits()
	own := newOwnPackages(dir, limits)
	defer own.close()
	b := msbuildReader{own: own, limits: limits, build: &DotNetBuild{Packages: map[string]bool{}}, paths: map[string]string{"directory.build.props": "Directory.Build.props"}, byName: map[string][]string{"directory.build.props": {"directory.build.props"}}, files: map[string]*msbuildFile{}, cancelled: func() bool { return true }}
	b.readProject(&DotNetProject{Path: "app.csproj"})
	if !b.unclear {
		t.Fatal("cancelled lookup must be incomplete")
	}
}

func TestMSBuildPropertyWorkBudget(t *testing.T) {
	dir := t.TempDir()
	limits := defaultScanLimits()
	own := newOwnPackages(dir, limits)
	defer own.close()
	file := &msbuildFile{dir: ".", properties: map[string][]string{"x": {"a", "a", "a"}}}
	project := &msbuildProject{read: []*msbuildFile{file}}
	b := msbuildReader{own: own, limits: limits, work: maxMSBuildWork - 2, cancelled: func() bool { return false }}
	_, state := b.resolve("$(X)/test", file, project, ".")
	if state != pathUnclear || !b.unclear {
		t.Fatal("property definitions must consume work budget")
	}
}
