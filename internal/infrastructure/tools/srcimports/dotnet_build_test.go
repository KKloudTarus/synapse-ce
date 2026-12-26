package srcimports

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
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

func TestReadDotNetBuildVersions(t *testing.T) {
	manyFrameworks := ""
	for i := range 65 {
		manyFrameworks += fmt.Sprintf("net%d.0;", 10+i)
	}
	const net8 = `<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>`
	const two = `<PropertyGroup><TargetFrameworks>net6.0;net8.0</TargetFrameworks></PropertyGroup>`
	const pins = `<PropertyGroup><CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled></PropertyGroup>`
	reference := func(rest string) string { return `<ItemGroup><PackageReference Include="A"` + rest + `</ItemGroup>` }
	central := func(items string) string { return `<ItemGroup>` + items + `</ItemGroup>` }
	for name, tc := range map[string]struct {
		project string
		shared  string // Directory.Packages.props
		want    string // a question mark is a version that is not certain, and a tilde stands before what can be left out
	}{
		"attribute":        {`<ItemGroup><PackageReference Include="A;B" Version="1.0" /></ItemGroup>`, "", ":a=1.0 :b=1.0"},
		"element":          {reference(`><Version> 1.0-beta.1 </Version><PrivateAssets>all</PrivateAssets></PackageReference>`), "", ":a=1.0-beta.1"},
		"none":             {reference(` />`), "", ":a=?"},
		"range":            {reference(` Version="[1.0,2.0)" />`), "", ":a=[1.0,2.0)"},
		"for all projects": {``, central(`<GlobalPackageReference Include="A" Version="1.0" />`), ":a=1.0"},
		"in a target":      {`<Target Name="x">` + reference(` Version="1.0" />`) + `</Target>`, "", ":a=?"},
		"unused":           {reference(` Version="1.0" />`), central(`<PackageVersion Include="B" Version="1.0" />`), ":a=1.0"},

		"property":                {`<PropertyGroup><V>1.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=1.0"},
		"property in a version":   {`<PropertyGroup><V>1.2</V></PropertyGroup>` + reference(` Version="$(V).3" />`), "", ":a=1.2.3"},
		"property set twice":      {`<PropertyGroup><V>1.0</V><V>2.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"property at times":       {`<PropertyGroup><V Condition="'$(CI)' == 'true'">1.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"property with a default": {`<PropertyGroup><V Condition="'$(V)' == ''">1.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=1.0"},
		"unset property":          {reference(` Version="$(V)" />`), "", ":a=?"},
		"property of itself":      {`<PropertyGroup><V>$(V)$(V)</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"function":                {reference(` Version="$([System.String]::Copy('1.0'))" />`), "", ":a=?"},

		"central":                       {reference(` />`), central(`<PackageVersion Include="A"><Version>1.0</Version></PackageVersion>`), ":a=1.0"},
		"central, with an override":     {reference(` VersionOverride="2.0" />`), central(`<PackageVersion Include="A" Version="1.0" />`), ":a=2.0"},
		"override as an element":        {reference(`><VersionOverride>2.0</VersionOverride></PackageReference>`), central(`<PackageVersion Include="A" Version="1.0" />`), ":a=2.0"},
		"override from a property":      {`<PropertyGroup><V>2.0</V></PropertyGroup>` + reference(` VersionOverride="$(V)" />`), central(`<PackageVersion Include="A" Version="1.0" />`), ":a=?"},
		"override at times":             {reference(`><VersionOverride Condition="'$(CI)' == 'true'">2.0</VersionOverride></PackageReference>`), central(`<PackageVersion Include="A" Version="1.0" />`), ":a=?"},
		"override by an update":         {reference(` />`) + `<ItemGroup><PackageReference Update="A" VersionOverride="2.0" /></ItemGroup>`, central(`<PackageVersion Include="A" Version="1.0" />`), ":a=?"},
		"version and override":          {reference(` Version="1.0" VersionOverride="2.0" />`), "", ":a=?"},
		"empty version":                 {reference(` Version=""><Version></Version></PackageReference>`), central(`<PackageVersion Include="A" Version="1.0" />`), ":a=1.0"},
		"central update":                {reference(` />`), central(`<PackageVersion Include="A" Version="1.0" /><PackageVersion Update="A" Version="3.0" />`), ":a=?"},
		"central update to the same":    {reference(` />`), central(`<PackageVersion Include="A" Version="1.0" /><PackageVersion Update="A" Version="1.0" />`), ":a=1.0"},
		"central version of an unknown": {reference(` />`), central(`<PackageVersion Include="A" Version="1.0" /><PackageVersion Include="$(N)" Version="3.0" />`), ":a=?"},
		"update of all":                 {reference(` Version="1.0" /><PackageReference Update="@(PackageReference)" Version="3.0" />`), "", ":a=?"},
		"update":                        {reference(` Version="1.0" /><PackageReference Update="A" Version="2.0" />`), "", ":a=?"},
		"update of another":             {`<ItemGroup><PackageReference Update="A" Version="2.0" /></ItemGroup>`, "", ""},
		"replaced reference":            {`<ItemGroup><PackageReference Remove="A" /><PackageReference Include="A" Version="2.0" /></ItemGroup>`, central(`<PackageReference Include="A" Version="1.0" />`), ":a=?"},
		"other kind of reference":       {reference(` /><LatestPackageReference Include="A" Version="1.0" />`), central(`<PackageVersion Include="A" Version="3.0" />`), ":a=?"},

		"reference at times":         {reference(` Version="1.0" Condition="'$(CI)' == 'true'" />`), "", ":a=1.0"},
		"also at other times":        {reference(` Version="1.0" Condition="'$(CI)' == 'true'" /><PackageReference Include="A" Version="1.0" />`), "", ":a=1.0"},
		"function of the framework":  {two + reference(` Version="1.0" Condition="!$(TargetFramework.StartsWith('net4'))" />`), "", "net6.0:a=1.0 net8.0:a=1.0"},
		"choice":                     {net8 + `<Choose><When Condition="'$(TargetFramework)' == 'net8.0'">` + reference(` Version="1.0" />`) + `</When></Choose>`, "", "net8.0:a=1.0"},
		"condition in parentheses":   {two + reference(` Version="1.0" Condition="('$(TargetFramework)' == 'net8.0' or false) and true" />`), "", "net8.0:a=1.0"},
		"only added by a target":     {`<Target Name="x">` + reference(` Version="1.0" />`) + `</Target>`, "", ":a=?"},
		"version of the own package": {reference(` />`) + `<Target Name="x"><PropertyGroup><PackageVersion>$(V)</PackageVersion></PropertyGroup></Target>`, central(`<PackageVersion Include="A" Version="1.0" />`), ":a=1.0"},

		"framework of a property":   {`<PropertyGroup><T>net6.0;net8.0</T><TargetFrameworks>$(T);net9.0</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), "", "net6.0:a=1.0 net8.0:a=1.0 net9.0:a=1.0"},
		"framework not certain":     {`<PropertyGroup><T Condition="'$(CI)' == 'true'">net6.0</T><TargetFrameworks>$(T);net9.0</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" Condition="'$(TargetFramework)' == 'net6.0'" />`), "", ":a=?"},
		"framework over a property": {net8 + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>$(T)</TargetFramework></PropertyGroup>`, "net8.0:a=1.0"},
		"framework by default":      {`<PropertyGroup><TargetFramework Condition="'$(TargetFramework)' == ''">net8.0</TargetFramework></PropertyGroup>` + reference(` Version="1.0" />`), "", "net8.0:a=1.0"},
		"framework at times":        {`<PropertyGroup><TargetFrameworks>net8.0</TargetFrameworks><TargetFrameworks Condition="'$(OS)' == 'Windows_NT'">$(TargetFrameworks);net8.0-windows</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), "", "net8.0-windows:a=1.0 net8.0:a=1.0"},
		"framework without an SDK":  {`<PropertyGroup><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup>` + reference(` Version="1.0" />`), "", "net472:a=1.0"},
		"other version of the kind": {`<PropertyGroup><TargetFrameworkVersion>v8.0</TargetFrameworkVersion></PropertyGroup>` + reference(` Version="1.0" />`), "", ":a=?"},
		"no framework anywhere":     {`<!-- TargetFramework -->` + reference(` Version="1.0" />`), "", ":a=?"},
		"too many frameworks":       {`<PropertyGroup><TargetFrameworks>` + manyFrameworks + `</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), "", ":a=?"},

		"condition in a target":       {`<Target Name="x" Condition="'$(CI)' == 'true'">` + reference(` Version="1.0" />`) + `</Target>`, "", ":a=?"},
		"condition around another":    {`<ItemGroup Condition="'$(CI)' == 'true'"><PackageReference Include="A" Version="1.0" Condition="true" /></ItemGroup>`, "", ":a=1.0"},
		"no framework in an old file": {`<PropertyGroup><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup>` + reference(` Version="1.0" Condition="'$(TargetFramework)' != 'net472'" />`), "", "net472:a=1.0"},
		"long framework":              {`<PropertyGroup><TargetFramework>` + strings.Repeat("a", 5_000) + `</TargetFramework></PropertyGroup>` + reference(` Version="1.0" />`), "", ":a=?"},

		"for one framework":         {net8 + reference(` Version="1.0" Condition="'$(TargetFramework)' == 'net48'" /><PackageReference Include="A" Version="2.0" Condition="'$(TargetFramework)' == 'net8.0'" />`), "", "net8.0:a=2.0"},
		"for each framework":        {two + reference(` />`), central(`<PackageVersion Include="A" Version="1.0" Condition="'$(TargetFramework)' == 'net6.0'" /><PackageVersion Include="A" Version="2.0" Condition="'$(TargetFramework)' != 'net6.0'" />`), "net6.0:a=1.0 net8.0:a=2.0"},
		"only in one framework":     {two + reference(` Version="1.0" Condition="'$(TargetFramework)' == 'net6.0'" />`), "", "net6.0:a=1.0"},
		"under an unread condition": {net8 + reference(` Version="1.0" /><PackageReference Update="A" Version="2.0" Condition="'$(CI)' == 'true'" />`), "", "net8.0:a=?"},

		"framework replaced":            {net8 + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>`, "net8.0:a=1.0"},
		"frameworks replaced":           {two + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net5.0</TargetFramework></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0"},
		"frameworks before a framework": {net8 + reference(` Version="1.0" />`), `<PropertyGroup><TargetFrameworks>net6.0</TargetFrameworks></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0"},
		"framework set at times":        {`<PropertyGroup><TargetFramework Condition="'$(CI)' == 'true'">net8.0</TargetFramework></PropertyGroup>` + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0"},
		"framework added":               {`<PropertyGroup><TargetFrameworks>$(TargetFrameworks);net8.0</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), `<PropertyGroup><TargetFrameworks>net6.0</TargetFrameworks></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0"},

		"no central versions": {`<PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup>` + reference(` /><PackageReference Include="B" Version="2.0" />`), central(`<PackageVersion Include="A" Version="1.0" /><PackageVersion Include="B" Version="1.0" />`), ":a=? :b=2.0"},
		"pinned":              {reference(` Version="1.0" />`), pins, ":a=?"},
		"not pinned":          {reference(` Version="1.0" />`), strings.Replace(pins, "true", "false", 1), ":a=1.0"},

		"removed":                   {reference(` Version="1.0" /><PackageReference Remove="A" Condition="'$(CI)' == 'true'" />`), "", ":a=?"},
		"changed by a target":       {reference(` Version="1.0" />`) + `<Target Name="x"><ItemGroup><PackageReference Update="A" Version="2.0" /></ItemGroup></Target>`, "", ":a=?"},
		"only changed by a target":  {reference(` />`) + `<Target Name="x"><ItemGroup><PackageReference Update="A" Version="2.0" /></ItemGroup></Target>`, "", ":a=?"},
		"framework of a target":     {`<Target Name="x"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Target>` + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0"},
		"only of an unknown":        {reference(` />`), central(`<PackageVersion Include="$(N)" Version="3.0" />`), ":a=?"},
		"removed by a target":       {reference(` Version="1.0" />`) + `<Target Name="x"><ItemGroup><PackageReference Remove="A" /></ItemGroup></Target>`, "", ":a=?"},
		"property set by a target":  {reference(` Version="$(V)" />`) + `<Target Name="x"><PropertyGroup><V>1.0</V></PropertyGroup></Target>`, "", ":a=?"},
		"property set later":        {`<PropertyGroup><W>-beta</W></PropertyGroup>` + reference(` Version="$(V)" />`), `<PropertyGroup><V>1.0$(W)</V></PropertyGroup>`, ":a=?"},
		"properties side by side":   {`<PropertyGroup><V>1.0</V><W>-beta</W></PropertyGroup>` + reference(` Version="$(V)$(W)" />`), "", ":a=1.0-beta"},
		"default of another one":    {`<PropertyGroup><V Condition="'$(W)' == ''">1.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"default under a condition": {`<PropertyGroup Condition="'$(CI)' == 'true'"><V Condition="'$(V)' == ''">1.0</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"version at times":          {reference(`><Version Condition="'$(CI)' == 'true'">1.0</Version></PackageReference>`), "", ":a=?"},
		"only an update at times":   {reference(` /><PackageReference Update="A" Version="1.0" Condition="'$(CI)' == 'true'" />`), "", ":a=?"},
		"only an update":            {reference(` />`), `<ItemGroup><PackageReference Update="A" Version="1.0" /></ItemGroup>`, ":a=1.0"},
		"default for all items":     {reference(` Version="1.0" />`) + `<ItemDefinitionGroup><PackageReference><VersionOverride>2.0</VersionOverride></PackageReference></ItemDefinitionGroup>`, "", ":a=?"},
		"other default for all":     {reference(` Version="1.0" />`) + `<ItemDefinitionGroup><PackageReference><PrivateAssets>all</PrivateAssets></PackageReference></ItemDefinitionGroup>`, "", ":a=1.0"},
		"escaped id":                {reference(` Version="1.0" /><PackageReference Update="%41" Version="2.0" />`), "", ":a=?"},
		"pattern":                   {reference(` Version="1.0" /><PackageReference Update="A*" Version="2.0" />`), "", ":a=?"},
		"long version":              {reference(` Version="1.0-` + strings.Repeat("a", 300) + `" />`), "", ":a=?"},
		"long property":             {`<PropertyGroup><V>1.0-` + strings.Repeat("a", 300) + `</V></PropertyGroup>` + reference(` Version="$(V)" />`), "", ":a=?"},
		"five versions":             {reference(`><Version>1</Version><Version>2</Version><Version>3</Version><Version>4</Version><Version>5</Version></PackageReference>`), "", ":a=?"},

		"no framework in the project":  {`<PropertyGroup><TargetFrameworks>;</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>`, "net6.0:a=1.0"},
		"both framework properties":    {net8 + `<PropertyGroup><TargetFrameworks>net9.0</TargetFrameworks></PropertyGroup>` + reference(` Version="1.0" />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>`, "net6.0:a=1.0 net8.0:a=1.0 net9.0:a=1.0"},
		"choice before the framework":  {net8 + reference(` />`), `<PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup><Choose><When Condition="'$(TargetFramework)' == 'net6.0'">` + central(`<PackageVersion Include="A" Version="1.0" />`) + `</When><Otherwise>` + central(`<PackageVersion Include="A" Version="3.0" />`) + `</Otherwise></Choose>`, "net8.0:a=?"},
		"desktop framework with a dot": {strings.Replace(net8, "net8.0", "net4.8", 1) + reference(` Version="3.0" Condition="'$(TargetFrameworkIdentifier)' == '.NETFramework'" /><PackageReference Include="A" Version="2.0" Condition="'$(TargetFrameworkIdentifier)' != '.NETFramework'" />`), "", "net4.8:a=?"},
	} {
		if !strings.Contains(tc.project+tc.shared, "TargetFramework") {
			tc.project = net8 + tc.project
			tc.want = strings.TrimSpace(strings.ReplaceAll(" "+tc.want, " :", " net8.0:"))
		}
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "app.csproj"), "<Project>"+tc.project+"</Project>")
		writeFile(t, filepath.Join(dir, "Directory.Packages.props"), "<Project>"+tc.shared+"</Project>")
		build := ReadDotNetBuild(t.Context(), dir)
		var got []string
		for framework, asked := range build.Projects[0].Asked {
			for id, version := range asked.Packages {
				got = append(got, framework+":"+id+"="+cmp.Or(version.Version, "?"))
			}
		}
		slices.Sort(got)
		if strings.Join(got, " ") != tc.want || build.OtherCode {
			t.Errorf("%s: %q (other code: %v), want %q", name, got, build.OtherCode, tc.want)
		}
	}
}

// An import that can stay out, or be another file, cannot decide a version alone.
func TestReadDotNetBuildVersionsOfUncertainImports(t *testing.T) {
	const reference = `<ItemGroup><PackageReference Include="A" /></ItemGroup>`
	version := func(kind, version string) string {
		return `<Project><ItemGroup><PackageVersion ` + kind + `="A" Version="` + version + `" /></ItemGroup></Project>`
	}
	for name, files := range map[string]map[string]string{
		"condition": {"app.csproj": reference, "legacy.props": version("Update", "1.0"),
			"Directory.Packages.props": `<Project><ItemGroup><PackageVersion Include="A" Version="3.0" /></ItemGroup><Import Project="legacy.props" Condition="'$(Legacy)' == 'true'" /></Project>`},
		"guessed path": {"app.csproj": reference + `<Import Project="$(Eng)versions.props" />`, "eng/versions.props": version("Include", "3.0"), "old/versions.props": version("Include", "1.0")},
		"update that comes first": {"app.csproj": `<ItemGroup><PackageReference Include="A" Version="3.0" /></ItemGroup>`,
			"Directory.Build.props": `<Project><ItemGroup><PackageReference Update="A" Version="1.0" /></ItemGroup></Project>`},
		"property of an import with a condition": {"app.csproj": `<Import Project="ci.props" Condition="'$(CI)' == 'true'" /><ItemGroup><PackageReference Include="A" Version="1.0$(Suffix)" /></ItemGroup>`,
			"ci.props": `<Project><PropertyGroup><Suffix>-ci</Suffix></PropertyGroup></Project>`},
		"property of an import below it": {"app.csproj": `<Import Project="ci.props" Condition="'$(CI)' == 'true'" /><ItemGroup><PackageReference Include="A" Version="1.0$(Suffix)" /></ItemGroup>`,
			"ci.props": `<Project><Import Project="more.props" /></Project>`, "more.props": `<Project><PropertyGroup><Suffix>-ci</Suffix></PropertyGroup></Project>`},
		"property of a guessed path": {"app.csproj": `<Import Project="$(Eng)/versions.props" /><ItemGroup><PackageReference Include="A" Version="$(V)" /></ItemGroup>`,
			"eng/versions.props": `<Project><PropertyGroup><V>1.0</V></PropertyGroup></Project>`},
		"update of an import with a condition": {"app.csproj": `<Import Project="ci.props" Condition="'$(CI)' == 'true'" />` + reference, "ci.props": `<Project><ItemGroup><PackageReference Update="A" Version="1.0" /></ItemGroup></Project>`},
		"named by a property": {"app.csproj": `<PropertyGroup><DirectoryBuildTargetsPath>after.targets</DirectoryBuildTargetsPath></PropertyGroup><ItemGroup><PackageReference Remove="A" /><PackageReference Include="A" Version="1.0" /></ItemGroup>`,
			"after.targets": `<Project><ItemGroup><PackageReference Remove="A" /><PackageReference Include="A" Version="3.0" /></ItemGroup></Project>`},
	} {
		dir := t.TempDir()
		for file, content := range files {
			if file == "app.csproj" {
				content = "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>" + content + "</Project>"
			}
			writeFile(t, filepath.Join(dir, file), content)
		}
		build := ReadDotNetBuild(t.Context(), dir)
		if version, asked := build.Projects[0].Asked["net8.0"].Packages["a"]; !asked || version.Version != "" || build.OtherCode {
			t.Errorf("%s: version %v, asked: %v, other code: %v; want an uncertain version", name, version, asked, build.OtherCode)
		}
	}
}

// A property counts when MSBuild surely imports the file that sets it.
func TestReadDotNetBuildVersionsOfSureImports(t *testing.T) {
	const versions = `<Project><PropertyGroup><V>1.0</V></PropertyGroup></Project>`
	for name, tc := range map[string]struct{ shared, imports string }{
		"relative":                   {"", `<Import Project="..\eng\versions.props" />`},
		"from this file":             {"", `<Import Project="$(MSBuildThisFileDirectory)..\eng\versions.props" />`},
		"from a property":            {`<PropertyGroup><Root>$(MSBuildThisFileDirectory)</Root></PropertyGroup>`, `<Import Project="$(Root)eng/versions.props" />`},
		"through the file above":     {`<Import Project="eng/versions.props" />`, ``},
		"twice, once with condition": {"", `<Import Project="../eng/versions.props" /><Import Project="../eng/versions.props" Condition="'$(CI)' == 'true'" />`},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "eng", "versions.props"), versions)
		writeFile(t, filepath.Join(dir, "Directory.Build.props"), "<Project>"+tc.shared+"</Project>")
		writeFile(t, filepath.Join(dir, "app", "app.csproj"), "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>"+tc.imports+`<ItemGroup><PackageReference Include="A" Version="$(V)" /></ItemGroup></Project>`)
		if got := ReadDotNetBuild(t.Context(), dir).Projects[0].Asked["net8.0"].Packages["a"].Version; got != "1.0" {
			t.Errorf("%s: version %q, want 1.0", name, got)
		}
	}
}

// What stands in a file that MSBuild may leave out can be left out as well.
func TestReadDotNetBuildAskedOfUncertainImports(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "empty.props"), "<Project />")
	writeFile(t, filepath.Join(dir, "Directory.Build.props"), `<Project><Import Project="empty.props" /><PropertyGroup><TargetFramework>net5.0</TargetFramework></PropertyGroup></Project>`)
	writeFile(t, filepath.Join(dir, "ci.props"), `<Project><PropertyGroup><TargetFrameworks>net6.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="A" Version="1.0" /></ItemGroup></Project>`)
	writeFile(t, filepath.Join(dir, "app.csproj"), `<Project><PropertyGroup><TargetFrameworks>net8.0</TargetFrameworks></PropertyGroup><Import Project="ci.props" Condition="'$(CI)' == 'true'" /></Project>`)
	writeFile(t, filepath.Join(dir, "sure.csproj"), `<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
	for _, project := range ReadDotNetBuild(t.Context(), dir).Projects {
		packages := map[string]AskedVersion{}
		want := map[string]AskedPackages{"net8.0": {Packages: packages}}
		if project.Path == "app.csproj" {
			packages["a"] = AskedVersion{Version: "1.0", Privacy: Shared}
			want["net5.0"], want["net6.0"] = AskedPackages{Packages: packages}, AskedPackages{Packages: packages}
		}
		if !reflect.DeepEqual(project.Asked, want) {
			t.Errorf("%s: %v, want %v", project.Path, project.Asked, want)
		}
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
		"condition of many properties":  {"a.csproj": `<Project><PropertyGroup Condition="'$(x)'` + strings.Repeat(" ", 200_000) + `== ''">` + strings.Repeat("<a/>", 50_000) + `</PropertyGroup></Project>`},
		"property many times":           {"a.csproj": `<Project><PropertyGroup><a>` + strings.Repeat("a", 4_096) + `</a></PropertyGroup><ItemGroup><PackageReference Include="A" Version="` + strings.Repeat("$(a)", 250_000) + `" /></ItemGroup></Project>`},
		"packages times versions":       {"a.csproj": `<Project><ItemGroup><PackageReference Include="` + strings.Repeat("a;", 20_000) + `">` + strings.Repeat("<Version>1</Version><Version>2</Version>", 20_000) + `</PackageReference></ItemGroup></Project>`},
		"long version of many":          {"a.csproj": `<Project><ItemGroup><PackageReference Include="` + strings.Repeat("a;", 20_000) + `" Version="1+` + strings.Repeat("A", 1_000_000) + `" /></ItemGroup></Project>`},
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

// A long condition can take a multiple of its length to evaluate, and that has to count as work. A usual one is free.
func TestMSBuildConditionsCostWork(t *testing.T) {
	const framework = "'$(TargetFramework)' == 'net6.0'"
	var many []string
	for i := range 60 {
		many = append(many, fmt.Sprintf("net8.0-windows%d", i))
	}
	for name, tc := range map[string]struct {
		text       string
		frameworks []string
		never      bool
		least      int
		most       int
	}{
		"usual":              {framework + " And '$(MSBuildProjectName)' != 'web'", []string{"net8.0"}, true, 0, 0},
		"some parentheses":   {strings.Repeat("(", 9) + framework + strings.Repeat(")", 9), []string{"net8.0"}, true, 0, 0},
		"nested parentheses": {strings.Repeat("(", 480) + framework + strings.Repeat(")", 480), []string{"net8.0"}, true, 3, 20},
		"nested mixed terms": {strings.Repeat("(x and (false or ", 45) + "false" + strings.Repeat("))", 45), []string{"net8.0"}, true, 20, 45},
		"nested unknown":     {strings.Repeat("(false or ", 80) + "x" + strings.Repeat(")", 80), []string{"net8.0"}, false, 18, 45},
		"prefix comparisons": {"$(TargetFramework.StartsWith('net6'))", many, true, 25, 35},
		"quoted parentheses": {"'(' == ')' or false", many, false, 0, 0},
		"unbalanced":         {"(false and (false)", many, false, 0, 0},
		"many terms":         {strings.Repeat("x and ", 160) + "x", []string{"net8.0"}, false, 30, 100},
		"many comparisons":   {strings.Repeat(framework+" or ", 25) + "false", many, true, 700, 2_000},
	} {
		b := msbuildReader{cancelled: func() bool { return false }}
		project := msbuildProject{name: "app.csproj", frameworks: tc.frameworks, falsehoods: map[*msbuildCondition]bool{}, evaluated: &b.evaluated}
		condition := &msbuildCondition{text: tc.text}
		if got := project.never(condition); got != tc.never {
			t.Errorf("%s: %v, want %v", name, got, tc.never)
		}
		if b.spend(0); b.work < tc.least || b.work > tc.most {
			t.Errorf("%s: %d steps, want %d to %d", name, b.work, tc.least, tc.most)
		}
		work := b.work
		if project.never(condition); !b.spend(0) || b.work != work {
			t.Errorf("%s: a known condition must cost nothing", name)
		}
	}
}

// Compare similar lengths without using the per-project condition cache.
func BenchmarkMSBuildCondition(b *testing.B) {
	for name, text := range map[string]string{
		"flat":        "'" + strings.Repeat("x", 997) + "'",
		"nested":      strings.Repeat("(", 497) + "false" + strings.Repeat(")", 497),
		"alternating": strings.Repeat("(x and (false or ", 52) + "false" + strings.Repeat("))", 52),
	} {
		b.Run(name, func(b *testing.B) {
			var project msbuildProject
			for b.Loop() {
				project.evaluate(text, false)
			}
		})
	}
}

// Even a condition that skips an import or a framework must stop the reader
// when evaluating it exhausts the budget. The final reference has no next item
// to collect deferred work.
func TestMSBuildConditionBudgetStopsReader(t *testing.T) {
	text := strings.Repeat(" ", 900) + "false"
	for _, kind := range []string{"imports", "frameworks", "last reference"} {
		t.Run(kind, func(t *testing.T) {
			file := &msbuildFile{name: "app.csproj"}
			b := msbuildReader{cancelled: func() bool { return false }, work: maxMSBuildWork}
			project := &msbuildProject{read: []*msbuildFile{file}, asked: map[string]AskedPackages{}, evaluated: &b.evaluated}
			switch kind {
			case "imports":
				b.own = newOwnPackages(t.TempDir(), defaultScanLimits())
				defer b.own.close()
				b.files = map[string]*msbuildFile{file.name: file}
				for range 100 {
					file.imports = append(file.imports, msbuildItem{condition: &msbuildCondition{text: text}})
				}
				b.readProject(&DotNetProject{Path: file.name})
			case "frameworks":
				for range 100 {
					file.frameworkSets = append(file.frameworkSets, frameworkSet{condition: &msbuildCondition{text: text}})
				}
				b.frameworks(project)
			case "last reference":
				file.frameworkSets = []frameworkSet{{text: "net8.0"}}
				b.work -= 1 + len(text)/16
				project.references = []projectReference{{condition: &msbuildCondition{text: text}}}
				b.addAsked(project)
			}
			if !b.unclear || b.work > maxMSBuildWork+20 || len(project.asked) != 0 {
				t.Fatalf("unclear=%v, work=%d, partial frameworks=%v", b.unclear, b.work, project.asked)
			}
		})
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

func TestMSBuildAskedStopsWhenWorkCannotContinue(t *testing.T) {
	for name, tc := range map[string]struct {
		work      int
		cancelled func() bool
	}{
		"exhausted":                {maxMSBuildWork, func() bool { return false }},
		"cancelled":                {0, func() bool { return true }},
		"exhausted during version": {maxMSBuildWork - 1, func() bool { return false }},
	} {
		t.Run(name, func(t *testing.T) {
			project := &msbuildProject{
				packages: map[string]bool{"a": true, "b": true},
				read:     []*msbuildFile{{frameworkSets: []frameworkSet{{text: "net8.0"}}, versions: map[string][]*msbuildVersion{"a": {{includes: true}}}}},
				asked:    map[string]AskedPackages{"previous": {}},
			}
			b := msbuildReader{work: tc.work, cancelled: tc.cancelled}
			b.addAsked(project)
			if !b.unclear || len(project.asked) != 0 {
				t.Fatalf("stopped work should leave no partial frameworks: unclear=%v, asked=%v", b.unclear, project.asked)
			}
		})
	}
}
