package srcimports

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Where the result is known, it is what a restore with the .NET SDK 8.0.428 records.
func TestReadDotNetBuildPrivateAssets(t *testing.T) {
	const (
		pkg          = `<PackageReference Include="A" Version="1.0"%s />`
		ref          = `<ProjectReference Include="../base/base.csproj"%s />`
		private      = ` PrivateAssets="all"`
		none         = ` PrivateAssets="none"`
		changePkg    = `<PackageReference Update="A" PrivateAssets="all" />`
		changeRef    = `<ProjectReference Update="../base/base.csproj" PrivateAssets="all" />`
		changeAllRef = `<ProjectReference Update="@(ProjectReference)" PrivateAssets="all" />`
		props        = "Directory.Build.props"
		targets      = "Directory.Build.targets"
		central      = "Directory.Packages.props"
		centrally    = `<PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup>`
	)
	both := func(attributes string) string {
		return fmt.Sprintf(pkg, attributes) + fmt.Sprintf(ref, attributes)
	}
	elements := func(value string) string {
		value = "<PrivateAssets>" + value + "</PrivateAssets>"
		return `<PackageReference Include="A" Version="1.0">` + value + `</PackageReference><ProjectReference Include="../base/base.csproj">` + value + `</ProjectReference>`
	}
	items := func(content string) string { return `<ItemGroup>` + content + `</ItemGroup>` }
	usual := func(attributes, content string) string {
		return `<ItemDefinitionGroup` + attributes + `>` + content + `</ItemDefinitionGroup>`
	}
	usualAll := usual("", `<PackageReference PrivateAssets="all" /><ProjectReference><PrivateAssets>all</PrivateAssets></ProjectReference>`)
	target := func(content string) string {
		return `<Target Name="T" BeforeTargets="CollectPackageReferences">` + items(content) + `</Target>`
	}
	// Choose sees the assigned identifier before the SDK infers it from the framework.
	const identifier = `<PropertyGroup><TargetFrameworkIdentifier>.NETFramework</TargetFrameworkIdentifier></PropertyGroup>`
	const reset = `<PropertyGroup><TargetFrameworkIdentifier></TargetFrameworkIdentifier></PropertyGroup>`
	choose := func(condition string) string {
		return `<Choose><When Condition="` + condition + `">` + items(changePkg+changeRef) + `</When></Choose>`
	}
	byIdentifier := choose(`'$(TargetFrameworkIdentifier)' == '.NETFramework'`)
	type files map[string]string
	for name, tc := range map[string]struct {
		items        string
		files        files
		pkg, project Privacy
	}{
		"temporary identifier":                  {both("") + "</ItemGroup>" + identifier + byIdentifier + reset + "<ItemGroup>", nil, PrivacyUnknown, PrivacyUnknown},
		"imported identifier":                   {both(""), files{targets: identifier + byIdentifier + reset}, PrivacyUnknown, PrivacyUnknown},
		"inferred identifier":                   {both("") + "</ItemGroup>" + byIdentifier + "<ItemGroup>", nil, Shared, Shared},
		"framework despite assigned identifier": {both("") + "</ItemGroup>" + choose(`'$(TargetFramework)' == 'net6.0'`) + reset + "<ItemGroup>", files{props: identifier}, Shared, Shared},

		"nothing":          {both(""), nil, Shared, Shared},
		"all":              {both(private), nil, Private, Private},
		"all in elements":  {`<PackageReference Include="A" Version="1.0"><PrivateAssets> All </PrivateAssets></PackageReference><ProjectReference Include="../base/base.csproj"><PrivateAssets>all</PrivateAssets></ProjectReference>`, nil, Private, Private},
		"all and another":  {both(` PrivateAssets="compile;ALL"`), nil, Private, Private},
		"each kind":        {both(` PrivateAssets="compile; runtime;contentFiles;build;buildMultitargeting;buildTransitive;analyzers;native"`), nil, Private, Private},
		"one kind missing": {both(` PrivateAssets="compile;runtime;contentfiles;build;analyzers;native"`), nil, Shared, Shared},
		"with a comma":     {both(` PrivateAssets="all,compile"`), nil, PrivacyUnknown, PrivacyUnknown},
		"none":             {both(none), nil, Shared, Shared},
		"empty":            {both(` PrivateAssets=""`), nil, Shared, Shared},
		"other assets":     {both(` IncludeAssets="none"`), nil, Shared, Shared},
		"property":         {both(` PrivateAssets="$(Assets)"`), nil, PrivacyUnknown, PrivacyUnknown},
		"metadata":         {both(` PrivateAssets="%(PrivateAssets);all"`), nil, PrivacyUnknown, PrivacyUnknown},
		"long value":       {both(` PrivateAssets="` + strings.Repeat("build;", maxMSBuildValue) + `all"`), nil, PrivacyUnknown, PrivacyUnknown},
		"element with a condition": {`<PackageReference Include="A" Version="1.0"><PrivateAssets Condition="'$(CI)' == 'true'">all</PrivateAssets></PackageReference>` +
			`<ProjectReference Include="../base/base.csproj"><PrivateAssets Condition="'$(CI)' == 'true'">all</PrivateAssets></ProjectReference>`, nil, PrivacyUnknown, PrivacyUnknown},

		"changed":                    {both("") + changePkg + changeRef, nil, Private, Private},
		"changed for all":            {both("") + `<PackageReference Update="@(PackageReference)" PrivateAssets="all" />` + changeAllRef, nil, Private, Private},
		"changed back":               {both(private) + `<PackageReference Update="A" PrivateAssets="none" /><ProjectReference Update="../base/base.csproj" PrivateAssets="" />`, nil, Shared, Shared},
		"changed twice":              {both("") + changePkg + `<PackageReference Update="A" PrivateAssets="none" />`, nil, PrivacyUnknown, Shared},
		"changed before it is there": {changePkg + changeRef + both(""), nil, PrivacyUnknown, PrivacyUnknown},
		"changed for this framework": {both("") + `<PackageReference Update="A" PrivateAssets="all" Condition="'$(TargetFramework)' == 'net8.0'" /><ProjectReference Update="@(ProjectReference)" PrivateAssets="all" Condition="'$(TargetFramework)' == 'net8.0'" />`, nil, PrivacyUnknown, PrivacyUnknown},
		"changed for another":        {both("") + `<PackageReference Update="A" PrivateAssets="all" Condition="'$(TargetFramework)' == 'net6.0'" /><ProjectReference Update="@(ProjectReference)" PrivateAssets="all" Condition="'$(TargetFramework)' == 'net6.0'" />`, nil, Shared, Shared},
		"changed on a condition":     {both("") + `<PackageReference Update="A" PrivateAssets="all" Condition="'$(CI)' == 'true'" /><ProjectReference Update="@(ProjectReference)" PrivateAssets="all" Condition="'$(CI)' == 'true'" />`, nil, PrivacyUnknown, PrivacyUnknown},
		"another one changed":        {both("") + `<PackageReference Update="B" PrivateAssets="all" /><ProjectReference Update="../b/b.csproj" PrivateAssets="all" />`, nil, Shared, Shared},

		"changed after the project":  {both(""), files{targets: items(changePkg + changeAllRef)}, Private, Private},
		"changed before the project": {both(""), files{props: items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"included before it":         {"", files{props: items(fmt.Sprintf(pkg, private) + strings.Replace(fmt.Sprintf(ref, private), "../", "$(MSBuildThisFileDirectory)", 1))}, Private, Private},
		"changed in an import":       {both("") + `</ItemGroup><Import Project="../more.props" /><ItemGroup>`, files{"more.props": items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"changed in an import that can stay out": {both(""), files{targets: `<Import Project="more.targets" Condition="'$(CI)' == 'true'" />`, "more.targets": items(changePkg + changeAllRef)},
			PrivacyUnknown, PrivacyUnknown},

		"usual":                             {both(""), files{props: usualAll}, Private, Private},
		"usual, set later":                  {both(""), files{targets: usualAll}, Private, Private},
		"usual, set on the reference":       {both(none), files{props: usualAll}, Shared, Shared},
		"usual, empty":                      {both(` PrivateAssets=""`), files{props: usualAll}, Shared, Shared},
		"usual on a condition":              {both(""), files{props: strings.Replace(usualAll, ">", ` Condition="'$(CI)' == 'true'">`, 1)}, PrivacyUnknown, PrivacyUnknown},
		"usual, but the same as without it": {both("") + changePkg + changeRef, files{props: strings.ReplaceAll(usualAll, "all", "build")}, Private, Private},
		"usual, set twice, then changed":    {both("") + changePkg, files{props: usualAll, targets: strings.ReplaceAll(usualAll, "all", "none")}, PrivacyUnknown, PrivacyUnknown},
		"usual, set twice":                  {both(""), files{props: usualAll, targets: strings.ReplaceAll(usualAll, "all", "none")}, PrivacyUnknown, PrivacyUnknown},
		"usual in an import that can stay out": {both(""), files{props: `<Import Project="more.props" Condition="'$(CI)' == 'true'" />`, "more.props": usualAll},
			PrivacyUnknown, PrivacyUnknown},

		"global":                      {"", files{central: centrally + items(`<GlobalPackageReference Include="A" Version="1.0" PrivateAssets="none" />`)}, Private, privacyUnset},
		"global, changed in between":  {`<PackageReference Update="A" PrivateAssets="none" />`, files{central: centrally + items(`<GlobalPackageReference Include="A" Version="1.0" />`)}, PrivacyUnknown, privacyUnset},
		"global, changed later":       {"", files{central: centrally + items(`<GlobalPackageReference Include="A" Version="1.0" />`), targets: items(`<PackageReference Update="A" PrivateAssets="none" />`)}, Shared, privacyUnset},
		"global that is not included": {both("") + `<GlobalPackageReference Update="A" PrivateAssets="all" />`, files{props: usual("", `<GlobalPackageReference PrivateAssets="all" />`)}, Shared, Shared},
		"on the version":              {strings.Replace(both(""), ` Version="1.0"`, "", 1), files{central: centrally + items(`<PackageVersion Include="A" Version="1.0" PrivateAssets="all" />`)}, Shared, Shared},
		"another kind of item":        {both("") + `<MyPackageReference Include="A" PrivateAssets="all" /><MyPackageReference Update="A"><PrivateAssets>all</PrivateAssets></MyPackageReference><MyProjectReference Update="../base/base.csproj" PrivateAssets="all" />`, nil, Shared, Shared},
		"from another kind of item":   {both("") + `<MyPackageReference Include="A" PrivateAssets="all" /><PackageReference Include="@(MyPackageReference)" />`, nil, privacyUnset, privacyUnset},

		// MSBuild and NuGet read these in another way than they look.
		"unknown kind":                         {both(` PrivateAssets="?all"`), nil, PrivacyUnknown, PrivacyUnknown},
		"all but one that NuGet does not know": {both(` PrivateAssets="compile;runtime;contentfiles;build;buildtransitive;analyzers;native"`), nil, Private, Private},
		"attribute twice":                      {both(` PrivateAssets="all" privateassets="none"`), nil, PrivacyUnknown, PrivacyUnknown},
		"CDATA":                                {elements(`a<![CDATA[ll]]>`), nil, PrivacyUnknown, PrivacyUnknown},
		"comment":                              {elements(`all<!-- -->`), nil, PrivacyUnknown, PrivacyUnknown},
		"element in the value":                 {elements(`all<x/>`), nil, PrivacyUnknown, PrivacyUnknown},
		"entity":                               {elements(`&#97;ll`), nil, Private, Private},
		"no value":                             {strings.ReplaceAll(elements(``), "<PrivateAssets></PrivateAssets>", "<PrivateAssets/>"), nil, Shared, Shared},
		"escaped list of names":                {both("") + `<PackageReference Update="A%3BB" PrivateAssets="all" /><ProjectReference Update="../base/base.csproj%3Bx" PrivateAssets="all" />`, nil, PrivacyUnknown, PrivacyUnknown},
		"name as a path":                       {both(private) + `<PackageReference Update="./A" PrivateAssets="none" /><ProjectReference Update="../x/../base/base.csproj" PrivateAssets="none" />`, nil, PrivacyUnknown, Shared},
		"names from a property":                {both(private) + `<PackageReference Update="$(Names)" PrivateAssets="none" /><ProjectReference Update="$(Names)" PrivateAssets="none" />`, nil, PrivacyUnknown, PrivacyUnknown},
		"where nothing is read":                {both("") + `</ItemGroup><ProjectExtensions><ItemGroup>` + changePkg + changeRef + `</ItemGroup></ProjectExtensions><ItemGroup>`, nil, PrivacyUnknown, PrivacyUnknown},
		"under Choose":                         {both("") + `</ItemGroup><Choose><When Condition="true"><ItemGroup>` + changePkg + changeRef + `</ItemGroup></When></Choose><ItemGroup>`, nil, PrivacyUnknown, PrivacyUnknown},
		"framework with a space":               {both(""), files{targets: `<PropertyGroup><TargetFramework> net8.0</TargetFramework></PropertyGroup>`}, privacyUnset, privacyUnset},
		"metadata removed":                     {both(private), files{targets: target(`<ProjectReference RemoveMetadata="PrivateAssets" />`)}, Private, PrivacyUnknown},
		"references by a task":                 {both(""), files{targets: `<Target Name="T"><MakeDir><Output TaskParameter="X" ItemName="ProjectReference" /></MakeDir></Target>`}, Shared, PrivacyUnknown},
		"packages by a task":                   {both(""), files{targets: `<Target Name="T"><MakeDir><Output TaskParameter="X" ItemName="PackageReference" /></MakeDir></Target>`}, PrivacyUnknown, Shared},
		"another package in a target":          {both(private), files{targets: target(`<PackageReference Update="B" PrivateAssets="none" />`)}, PrivacyUnknown, Private},
		"target before the reference":          {both(private), files{props: target(`<ProjectReference><PrivateAssets>none</PrivateAssets></ProjectReference>`), targets: items(changeAllRef)}, Private, PrivacyUnknown},

		// The order of files is known only for one change in the usual layout.
		"two files after the project": {both(""), files{targets: `<Import Project="more.targets" />` + items(strings.ReplaceAll(changePkg+changeAllRef, "all", "none")), "more.targets": items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"import with its own change":  {`</ItemGroup><Import Project="../shared.props" /><ItemGroup>`, files{"shared.props": items(strings.ReplaceAll(both(""), "../base", "$(MSBuildThisFileDirectory)base") + changePkg + changeAllRef), targets: items(strings.ReplaceAll(changePkg+changeAllRef, `"all"`, `"none"`))}, PrivacyUnknown, PrivacyUnknown},
		"targets of another name":     {both(""), files{props: `<PropertyGroup><DirectoryBuildTargetsPath>$(MSBuildThisFileDirectory)other.targets</DirectoryBuildTargetsPath></PropertyGroup>`, targets: usualAll + items(changePkg), "other.targets": ""}, PrivacyUnknown, PrivacyUnknown},
		"targets that name a file later": {both(private), files{props: `<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)other.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>`,
			"other.targets": items(strings.ReplaceAll(changePkg+changeAllRef, `"all"`, `"none"`))}, PrivacyUnknown, PrivacyUnknown},
		"targets that are left out": {both(""), files{props: `<PropertyGroup><ImportDirectoryBuildTargets>false</ImportDirectoryBuildTargets></PropertyGroup>`, targets: usualAll}, PrivacyUnknown, PrivacyUnknown},
		"file for one SDK only":     {both(""), files{"Packages.props": usualAll}, PrivacyUnknown, PrivacyUnknown},
		"SDK in the middle":         {both("") + `</ItemGroup><Import Project="$(MSBuildToolsPath)\Microsoft.CSharp.targets" /><ItemGroup>`, files{targets: items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},

		"twice, different":                               {both("") + both(private), nil, PrivacyUnknown, PrivacyUnknown},
		"named by a property":                            {both("") + `<PackageReference Include="$(Packages)" />`, nil, privacyUnset, privacyUnset},
		"twice, then changed":                            {both("") + both(private) + changePkg + changeRef, nil, PrivacyUnknown, Private},
		"global, changed beside it":                      {"", files{central: centrally + items(`<GlobalPackageReference Include="A" Version="1.0" /><PackageReference Update="A" PrivateAssets="none" />`)}, PrivacyUnknown, privacyUnset},
		"in an import, then changed":                     {`</ItemGroup><Import Project="../shared.props" /><ItemGroup>`, files{"shared.props": items(strings.ReplaceAll(both(""), "../base", "$(MSBuildThisFileDirectory)base")), targets: items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"usual in a file that a property names":          {both(""), files{props: `<PropertyGroup><CustomAfterMicrosoftCommonTargets>$(MSBuildThisFileDirectory)other.targets</CustomAfterMicrosoftCommonTargets></PropertyGroup>`, "other.targets": usualAll}, PrivacyUnknown, PrivacyUnknown},
		"SDK named by an import":                         {both("") + `</ItemGroup><Import Sdk="Other.Sdk" Project="Sdk.targets" /><ItemGroup>`, files{targets: items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"SDK in the middle, by path":                     {both("") + `</ItemGroup><Import Project="$(MSBuildThisFileDirectory)../tools/Sdk.targets" /><ItemGroup>`, files{"tools/Sdk.targets": "", targets: items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"one of two projects":                            {strings.Replace(both(""), "../base/", "$(Dir)/", 1) + changeRef, files{"other/base.csproj": ""}, Shared, PrivacyUnknown},
		"group in lower case":                            {both(""), files{targets: strings.ReplaceAll(items(changePkg+changeAllRef), "ItemGroup", "itemgroup")}, PrivacyUnknown, PrivacyUnknown},
		"defaults in lower case":                         {both(""), files{props: strings.ReplaceAll(usualAll, "ItemDefinitionGroup", "itemdefinitiongroup")}, PrivacyUnknown, PrivacyUnknown},
		"letter that .NET does not fold":                 {both(` PrivateAssets="compİle;runtime;contentfiles;build;buildtransitive;analyzers;native"`), nil, PrivacyUnknown, PrivacyUnknown},
		"by a task, named by a property":                 {both(private), files{targets: `<Target Name="T"><MakeDir><Output TaskParameter="X" ItemName="$(Q)" /></MakeDir></Target>`}, PrivacyUnknown, PrivacyUnknown},
		"in a file that the SDK imports":                 {both(private), files{props: `<PropertyGroup><LanguageTargets>$(MSBuildThisFileDirectory)other.targets</LanguageTargets></PropertyGroup>`, "other.targets": items(strings.ReplaceAll(changePkg+changeAllRef, `"all"`, `"none"`))}, PrivacyUnknown, PrivacyUnknown},
		"slash at the end of a name":                     {both("") + changePkg + strings.Replace(changeRef, `.csproj"`, `.csproj/"`, 1), nil, Private, PrivacyUnknown},
		"SDK files from elsewhere":                       {both(private), files{props: `<PropertyGroup><MSBuildUserExtensionsPath>$(MSBuildThisFileDirectory)x</MSBuildUserExtensionsPath></PropertyGroup>`}, PrivacyUnknown, PrivacyUnknown},
		"publish profile":                                {both(private), files{props: `<PropertyGroup><PublishProfile>x</PublishProfile></PropertyGroup>`}, PrivacyUnknown, PrivacyUnknown},
		"definition that names an item":                  {both(""), files{props: `<ItemDefinitionGroup><PackageReference Update="A" PrivateAssets="all" /><ProjectReference Update="../base/base.csproj" PrivateAssets="all" /></ItemDefinitionGroup>`}, PrivacyUnknown, PrivacyUnknown},
		"definition that names an item, with an element": {both(""), files{props: `<ItemDefinitionGroup><PackageReference Update="A"><PrivateAssets>all</PrivateAssets></PackageReference></ItemDefinitionGroup>`}, PrivacyUnknown, Shared},
		"by what NuGet reads":                            {both(""), files{targets: target(`<_RestoreGraphEntry><PrivateAssets>all</PrivateAssets></_RestoreGraphEntry>`)}, PrivacyUnknown, PrivacyUnknown},
		// These files are read only where the file system ignores the case.
		"targets in other case":    {both(""), files{"Directory.Build.Targets": items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"pattern in other case":    {both(""), files{targets: `<Import Project="ENG/*.targets" />`, "eng/x.targets": items(changePkg + changeAllRef)}, PrivacyUnknown, PrivacyUnknown},
		"compiler from elsewhere":  {both(private), files{props: `<PropertyGroup><RoslynTargetsPath>$(MSBuildThisFileDirectory)x</RoslynTargetsPath></PropertyGroup>`}, PrivacyUnknown, PrivacyUnknown},
		"container":                {both(private), files{props: `<PropertyGroup><PublishProfile>DefaultContainer</PublishProfile></PropertyGroup>`}, Private, Private},
		"other directory for obj":  {both(private), files{props: `<PropertyGroup><MSBuildProjectExtensionsPath>artifacts/obj/</MSBuildProjectExtensionsPath></PropertyGroup>`}, Private, Private},
		"compiler of the toolset":  {both(private), files{props: `<PropertyGroup><CSharpCoreTargetsPath>$(RoslynTargetsPath)\Microsoft.CSharp.Core.targets</CSharpCoreTargetsPath></PropertyGroup>`}, Private, Private},
		"targets by another name":  {both(private), files{props: `<PropertyGroup><_DirectoryBuildTargetsFile>Other.targets</_DirectoryBuildTargetsFile></PropertyGroup>`, "Other.targets": items(strings.ReplaceAll(changePkg+changeAllRef, `"all"`, `"none"`))}, PrivacyUnknown, PrivacyUnknown},
		"pattern in the same case": {both(""), files{targets: `<Import Project="eng/*.targets" />`, "eng/x.targets": items(changePkg + changeAllRef)}, Private, Private},
		"three definitions":        {both(""), files{props: strings.ReplaceAll(usualAll, "all", "build") + strings.ReplaceAll(usualAll, "all", "build") + usualAll}, PrivacyUnknown, PrivacyUnknown},
		"twice, equal":             {both(private) + both(private), nil, Private, Private},
		"in a target":              {both(""), files{targets: target(`<ProjectReference PrivateAssets="all" />`)}, Shared, PrivacyUnknown},
		"in a target, as elements": {both(""), files{targets: target(`<ProjectReference><Private>false</Private><PrivateAssets>all</PrivateAssets></ProjectReference>`)},
			Shared, PrivacyUnknown},
		"other metadata in a target": {both(""), files{targets: target(`<ProjectReference><Private>false</Private></ProjectReference>`)}, Shared, Shared},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			project := `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>%s</TargetFramework></PropertyGroup><ItemGroup>%s</ItemGroup></Project>`
			writeFile(t, filepath.Join(dir, "base", "base.csproj"), fmt.Sprintf(project, "netstandard2.0", ""))
			writeFile(t, filepath.Join(dir, "core", "core.csproj"), fmt.Sprintf(project, "net8.0", tc.items))
			for file, content := range tc.files {
				writeFile(t, filepath.Join(dir, file), "<Project>"+content+"</Project>")
			}
			var asked AskedPackages
			for _, p := range ReadDotNetBuild(t.Context(), dir).Projects {
				if p.Path == "core/core.csproj" {
					asked = p.Asked["net8.0"]
				}
			}
			if got := asked.Packages["a"].Privacy; got != tc.pkg {
				t.Errorf("package: %d, want %d", got, tc.pkg)
			}
			got := privacyUnset
			for i, reference := range asked.Projects {
				if got = reference.Privacy; i > 0 && got != asked.Projects[0].Privacy {
					got = PrivacyUnknown
					break
				}
			}
			if got != tc.project {
				t.Errorf("project: %d, want %d", got, tc.project)
			}
		})
	}
}

func TestPrivateAssetsOfUncertainNames(t *testing.T) {
	for update, want := range map[string]bool{"../kit.csproj": false, "@(ProjectReference)": false, "../Kit.csproj": true, "../kit.csproj/;../a.csproj": true, "$(Names)": true, "../*.csproj": true} {
		element := xml.StartElement{Attr: []xml.Attr{{Name: xml.Name{Local: "Update"}, Value: update}}}
		if got := new(msbuildFile).newPrivateAssets(element, "projectreference", nil, false).wild; got != want {
			t.Errorf("%s: %v, want %v", update, got, want)
		}
	}
}

// MSBuild reads one of two files that differ in case, and which one depends on the file system.
func TestReadDotNetBuildFilesThatDifferInCase(t *testing.T) {
	for name, tc := range map[string]struct {
		files   []string
		unclear bool
	}{
		"one":                 {[]string{"Directory.Build.targets"}, false},
		"one in another case": {[]string{"directory.build.targets"}, false},
		"one per directory":   {[]string{"Directory.Build.targets", "core/Directory.Build.targets"}, false},
		"other case nearer":   {[]string{"Directory.Build.targets", "core/directory.build.targets"}, true},
		"other case above":    {[]string{"directory.build.targets", "core/Directory.Build.targets"}, false},
		"in one directory":    {[]string{"eng/x.targets", "eng/X.targets"}, true},
		"directories":         {[]string{"eng/x.targets", "Eng/x.targets"}, true},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "core", "core.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`)
		for _, file := range tc.files {
			writeFile(t, filepath.Join(dir, filepath.FromSlash(file)), `<Project />`)
		}
		if entries, err := filepath.Glob(filepath.Join(dir, "[eE]ng", "*")); err != nil || strings.HasPrefix(tc.files[0], "eng") && len(entries) != 2 {
			continue // this file system does not have both
		}
		if got := ReadDotNetBuild(t.Context(), dir).OtherCode; got != tc.unclear {
			t.Errorf("%s: %v, want %v", name, got, tc.unclear)
		}
	}
}

// The files of the SDK change these packages after Directory.Build.props.
func TestReadDotNetBuildPrivateAssetsOfTheSDK(t *testing.T) {
	const library, aspnet = `<PackageReference Include="NETStandard.Library" Version="2.0.3" />`, `<PackageReference Include="Microsoft.AspNetCore.App" />`
	for name, tc := range map[string]struct {
		id, props, project string
		want               Privacy
	}{
		"in the project":                          {"netstandard.library", "", library, Shared},
		"before the project":                      {"netstandard.library", library, "", PrivacyUnknown},
		"other package before it":                 {"other", `<PackageReference Include="Other" Version="1.0" />`, "", Shared},
		"ASP.NET Core":                            {"microsoft.aspnetcore.app", "", aspnet, PrivacyUnknown},
		"in the project, with its own SDK import": {"netstandard.library", "", library + `</ItemGroup><Import Project="$(MSBuildToolsPath)\Microsoft.CSharp.targets" /><ItemGroup>`, PrivacyUnknown},
		"letter that .NET does not fold":          {"kit", "", `<PackageReference Include="Kit" Version="1.0" /><PackageReference Update="Kit" PrivateAssets="all" />`, PrivacyUnknown},
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "Directory.Build.props"), `<Project><ItemGroup>`+tc.props+`</ItemGroup></Project>`)
		writeFile(t, filepath.Join(dir, "core.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>netstandard2.0</TargetFramework></PropertyGroup><ItemGroup>`+tc.project+`</ItemGroup></Project>`)
		if got := ReadDotNetBuild(t.Context(), dir).Projects[0].Asked["netstandard2.0"].Packages[tc.id].Privacy; got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}

// Only what applies to a framework counts for it.
func TestReadDotNetBuildPrivateAssetsByFramework(t *testing.T) {
	dir := t.TempDir()
	for _, when := range []string{"", " Condition=\"'$(TargetFramework)' == 'net6.0'\""} {
		writeFile(t, filepath.Join(dir, "base", "base.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>netstandard2.0</TargetFramework></PropertyGroup></Project>`)
		writeFile(t, filepath.Join(dir, "core", "core.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net6.0</TargetFrameworks></PropertyGroup>
			<ItemGroup><PackageReference Include="A" Version="1.0" /><ProjectReference Include="../base/base.csproj" /></ItemGroup>
			<ItemGroup`+when+`><PackageReference Update="A" PrivateAssets="all" /></ItemGroup>
			<ItemDefinitionGroup`+when+`><ProjectReference PrivateAssets="all" /></ItemDefinitionGroup></Project>`)
		for _, p := range ReadDotNetBuild(t.Context(), dir).Projects {
			if p.Path != "core/core.csproj" {
				continue
			}
			want := map[string]Privacy{"net8.0": Private, "net6.0": Private}
			if when != "" {
				want = map[string]Privacy{"net8.0": Shared, "net6.0": PrivacyUnknown}
			}
			for framework, privacy := range want {
				asked := p.Asked[framework]
				if len(asked.Projects) != 1 || asked.Projects[0].Privacy != privacy || asked.Packages["a"].Privacy != privacy {
					t.Errorf("%s%s: %v, want %d", framework, when, asked, privacy)
				}
			}
		}
	}
}

// A change of all project references for another framework does not count either.
func TestReadDotNetBuildChangedReferencesByFramework(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "base.csproj"), `<Project />`)
	writeFile(t, filepath.Join(dir, "core", "core.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net6.0</TargetFrameworks></PropertyGroup><ItemGroup><ProjectReference Include="../base.csproj" />
		<ProjectReference Update="@(ProjectReference)" PrivateAssets="all" Condition="'$(TargetFramework)' == 'net6.0'" /></ItemGroup></Project>`)
	for _, p := range ReadDotNetBuild(t.Context(), dir).Projects {
		if p.Path != "core/core.csproj" {
			continue
		}
		for framework, want := range map[string]Privacy{"net8.0": Shared, "net6.0": PrivacyUnknown} {
			if asked := p.Asked[framework].Projects; len(asked) != 1 || asked[0].Privacy != want {
				t.Errorf("%s: %v, want %d", framework, asked, want)
			}
		}
	}
}

// What many projects share must cost each of them little, or a large repository has no work left for a verdict.
func TestPrivateAssetsCostLittleWork(t *testing.T) {
	list := func(n int, format string) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, format, i)
		}
		return out.String()
	}
	work := func(shared string) int {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "Directory.Build.targets"), `<Project>`+shared+`</Project>`)
		for i := range 60 {
			writeFile(t, filepath.Join(dir, fmt.Sprintf("p%d", i), fmt.Sprintf("p%d.csproj", i)), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>net8.0;net6.0</TargetFrameworks></PropertyGroup>
				<ItemGroup>`+list(20, `<PackageReference Include="A%d" Version="1.0" />`)+list(50, `<ProjectReference Include="../p%[1]d/p%[1]d.csproj" />`)+`</ItemGroup></Project>`)
		}
		build, work := readDotNetBuild(t.Context(), dir)
		if build.OtherCode {
			t.Fatal("the work did not suffice")
		}
		return work
	}
	for name, tc := range map[string]struct{ with, without string }{
		"changes of all project references": {strings.Repeat(`<ItemGroup><ProjectReference Update="@(ProjectReference)" PrivateAssets="build" /></ItemGroup>`, 5), strings.Repeat(`<ItemGroup><ProjectReference Update="@(ProjectReference)" Other="build" /></ItemGroup>`, 5)},
		"definitions":                       {strings.Repeat(`<ItemDefinitionGroup><ProjectReference PrivateAssets="build" /></ItemDefinitionGroup>`, 20), ""},
		"changes of many other packages":    {`<ItemGroup>` + list(2_000, `<PackageReference Update="B%d" PrivateAssets="all" />`) + `</ItemGroup>`, `<ItemGroup>` + list(2_000, `<PackageReference Update="B%d" />`) + `</ItemGroup>`},
	} {
		if with, without := work(tc.with), work(tc.without); with > without+without/10 {
			t.Errorf("%s: %d steps, and %d without PrivateAssets", name, with, without)
		}
	}
}

// A small file must not take long, however its references and what changes them combine.
func TestPrivateAssetsAreBounded(t *testing.T) {
	list := func(n int, format string) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, format, i)
		}
		return out.String()
	}
	long := ` Condition="'$(TargetFramework)' == 'net8.0' And '` + strings.Repeat("a", 900) + `' == '` + strings.Repeat("a", 900) + `'"`
	for name, items := range map[string]string{
		"packages and changes for all":   list(5_000, `<PackageReference Include="P%d" Version="1.0" />`) + strings.Repeat(`<PackageReference Update="@(PackageReference)" PrivateAssets="all"`+long+` />`, 400),
		"one package, many changes":      `<PackageReference Include="P" Version="1.0" />` + strings.Repeat(`<PackageReference Update="P" PrivateAssets="all" />`, 40_000),
		"long tag around many elements":  `<` + strings.Repeat("a", 380_000) + `>` + strings.Repeat("<b/>", 290_000) + `</` + strings.Repeat("a", 380_000) + `>`,
		"many values":                    `<PackageReference Include="P" Version="1.0">` + strings.Repeat("<PrivateAssets>"+strings.Repeat("build;", 100)+"</PrivateAssets>", 2_000) + `</PackageReference>`,
		"one long value, many ids":       `<PackageReference Include="` + list(20_000, "P%d;") + `" Version="1.0" PrivateAssets="` + strings.Repeat("build;", 100) + `" />`,
		"project references and changes": list(500, `<ProjectReference Include="p%d/a.csproj" />`) + strings.Repeat(`<ProjectReference Update="@(ProjectReference)" PrivateAssets="all"`+long+` />`, 400),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "main.csproj"), `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>`+items+`</ItemGroup><ItemDefinitionGroup><PackageReference PrivateAssets="none"`+long+` /></ItemDefinitionGroup></Project>`)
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
