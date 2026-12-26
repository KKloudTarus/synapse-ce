package dotnetreach_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/dotnetreach"
)

// The app declares Dapper and references core, which references base. The graphs have the form that the .NET SDK 8.0.428
// and 10.0.405 write. Only when all of them are current can Dapper get a negative verdict.
func TestStaleProjectReferencesGiveNoNegativeVerdict(t *testing.T) {
	cache := t.TempDir()
	write(t, filepath.Join(cache, "dapper", "2.0.0", "lib", "net8.0", "Dapper.dll"), string(dotnetreach.AssemblyWithNamespaces(t, "Dapper")))
	const (
		json     = `"Json":{"version":"[1.2.0, )"}`
		toCore   = `<ProjectReference Include="..\core\Core.csproj" />`
		toBase   = `<ProjectReference Include="../base/base.csproj" />`
		coreUses = `"Json":"1.2.0","base":"1.0.0"`
	)
	file := func(framework, references string) string {
		return `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFrameworks>` + framework + `</TargetFrameworks></PropertyGroup><ItemGroup>` + references + `</ItemGroup></Project>`
	}
	// graph is the restore of the project name. Each framework has "name|projects in the target|packages|projects".
	graph := func(name string, frameworks ...string) string {
		var targets, asked, restored []string
		for _, framework := range frameworks {
			part := strings.Split(framework, "|")
			entries := `"Dapper/2.0.0":{"type":"package","compile":{"lib/net8.0/Dapper.dll":{}}}`
			if part[1] != "" {
				entries += "," + part[1]
			}
			targets = append(targets, `"`+part[0]+`":{`+entries+`}`)
			asked = append(asked, `"`+part[0]+`":{"targetAlias":"`+part[0]+`","dependencies":{`+part[2]+`},"packagesToPrune":{"System.Memory":"(,5.0.32767]"}}`)
			restored = append(restored, `"`+part[0]+`":{"targetAlias":"`+part[0]+`","projectReferences":{`+part[3]+`}}`)
		}
		return `{"version":3,"targets":{` + strings.Join(targets, ",") + `},"packageFolders":{"` + filepath.ToSlash(cache) + `":{}},
		  "libraries":{"Dapper/2.0.0":{"type":"package","path":"dapper/2.0.0"},"Core/1.0.0":{"type":"project","path":"..\\core\\Core.csproj"},"base/1.0.0":{"type":"project","path":"../base/base.csproj"}},
		  "project":{"restore":{"projectPath":"C:\\src\\` + name + `\\` + name + `.csproj","frameworks":{` + strings.Join(restored, ",") + `}},"frameworks":{` + strings.Join(asked, ",") + `}}}`
	}
	core := func(dependencies string) string {
		return `"Core/1.0.0":{"type":"project","framework":".NETStandard,Version=v2.0","dependencies":{` + dependencies + `}}`
	}
	const (
		base   = `"base/1.0.0":{"type":"project","framework":".NETStandard,Version=v2.0"}`
		dapper = `"Dapper":{"version":"[2.0.0, )"}`
		coreAt = `"C:\\src\\core\\Core.csproj":{"projectPath":"C:\\src\\core\\Core.csproj"}`
		baseAt = `"C:\\src\\base\\base.csproj":{"projectPath":"C:\\src\\base\\base.csproj"}`
	)
	app := "net8.0|" + core(coreUses) + "," + base + "|" + dapper + "|" + coreAt
	coreFile := func(references string) string { return file("netstandard2.0", references) }
	const jsonReference = `<PackageReference Include="Json" Version="1.2.0" />`
	const dapperReference = `<PackageReference Include="Dapper" Version="2.0.0" />`
	coreNow := func(packages, projects string) string {
		return graph("core", "netstandard2.0|"+base+"|"+packages+"|"+projects)
	}
	withMemory := strings.Replace(coreNow(json+`,"System.Memory":{"version":"[4.0.0, )"}`, baseAt), `"Dapper/2.0.0":{`, `"System.Memory/4.0.0":{"type":"package"},"Dapper/2.0.0":{`, 1)
	// Only one graph permits pruning System.Memory. The declared version is
	// known in core, but its dependency is absent from the consumer's view.
	prune := func(limit string, byCore bool) map[string]string {
		consumer, own := graph("app", app), withMemory
		if byCore {
			consumer = strings.Replace(consumer, `"packagesToPrune"`, `"other"`, 1)
			own = strings.Replace(own, `(,5.0.32767]`, limit, 1)
		} else {
			own = strings.Replace(own, `"packagesToPrune"`, `"other"`, 1)
			consumer = strings.Replace(consumer, `(,5.0.32767]`, limit, 1)
		}
		return map[string]string{
			"core/Core.csproj":             coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": own,
			"app/obj/project.assets.json":  consumer,
		}
	}
	// private gives core a reference to Dapper with the attributes. Its graph has recorded, and the graph of the app shows
	// the package when shown is set.
	private := func(attributes, recorded string, shown bool) map[string]string {
		files := map[string]string{
			"core/Core.csproj":             coreFile(jsonReference + strings.Replace(dapperReference, " />", attributes+" />", 1) + toBase),
			"core/obj/project.assets.json": coreNow(json+`,"Dapper":{"version":"[2.0.0, )","suppressParent":"`+recorded+`"}`, baseAt),
		}
		if shown {
			files["app/obj/project.assets.json"] = graph("app", strings.Replace(app, coreUses, coreUses+`,"Dapper":"2.0.0"`, 1))
		}
		return files
	}
	// ofSDK gives core only the package that the SDK adds, and the change.
	ofSDK := func(change string) map[string]string {
		const at = `"Dapper/2.0.0":{`
		const entry = `"NETStandard.Library/2.0.3":{"type":"package"},` + at
		return map[string]string{
			"core/Core.csproj":             coreFile(toBase + change),
			"core/obj/project.assets.json": strings.Replace(coreNow(`"NETStandard.Library":{"version":"[2.0.3, )","autoReferenced":true}`, baseAt), at, entry, 1),
			"app/obj/project.assets.json":  strings.Replace(graph("app", strings.Replace(app, `"Json":"1.2.0"`, `"NETStandard.Library":"2.0.3"`, 1)), at, entry, 1),
		}
	}
	// privateProject does the same for the reference of core to base.
	privateProject := func(attributes string, recorded, shown bool) map[string]string {
		at, end := baseAt, " />"
		if strings.HasSuffix(attributes, "<!--") {
			end = "-->"
		}
		if recorded {
			at = strings.Replace(baseAt, `{"p`, `{"privateAssets":"all","p`, 1)
		}
		files := map[string]string{
			"core/Core.csproj":             coreFile(jsonReference + strings.Replace(toBase, " />", attributes+end, 1)),
			"core/obj/project.assets.json": coreNow(json, at),
		}
		if !shown {
			files["app/obj/project.assets.json"] = graph("app", "net8.0|"+core(`"Json":"1.2.0"`)+"|"+dapper+"|"+coreAt)
		}
		return files
	}
	solution := func(references string) map[string]string {
		return map[string]string{"app/app.csproj": file("net8.0", dapperReference+references)}
	}
	windows := func(net6, net6Windows string) map[string]string {
		reference := func(version, framework string) string {
			return `<PackageReference Include="Json" Version="` + version + `" Condition="'$(TargetFramework)' == '` + framework + `'" />`
		}
		asked := func(framework, version string) string {
			return framework + "|" + base + `|"Json":{"version":"[` + version + `, )"}|` + baseAt
		}
		return map[string]string{
			"app/app.csproj":               file("net8.0-windows7.0", dapperReference+toCore),
			"app/obj/project.assets.json":  graph("app", strings.Replace(strings.Replace(app, "net8.0|", "net8.0-windows7.0|", 1), "Standard,Version=v2.0", "CoreApp,Version=v6.0", 1)),
			"core/Core.csproj":             file("net6.0;net6.0-windows7.0", reference(net6, "net6.0")+reference(net6Windows, "net6.0-windows7.0")+toBase),
			"core/obj/project.assets.json": graph("core", asked("net6.0", net6), asked("net6.0-windows7.0", net6Windows)),
		}
	}
	unsureChange := func(change string) map[string]string {
		return map[string]string{"app/app.csproj": file("net8.0", dapperReference+strings.ReplaceAll(toCore, `..\core\Core.csproj`, `../core/core.csproj`)+change)}
	}
	const removeBase = `<Project><ItemGroup><ProjectReference Remove="../base/base.csproj" /></ItemGroup></Project>`
	versions := func(net8, standard string) string {
		return `<PackageReference Include="Json" Version="` + net8 + `" Condition="'$(TargetFramework)' == 'net8.0'" /><PackageReference Include="Json" Version="` + standard + `" Condition="'$(TargetFramework)' == 'netstandard2.0'" />`
	}
	aspire := func(reference string) map[string]string {
		return map[string]string{"host/host.csproj": strings.Replace(file("net8.0", reference), `">`, `"><Sdk Name="Aspire.AppHost.Sdk" Version="9.3.0" />`, 1), "host/obj/project.assets.json": graph("host", "net8.0|||")}
	}
	for name, tc := range map[string]struct {
		files   map[string]string
		current bool
	}{
		"current": {nil, true},
		"user file references missing from consumer target": {func() map[string]string {
			files := private("", "All", false)
			files["core/Core.csproj"] = coreFile("")
			files["core/Core.csproj.user"] = "<Project><ItemGroup>" + jsonReference + dapperReference + toBase + "</ItemGroup></Project>"
			files["app/obj/project.assets.json"] = graph("app", "net8.0||"+dapper+"|"+coreAt)
			return files
		}(), false},
		"user file package without a restore": {map[string]string{
			"tool/tool.csproj":      file("net8.0", ""),
			"tool/tool.csproj.user": "<Project><ItemGroup>" + dapperReference + "</ItemGroup></Project>",
		}, false},
		"user file project without a restore": {map[string]string{
			"tool/tool.csproj":      file("net8.0", ""),
			"tool/tool.csproj.user": "<Project><ItemGroup>" + toCore + "</ItemGroup></Project>",
		}, false},
		"distinct unknown consumer frameworks": {map[string]string{
			"app/app.csproj":              file("uap10.0;monoandroid13.0", dapperReference+`<ProjectReference Include="../core/Core.csproj" Condition="'$(TargetFramework)' == 'uap10.0'" />`),
			"app/obj/project.assets.json": graph("app", strings.Replace(app, "net8.0|", "uap10.0|", 1), "monoandroid13.0||"+dapper+"|"),
		}, true},
		"stale privacy with a missing consumer target": {func() map[string]string {
			files := private("", "All", false)
			files["app/obj/project.assets.json"] = graph("app", "net8.0||"+dapper+"|"+coreAt)
			return files
		}(), false},
		"direct project missing from just one target": {map[string]string{
			"app/app.csproj":              file("net8.0;net9.0", dapperReference+toCore),
			"app/obj/project.assets.json": graph("app", app, "net9.0||"+dapper+"|"+coreAt),
		}, false},
		"framework added to a project without packages": {map[string]string{"tool/tool.csproj": file("net6.0;net8.0", toCore),
			"tool/obj/project.assets.json": graph("tool", "net6.0|"+core(coreUses)+","+base+"||"+coreAt)}, false},
		"framework of such a project not known": {map[string]string{"tool/tool.csproj": file("$(Tfm)", toCore),
			"tool/obj/project.assets.json": graph("tool", "net6.0|"+core(coreUses)+","+base+"||"+coreAt)}, false},
		"such a project":                    {map[string]string{"tool/tool.csproj": file("net6.0", toCore), "tool/obj/project.assets.json": graph("tool", "net6.0|"+core(coreUses)+","+base+"||"+coreAt)}, true},
		"reference added":                   {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, false},
		"reference removed":                 {map[string]string{"app/app.csproj": file("net8.0", dapperReference)}, false},
		"reference under a condition":       {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj" Condition="'$(CI)' == 'true'" />`)}, false},
		"reference for another framework":   {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj" Condition="'$(TargetFramework)' == 'net6.0'" />`)}, true},
		"reference by a property":           {map[string]string{"app/app.csproj": file("net8.0", dapperReference+`<ProjectReference Include="$(Src)/core/Core.csproj" />`)}, true},
		"other reference by a property":     {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="$(Src)/base/base.csproj" />`)}, false},
		"reference by a pattern":            {map[string]string{"app/app.csproj": file("net8.0", dapperReference+`<ProjectReference Include="../c*/*.csproj" />`)}, true},
		"such a project with a property":    {map[string]string{"tool/tool.csproj": file("$(Tfm)", `<ProjectReference Include="$(Src)/core/Core.csproj" />`), "tool/obj/project.assets.json": graph("tool", "net6.0|"+core(coreUses)+","+base+"||"+coreAt)}, false},
		"new framework of such a project":   {map[string]string{"tool/tool.csproj": file("net6.0;net8.0", `<ProjectReference Include="$(Src)/core/Core.csproj" />`), "tool/obj/project.assets.json": graph("tool", "net6.0|"+core(coreUses)+","+base+"||"+coreAt)}, false},
		"reference for the build only":      {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" />`)}, true},
		"the same as an element":            {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj"><ReferenceOutputAssembly> False </ReferenceOutputAssembly></ProjectReference>`)}, true},
		"an element with another value":     {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj"><ReferenceOutputAssembly>true</ReferenceOutputAssembly></ProjectReference>`)}, false},
		"an element under a condition":      {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj"><ReferenceOutputAssembly Condition="'$(CI)' == 'true'">false</ReferenceOutputAssembly></ProjectReference>`)}, false},
		"only the next reference is for it": {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+toBase+`<ProjectReference Include="../other/other.csproj" ReferenceOutputAssembly="false" />`), "other/other.csproj": file("net8.0", "")}, false},
		"added beside a property":           {solution(`<ProjectReference Include="$(SolutionDir)core/core.csproj" /><ProjectReference Include="$(SolutionDir)base/base.csproj" />`), false},
		"pattern that also names another":   {solution(`<ProjectReference Include="../*/*.csproj" />`), false},
		"pattern that excludes the others":  {solution(`<ProjectReference Include="../*/*.csproj" Exclude="../b*/*.csproj;../app/**" />`), true},
		"pattern with an unknown exclusion": {solution(`<ProjectReference Include="../*/*.csproj" Exclude="$(Others)/base.csproj;../app/**" />`), false},
		"pattern that names nothing":        {solution(toCore + `<ProjectReference Include="../plugins/*.csproj" />`), true},
		"removed again":                     {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" />`), true},
		"removed before":                    {solution(toCore + `<ProjectReference Remove="../base/base.csproj" />` + toBase), false},
		"removed under a condition":         {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="'$(CI)' == 'true'" />`), false},
		"removed by a property":             {solution(toCore + toBase + `<ProjectReference Remove="$(Src)/base.csproj" />`), false},
		"all removed":                       {solution(toCore + `<ProjectReference Remove="@(ProjectReference)" />`), false},
		"updated for the build only":        {solution(toCore + toBase + `<ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="false" />`), true},
		"updated before":                    {solution(toCore + `<ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="false" />` + toBase), false},
		"updated under a condition":         {solution(toCore + toBase + `<ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="false" Condition="'$(CI)' == 'true'" />`), false},
		"updated back":                      {solution(toCore + `<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" /><ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="true" />`), false},
		"updated with other metadata":       {solution(toCore + `<ProjectReference Update="../core/core.csproj" Private="false" />`), true},
		"the last element counts":           {solution(toCore + `<ProjectReference Include="../base/base.csproj"><ReferenceOutputAssembly>false</ReferenceOutputAssembly><ReferenceOutputAssembly>true</ReferenceOutputAssembly></ProjectReference>`), false},
		"added by the shared file":          {map[string]string{"Directory.Build.props": `<Project><ItemGroup>` + strings.ReplaceAll(toBase, "../", "$(MSBuildThisFileDirectory)") + `</ItemGroup></Project>`}, false},
		"added there for another name":      {map[string]string{"Directory.Build.props": `<Project><ItemGroup Condition="'$(MSBuildProjectName)' == 'other'">` + strings.ReplaceAll(toBase, "../", "$(MSBuildThisFileDirectory)") + `</ItemGroup></Project>`}, true},
		"added there and removed":           {map[string]string{"Directory.Build.props": `<Project><ItemGroup Condition="$(MSBuildProjectName.StartsWith('app'))">` + strings.ReplaceAll(toBase, "../", "$(MSBuildThisFileDirectory)") + `</ItemGroup></Project>`, "app/app.csproj": file("net8.0", dapperReference+`<ProjectReference Remove="@(ProjectReference)" />`+toCore)}, true},
		"removed by the shared file":        {map[string]string{"app/Directory.Build.props": `<Project><ItemGroup><ProjectReference Remove="../base/base.csproj" /></ItemGroup></Project>`, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, false},
		"removed by targets":                {map[string]string{"app/Directory.Build.targets": `<Project><ItemGroup><ProjectReference Remove="../base/base.csproj" /></ItemGroup></Project>`, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, true},
		"removed by the shared targets":     {map[string]string{"Directory.Build.targets": `<Project><ItemGroup Condition="'$(MSBuildProjectName)' != 'core'"><ProjectReference Remove="$(MSBuildThisFileDirectory)base/base.csproj" /></ItemGroup></Project>`, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, true},
		"removed in an imported file": {map[string]string{"app/app.csproj": file("net8.0", dapperReference+`</ItemGroup><Import Project="../eng.targets" /><ItemGroup>`+toCore+toBase),
			"eng.targets": `<Project><ItemGroup><ProjectReference Remove="../base/base.csproj" /></ItemGroup></Project>`}, false},
		"one of two possible projects removed": {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="$(Src)base/base.csproj" /><ProjectReference Remove="../base/base.csproj" />`),
			"lib/base/base.csproj": file("net8.0", "")}, false},
		"updated back under a condition": {solution(toCore + `<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" /><ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="true" Condition="'$(CI)' == 'true'" />`), false},
		"started by a host that is not certain": {map[string]string{"host/host.csproj": strings.Replace(file("net8.0", `<ProjectReference Include="../app/app.csproj" />`), `</Project>`, `<Import Project="../aspire.props" Condition="'$(CI)' == 'true'" /></Project>`, 1),
			"aspire.props": `<Project><Sdk Name="Aspire.AppHost.Sdk" Version="9.3.0" /></Project>`, "host/obj/project.assets.json": graph("host", "net8.0|||")}, false},
		"removed for this framework":             {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="'$(TargetFramework)' == 'net8.0'" />`), true},
		"removed for another framework":          {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="'$(TargetFramework)' == 'net6.0'" />`), false},
		"removed for one of two conditions":      {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="'$(TargetFramework)' == 'net8.0' And '$(CI)' == 'true'" />`), false},
		"removed under a second condition":       {solution(toCore + toBase + `</ItemGroup><ItemGroup Condition="'$(CI)' == 'true'"><ProjectReference Remove="../base/base.csproj" Condition="'$(TargetFramework)' == 'net8.0'" />`), false},
		"removed by two joined conditions":       {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="('$(TargetFramework)' == 'net8.0' And '$(CI)' == 'true')" />`), false},
		"updated back by an empty value":         {solution(toCore + `<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" /><ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="" />`), false},
		"targets that are off":                   {map[string]string{"app/Directory.Build.targets": removeBase, "app/app.csproj": strings.Replace(file("net8.0", dapperReference+toCore+toBase), "</TargetFrameworks>", "</TargetFrameworks><ImportDirectoryBuildTargets>false</ImportDirectoryBuildTargets>", 1)}, false},
		"targets that the project imports first": {map[string]string{"app/Directory.Build.targets": removeBase, "app/app.csproj": strings.Replace(file("net8.0", dapperReference+toCore+toBase), "<PropertyGroup>", `<Import Project="Directory.Build.targets" /><PropertyGroup>`, 1)}, false},
		"targets that the shared targets import": {map[string]string{"app/Directory.Build.targets": `<Project><Import Project="more.targets" /></Project>`, "app/more.targets": removeBase, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, true},
		"updated back for another framework":     {solution(toCore + `<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" /><ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="true" Condition="'$(TargetFramework)' == 'net6.0'" />`), true},
		"removed for another name":               {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="!$(MSBuildProjectName.Equals('App'))" />`), true},
		"removed for this name":                  {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="$(MSBuildProjectName.Equals('app'))" />`), true},
		"updated back for one of two frameworks": {map[string]string{"app/app.csproj": file("net8.0;net9.0", dapperReference+toCore+`<ProjectReference Include="../base/base.csproj" ReferenceOutputAssembly="false" /><ProjectReference Update="../base/base.csproj" ReferenceOutputAssembly="true" Condition="'$(TargetFramework)' == 'net9.0'" />`),
			"app/obj/project.assets.json": graph("app", app, strings.Replace(app, "net8.0|", "net9.0|", 1)+","+baseAt)}, true},
		"removed under a condition after the restore": {unsureChange(`<ProjectReference Remove="../core/core.csproj" Condition="'$(CI)' == 'true'" />`), false},
		"updated under a condition after the restore": {unsureChange(`<ProjectReference Update="../core/core.csproj" ReferenceOutputAssembly="false" Condition="'$(CI)' == 'true'" />`), false},
		"removed by an unknown list":                  {unsureChange(`<ProjectReference Remove="@(Old)" />`), false},
		"another one removed under a condition":       {unsureChange(`<ProjectReference Remove="../base/base.csproj" Condition="'$(CI)' == 'true'" />`), true},
		"other metadata updated under a condition":    {unsureChange(`<ProjectReference Update="../core/core.csproj" Private="false" Condition="'$(CI)' == 'true'" />`), true},
		"updated to the usual value":                  {unsureChange(`<ProjectReference Update="../core/core.csproj" ReferenceOutputAssembly="true" Condition="'$(CI)' == 'true'" />`), true},
		"removed in an imported file after the restore": {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`</ItemGroup><Import Project="more.targets" /><ItemGroup>`),
			"app/more.targets": `<Project><ItemGroup><ProjectReference Remove="../core/core.csproj" /></ItemGroup></Project>`}, false},
		"added by a target":                           {unsureChange(`</ItemGroup><Target Name="A" BeforeTargets="Restore"><ItemGroup><ProjectReference Include="../base/base.csproj" /></ItemGroup></Target><ItemGroup>`), false},
		"project without .NET code added by a target": {unsureChange(`</ItemGroup><Target Name="A"><ItemGroup><ProjectReference Include="../web/web.esproj" /></ItemGroup></Target><ItemGroup>`), true},
		"removed in any case":                         {solution(toCore + toBase + `<ProjectReference Remove="../base/base.csproj" Condition="'$(CI)' == 'true'" /><ProjectReference Remove="../base/base.csproj" />`), true},
		"changed by a target":                         {unsureChange(`</ItemGroup><Target Name="A"><ItemGroup><ProjectReference Include="@(ProjectReference)" /><ProjectReference Update="@(ProjectReference)" Private="false" /></ItemGroup></Target><ItemGroup>`), true},
		"targets before the end":                      {map[string]string{"app/Directory.Build.targets": removeBase, "app/app.csproj": file("net8.0", dapperReference+toCore+`</ItemGroup><Import Project="Sdk.targets" Sdk="Microsoft.NET.Sdk" /><ItemGroup>`+toBase)}, false},
		"removed by a choice":                         {map[string]string{"app/Directory.Build.targets": `<Project><Choose><When Condition="'$(TargetFramework)' == 'net8.0'"><ItemGroup><ProjectReference Remove="../base/base.csproj" /></ItemGroup></When></Choose></Project>`, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, false},
		"excluded by a pattern too long":              {solution(`<ProjectReference Include="../*/*.csproj" Exclude="../b*/*.csproj;../app/**;` + strings.Repeat("**/", 5_000) + `x" />`), true},
		"named by a number": {map[string]string{"app/app.csproj": "", "app/obj/project.assets.json": "", "app/7.csproj": file("net8.0", dapperReference+toCore),
			"app/Directory.Build.props":     `<Project><ItemGroup Condition="'$(MSBuildProjectName)' == '07'">` + toBase + `</ItemGroup></Project>`,
			"app/obj/7/project.assets.json": strings.ReplaceAll(graph("app", app), "app.csproj", "7.csproj")}, false},
		"added in the file of a user": {map[string]string{"app/app.csproj.user": `<Project><Import Project="more.targets" /></Project>`, "app/more.targets": `<Project><ItemGroup>` + toBase + `</ItemGroup></Project>`,
			"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Remove="../base/base.csproj" />`)}, false},
		"added in an imported file and removed by targets": {map[string]string{"app/Directory.Build.targets": removeBase, "app/more.targets": `<Project><ItemGroup>` + toBase + `</ItemGroup></Project>`,
			"app/app.csproj": file("net8.0", dapperReference+toCore+`</ItemGroup><Import Project="more.targets" /><ItemGroup>`)}, false},
		"removed by a file that props and targets import": {map[string]string{"app/Directory.Build.props": `<Project><Import Project="more.targets" /></Project>`, "app/Directory.Build.targets": `<Project><Import Project="more.targets" /></Project>`,
			"app/more.targets": removeBase, "app/app.csproj": file("net8.0", dapperReference+toCore+toBase)}, false},
		"removed by a file that is also imported before": {map[string]string{"app/Directory.Build.targets": `<Project><Import Project="more.targets" /></Project>`, "app/a.targets": `<Project><Import Project="b.targets" /></Project>`, "app/b.targets": `<Project><Import Project="more.targets" /></Project>`,
			"app/more.targets": removeBase, "app/app.csproj": strings.Replace(file("net8.0", dapperReference+toCore+toBase), "<PropertyGroup>", `<Import Project="a.targets" /><PropertyGroup>`, 1)}, false},
		"framework for a platform with the versions of the other": {windows("1.1.0", "1.2.0"), true},
		"versions for a platform swapped":                         {windows("1.2.0", "1.1.0"), false},
		"framework that is not known": {map[string]string{"app/app.csproj": file("uap10.0.19041", dapperReference+toCore), "app/obj/project.assets.json": graph("app", strings.Replace(app, "net8.0|", "uap10.0.19041|", 1)),
			"core/Core.csproj":             strings.ReplaceAll(file("net8.0;netstandard2.0", versions("1.2.0", "1.1.0")+toBase), "net8.0", "net48"),
			"core/obj/project.assets.json": graph("core", "net48|"+base+"|"+json+"|"+baseAt, "netstandard2.0|"+base+`|"Json":{"version":"[1.1.0, )"}|`+baseAt)}, false},
		"started by an Aspire host":     {aspire(`<ProjectReference Include="../app/app.csproj" />`), true},
		"used by an Aspire host":        {aspire(`<ProjectReference Include="../app/app.csproj" IsAspireProjectResource="false" />`), false},
		"updated for an Aspire host":    {aspire(`<ProjectReference Include="../app/app.csproj" /><ProjectReference Update="../app/app.csproj" IsAspireProjectResource="false" />`), false},
		"output used by an Aspire host": {aspire(`<ProjectReference Include="../app/app.csproj"><ReferenceOutputAssembly>true</ReferenceOutputAssembly></ProjectReference>`), false},
		"reference for one framework": {map[string]string{"app/app.csproj": file("net8.0;net9.0", dapperReference+toCore),
			"app/obj/project.assets.json": graph("app", app, "net9.0||"+dapper+"|")}, false},

		"version of the other project changed": {map[string]string{"core/Core.csproj": coreFile(`<PackageReference Include="Json" Version="1.3.0" />` + toBase), "core/obj/project.assets.json": coreNow(`"Json":{"version":"[1.3.0, )"}`, baseAt)}, false},
		"package added to it":                  {map[string]string{"core/Core.csproj": coreFile(jsonReference + `<PackageReference Include="Other" Version="1.0.0" />` + toBase), "core/obj/project.assets.json": coreNow(json+`,"Other":{"version":"[1.0.0, )"}`, baseAt)}, false},
		"package removed from it":              {map[string]string{"core/Core.csproj": coreFile(toBase), "core/obj/project.assets.json": coreNow(``, baseAt)}, false},
		"project removed from it":              {map[string]string{"core/Core.csproj": coreFile(jsonReference), "core/obj/project.assets.json": coreNow(json, ``)}, false},
		"project added to it":                  {map[string]string{"app/obj/project.assets.json": graph("app", "net8.0|"+core(`"Json":"1.2.0"`)+"|"+dapper+"|"+coreAt)}, false},
		// PrivateAssets keeps a reference of core from the projects that reference core.
		"private package":                      {private(` PrivateAssets="all"`, "All", false), true},
		"private package, restored before":     {private(` PrivateAssets="all"`, "", true), false},
		"no longer private package":            {private("", "All", false), false},
		"no longer private package, restored":  {private("", "", true), true},
		"package that can be private":          {private(` PrivateAssets="$(Assets)"`, "All", false), false},
		"package that can be private, visible": {private(` PrivateAssets="$(Assets)"`, "", true), false},
		"partly private package":               {private(` PrivateAssets="compile"`, "Compile", false), false},
		// The SDK adds this package, so the project files do not reference it.
		"package of the SDK":                      {ofSDK(""), true},
		"package of the SDK, changed":             {ofSDK(`<PackageReference Update="NETStandard.Library" PrivateAssets="all" />`), false},
		"package of the SDK, maybe changed":       {ofSDK(`</ItemGroup><ItemDefinitionGroup><PackageReference PrivateAssets="all" /></ItemDefinitionGroup><ItemGroup>`), false},
		"package of the SDK, by a target":         {ofSDK(`</ItemGroup><Target Name="T"><ItemGroup><PackageReference><PrivateAssets>all</PrivateAssets></PackageReference></ItemGroup></Target><ItemGroup>`), false},
		"package of the SDK, by a task":           {ofSDK(`</ItemGroup><Target Name="T"><MakeDir><Output TaskParameter="X" ItemName="PackageReference" /></MakeDir></Target><ItemGroup>`), false},
		"package of the SDK, for another project": {ofSDK(`</ItemGroup><ItemDefinitionGroup Condition="'$(MSBuildProjectName)' == 'other'"><PackageReference PrivateAssets="all" /></ItemDefinitionGroup><ItemGroup>`), true},
		"other package than that of the SDK":      {ofSDK(`<PackageReference Update="Other" PrivateAssets="all" />`), true},
		// NuGet can take either framework, and Dapper is private for one of them only.
		"unknown frameworks, one unsure": {map[string]string{
			"app/app.csproj":               file("uap10.0", dapperReference+toCore),
			"core/Core.csproj":             file("uap10.0;monoandroid13.0", jsonReference+strings.Replace(dapperReference, " />", ` PrivateAssets="all" Condition="'$(TargetFramework)' == 'monoandroid13.0'" />`, 1)+strings.Replace(dapperReference, " />", ` Condition="'$(TargetFramework)' == 'uap10.0'" />`, 1)+toBase),
			"core/obj/project.assets.json": graph("core", "uap10.0|"+base+"|"+json+`,"Dapper":{"version":"[2.0.0, )","suppressParent":"All"}|`+baseAt, "monoandroid13.0|"+base+"|"+json+`,"Dapper":{"version":"[2.0.0, )","suppressParent":"All"}|`+baseAt),
			"app/obj/project.assets.json":  strings.ReplaceAll(graph("app", strings.Replace(app, "net8.0|", "uap10.0|", 1)), ".NETStandard,Version=v2.0", "UAP,Version=v10.0"),
		}, false},
		"private project":                        {privateProject(` PrivateAssets="all"`, true, false), true},
		"private project, restored before":       {privateProject(` PrivateAssets="all"`, false, true), false},
		"private project, only core restored":    {privateProject(` PrivateAssets="all"`, true, true), false},
		"no longer private project":              {privateProject("", true, false), false},
		"no longer private project, restored":    {privateProject("", false, true), true},
		"no longer private, only app restored":   {privateProject("", true, true), false},
		"private and public project":             {privateProject(` /><ProjectReference Include="../base/base.csproj" PrivateAssets="all"`, false, true), false},
		"public and private project":             {privateProject(` PrivateAssets="all" /><ProjectReference Include="../base/base.csproj"`, false, true), false},
		"project that can be private":            {privateProject(` PrivateAssets="$(Assets)"`, true, false), false},
		"project that a condition makes private": {privateProject(`><PrivateAssets Condition="'$(CI)' == 'true'">all</PrivateAssets></ProjectReference><!--`, false, true), false},
		"pruned package": {map[string]string{"core/Core.csproj": coreFile(jsonReference + strings.Replace(dapperReference, " />", ` PrivateAssets="all" />`, 1) + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": strings.Replace(coreNow(json+`,"Dapper":{"version":"[2.0.0, )","suppressParent":"All"},"System.Memory":{"version":"[4.0.0, )"}`, baseAt), `"Dapper/2.0.0":{`, `"System.Memory/4.0.0":{"type":"package"},"Dapper/2.0.0":{`, 1)}, true},
		"floating version": {map[string]string{"core/Core.csproj": coreFile(`<PackageReference Include="Json" Version="1.2.*" />` + toBase), "core/obj/project.assets.json": coreNow(`"Json":{"version":"[1.2.*, )"}`, baseAt)}, true},
		"one of its frameworks": {map[string]string{"core/Core.csproj": file("net9.0;netstandard2.0", jsonReference+`<ProjectReference Include="../base/base.csproj" Condition="'$(TargetFramework)' != 'net9.0'" />`),
			"core/obj/project.assets.json": graph("core", "net9.0||"+json+"|", "netstandard2.0|"+base+"|"+json+"|"+baseAt)}, true},
		"overridden version": {map[string]string{"core/Core.csproj": coreFile(`<PackageReference Include="Json" Version="1.1.0" VersionOverride="1.2.0" />` + toBase)}, false},
		"overridden version, restored": {map[string]string{"core/Core.csproj": coreFile(`<PackageReference Include="Json" VersionOverride="1.2.0" />` + toBase),
			"core/obj/project.assets.json": coreNow(`"Json":{"version":"[1.1.0, )","versionOverride":"[1.2.0, )"}`, baseAt)}, true},
		"pruned by the project itself": {map[string]string{"core/Core.csproj": coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": withMemory,
			"app/obj/project.assets.json":  strings.Replace(graph("app", app), `"packagesToPrune"`, `"other"`, 1)}, true},
		"above pruning upper bound":          {prune("(,3.0.0]", false), false},
		"above producer pruning upper bound": {prune("(,3.9.10]", true), false},
		"inclusive pruning bound":            {prune("(, 4.0]", false), true},
		"exclusive pruning bound":            {prune("(,4.0.0)", false), false},
		"below exclusive pruning bound":      {prune("(,10.0.0)", true), true},
		"invalid pruning bound":              {prune("(,invalid]", false), false},
		"unbounded pruning range":            {prune("(,)", false), false},
		"oversize pruning bound":             {prune("(,"+strings.Repeat("0", 300)+"5]", false), false},
		"floating version cannot prove pruning": {map[string]string{
			"core/Core.csproj":             coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.*" />`),
			"core/obj/project.assets.json": strings.Replace(withMemory, `[4.0.0, )`, `[4.*, )`, 1),
		}, false},
		"pruned by net9 only": {map[string]string{
			"app/app.csproj":               file("net8.0;net9.0", dapperReference+toCore),
			"app/obj/project.assets.json":  strings.Replace(graph("app", app, strings.Replace(app, "net8.0|", "net9.0|", 1)), `"packagesToPrune"`, `"other"`, 1),
			"core/Core.csproj":             coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": strings.Replace(withMemory, `"packagesToPrune"`, `"other"`, 1),
		}, false},
		"pruned by neither": {map[string]string{"core/Core.csproj": coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": strings.Replace(withMemory, `"packagesToPrune"`, `"other"`, 1),
			"app/obj/project.assets.json":  strings.Replace(graph("app", app), `"packagesToPrune"`, `"other"`, 1)}, false},
		"prerelease floating version": {map[string]string{"core/Core.csproj": coreFile(`<PackageReference Include="Json" Version="1.2.0-beta.*" />` + toBase),
			"core/obj/project.assets.json": coreNow(`"Json":{"version":"[1.2.0-beta.*, )"}`, baseAt),
			"app/obj/project.assets.json":  graph("app", strings.Replace(app, `"Json":"1.2.0"`, `"Json":"1.2.0-beta"`, 1))}, true},
		"versions of two frameworks swapped": {map[string]string{"core/Core.csproj": file("net8.0;netstandard2.0", versions("1.2.0", "1.1.0")+toBase),
			"core/obj/project.assets.json": graph("core", "net8.0|"+base+"|"+json+"|"+baseAt, "netstandard2.0|"+base+`|"Json":{"version":"[1.1.0, )"}|`+baseAt),
			"app/obj/project.assets.json":  graph("app", strings.Replace(app, "Standard,Version=v2.0", "CoreApp,Version=v8.0", 1))}, true},
		"framework of the other project with the versions of another": {map[string]string{"core/Core.csproj": file("net8.0;netstandard2.0", versions("1.1.0", "1.2.0")+toBase),
			"core/obj/project.assets.json": graph("core", "net8.0|"+base+`|"Json":{"version":"[1.1.0, )"}|`+baseAt, "netstandard2.0|"+base+"|"+json+"|"+baseAt),
			"app/obj/project.assets.json":  graph("app", strings.Replace(app, "Standard,Version=v2.0", "CoreApp,Version=v8.0", 1))}, false},
		"nearer framework added to the other project": {map[string]string{"core/Core.csproj": file("netstandard2.0;netstandard2.1", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "netstandard2.0|"+base+"|"+json+"|"+baseAt, "netstandard2.1|"+base+"|"+json+"|"+baseAt)}, false},
		"framework added that the project cannot use": {map[string]string{"app/app.csproj": file("net48", dapperReference+toCore), "app/obj/project.assets.json": graph("app", strings.Replace(app, "net8.0|", "net48|", 1)),
			"core/Core.csproj":             file("netstandard2.0;netstandard2.1", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "netstandard2.0|"+base+"|"+json+"|"+baseAt, "netstandard2.1|"+base+"|"+json+"|"+baseAt)}, true},
		"nearer framework for one of two": {map[string]string{"app/app.csproj": file("net6.0;net8.0", dapperReference+toCore), "app/obj/project.assets.json": graph("app", strings.Replace(app, "net8.0|", "net6.0|", 1), app),
			"core/Core.csproj":             file("netstandard2.0;net8.0", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "netstandard2.0|"+base+"|"+json+"|"+baseAt, "net8.0|"+base+"|"+json+"|"+baseAt)}, false},
		"newer framework added to the other project": {map[string]string{"core/Core.csproj": file("netstandard2.0;net9.0", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "netstandard2.0|"+base+"|"+json+"|"+baseAt, "net9.0|"+base+"|"+json+"|"+baseAt)}, true},
		"project emptied":          {map[string]string{"core/Core.csproj": coreFile(""), "core/obj/project.assets.json": ""}, false},
		"project outside the scan": {map[string]string{"core/Core.csproj": coreFile(jsonReference + toBase), "core/obj/project.assets.json": coreNow(json, baseAt+`,"C:\\gone\\x.csproj":{}`)}, false},
		"project without .NET code": {map[string]string{"app/app.csproj": file("net8.0", dapperReference+toCore+`<ProjectReference Include="../web/web.esproj" />`),
			"app/obj/project.assets.json": graph("app", app+`,"C:\\src\\web\\web.esproj":{}`)}, true},
		"graph of a removed project": {map[string]string{"obj/project.assets.json": strings.Replace(graph("app", "net8.0|"+core(`"Json":"1.1.0"`)+"|"+dapper+"|"+coreAt), `\\app\\app.csproj`, `\\gone.csproj`, 1)}, true},
		"only incompatible platform remains": {map[string]string{
			"app/obj/project.assets.json":  graph("app", strings.Replace(app, "Standard,Version=v2.0", "CoreApp,Version=v8.0", 1)),
			"core/Core.csproj":             file("net8.0-windows7.0", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "net8.0-windows7.0|"+base+"|"+json+"|"+baseAt),
		}, false},
		"framework for a platform added to the other project": {map[string]string{"core/Core.csproj": file("netstandard2.0;net8.0-android34.0", jsonReference+toBase),
			"core/obj/project.assets.json": graph("core", "netstandard2.0|"+base+"|"+json+"|"+baseAt, "net8.0-android34.0|"+base+"|"+json+"|"+baseAt)}, true},
		"pruned by the project that references it": {map[string]string{"core/Core.csproj": coreFile(jsonReference + toBase + `<PackageReference Include="System.Memory" Version="4.0.0" />`),
			"core/obj/project.assets.json": strings.Replace(withMemory, `"packagesToPrune"`, `"other"`, 1)}, true},
		"project without references or a graph": {map[string]string{"base/obj/project.assets.json": "", "base/base.csproj": `<Project Sdk="Microsoft.NET.Sdk" />`}, true},
		"unreadable dependencies":               {map[string]string{"app/obj/project.assets.json": graph("app", strings.Replace(app, `"Json":"1.2.0"`, `"Json":7`, 1))}, false},
		"long project path":                     {map[string]string{"app/obj/project.assets.json": graph("app", strings.Replace(app, `"C:\\src\\core\\Core.csproj":`, `"C:\\src\\`+strings.Repeat("x\\\\..\\\\", 2000)+`core\\Core.csproj":`, 1))}, false},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{
				"app/a.cs":         "using Acme;\nclass A {}\n",
				"app/app.csproj":   file("net8.0", dapperReference+toCore),
				"core/Core.csproj": coreFile(jsonReference + toBase), "base/base.csproj": coreFile(""),
				"app/obj/project.assets.json":  graph("app", app),
				"core/obj/project.assets.json": coreNow(json, baseAt),
				"base/obj/project.assets.json": graph("base", "netstandard2.0|||"),
			}
			for file, content := range tc.files {
				files[file] = content
			}
			dir := t.TempDir()
			for file, content := range files {
				if content == "" {
					continue
				}
				if strings.HasPrefix(file, "core/obj") || strings.HasPrefix(file, "app/obj") || strings.HasPrefix(file, "tool/obj") || strings.HasPrefix(file, "host/obj") || file == "obj/project.assets.json" {
					// The packages that a graph names are there, so that nothing else withholds the verdict.
					content = strings.Replace(content, `"Dapper/2.0.0":{"type":"package","compile"`, `"Json/1.2.0":{"type":"package"},"Other/1.0.0":{"type":"package"},"Dapper/2.0.0":{"type":"package","compile"`, 1)
				}
				write(t, filepath.Join(dir, filepath.FromSlash(file)), content)
			}
			if negative := analyze(t, dir) == "not reachable"; negative != tc.current {
				t.Errorf("negative verdict: %v, want %v", negative, tc.current)
			}
		})
	}
}
