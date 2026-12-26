package srcimports

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Privacy tells whether a reference reaches the projects that reference this one. PrivateAssets decides that.
type Privacy uint8

const (
	privacyUnset Privacy = iota
	Shared
	Private
	PrivacyUnknown // the project files leave it open, or only MSBuild can tell
)

// privateAssets is what one element of a project file says about PrivateAssets.
type privateAssets struct {
	value       Privacy
	order       int  // of the element in its file
	definition  bool // it is the default of all items
	global      bool // it is a GlobalPackageReference
	conditional bool
	wild        bool // only MSBuild can tell which items it changes
}

// assetsStatement is an element that includes the reference or changes its PrivateAssets.
type assetsStatement struct {
	*privateAssets
	file     *msbuildFile
	includes bool
}

// knownAssets are the kinds of assets. The value tells whether a reference is private only when it names the kind, or
// "all". NuGet does not ask for buildMultitargeting.
var knownAssets = map[string]bool{
	"compile": true, "runtime": true, "contentfiles": true, "build": true, "buildtransitive": true, "analyzers": true, "native": true,
	"buildmultitargeting": false, "all": false, "none": false, "": false,
}

// isASCII reports whether Go and .NET agree on the lower case of the value.
func isASCII(value string) bool {
	return !strings.ContainsFunc(value, func(r rune) bool { return r > unicode.MaxASCII })
}

func privacyOf(value string) Privacy {
	if len(value) > maxMSBuildValue || !isASCII(value) {
		return PrivacyUnknown
	}
	kinds := map[string]bool{}
	for kind := range strings.SplitSeq(strings.ToLower(value), ";") {
		kind = strings.TrimSpace(kind)
		if _, known := knownAssets[kind]; !known {
			return PrivacyUnknown // also a property, or an escaped character
		}
		kinds[kind] = true
	}
	if kinds["all"] {
		return Private
	}
	for kind, needed := range knownAssets {
		if needed && !kinds[kind] {
			return Shared
		}
	}
	return Private
}

// privacyOfElement reads the content of an element with its end tag.
func privacyOfElement(content []byte) Privacy {
	value, end, _ := bytes.Cut(content, []byte("<"))
	var text string
	if bytes.IndexByte(end, '<') >= 0 || xml.Unmarshal(slices.Concat([]byte("<a>"), value, []byte("</a>")), &text) != nil {
		return PrivacyUnknown // a comment, CDATA or another element
	}
	return privacyOf(text)
}

var slashEndRE = regexp.MustCompile(`[/\\]\s*(?:;|$)`)

// newPrivateAssets reads the attributes of a PackageReference, GlobalPackageReference or ProjectReference.
func (f *msbuildFile) newPrivateAssets(element xml.StartElement, name string, condition *msbuildCondition, definition bool) privateAssets {
	f.elements++
	assets := privateAssets{order: f.elements, definition: definition, conditional: condition != nil}
	for _, a := range element.Attr {
		switch attribute := strings.ToLower(a.Name.Local); attribute {
		case "privateassets":
			if assets.value != privacyUnset {
				assets.value = PrivacyUnknown // MSBuild takes one of them
			} else {
				assets.value = privacyOf(a.Value)
			}
		case "update":
			// MSBuild compares paths that it completes and unescapes, and looks up expressions and patterns. Its versions do
			// not agree on a slash at the end.
			chars := `$%@*?`
			if name != "projectreference" {
				chars += `/\`
			}
			assets.wild = (strings.ContainsAny(a.Value, chars) || slashEndRE.MatchString(a.Value) || !isASCII(a.Value)) && !strings.EqualFold(strings.TrimSpace(a.Value), "@("+name+")")
		}
	}
	if definition && cmp.Or(attribute(element, "Include"), attribute(element, "Update"), attribute(element, "Remove")) != "" {
		assets.value, assets.wild = PrivacyUnknown, true // an error, but not for the restore
	}
	if name == "globalpackagereference" {
		assets.global, assets.value = true, privacyUnset
		if attribute(element, "Include") != "" {
			assets.value = Private // whatever it says
		}
	}
	return assets
}

// assetsAttributeRE matches the attributes that change PrivateAssets. The last two count in a target.
var assetsAttributeRE = regexp.MustCompile(`(?i)^(?:privateassets|keepmetadata|removemetadata)$`)

// hidesAssets marks what a target can change, or what stands where MSBuild reads no items. It can run before the restore.
func (f *msbuildFile) hidesAssets(name string) {
	switch strings.ToLower(name) {
	case "packagereference", "globalpackagereference":
		f.hidesPackages = true
	case "projectreference":
		f.hidesProjects = true
	}
}

// placeRE matches the tags, from the root, around an item that MSBuild reads before it runs targets. Their case matters.
var placeRE = regexp.MustCompile(`^/Project(?:/Choose/(?:When|Otherwise))*/Item(?:Definition)?Group$`)

// toolchainRE matches an import that reads the files of the SDK in the middle of a project file.
var toolchainRE = regexp.MustCompile(`(?i)sdk\.(?:props|targets)$|microsoft\.[^/]*\.(?:props|targets)$|\$\(msbuild(?:tools|sdks|bin|extensions)`)

// layoutRE matches the properties that change which files MSBuild reads around a project file.
var layoutRE = regexp.MustCompile(`^_?(?:import)?directory(?:build|packages|solution)|^custom(?:before|after)|^(?:before|after)microsoft`)

// hiddenImportRE matches the properties that change where MSBuild looks for its own files and for those around a project.
// MSBuild leaves the files in MSBuildProjectExtensionsPath out of a restore.
var hiddenImportRE = regexp.MustCompile(`^msbuild(?:user)?extensionspath\w*$|^roslyntargetspath$|^_directory(?:build|packages)\w+$|^publishprofile`)

// hidesImports reports whether MSBuild can import a file for this one that the scan does not read.
func (f *msbuildFile) hidesImports() bool {
	for name, values := range f.properties {
		if name == "publishprofile" && !slices.ContainsFunc(values, func(v string) bool { return !strings.EqualFold(v, "DefaultContainer") }) {
			continue // it comes with the SDK
		}
		if hiddenImportRE.MatchString(name) {
			return true
		}
	}
	return false
}

// usualLayout reports whether the file leaves the order alone in which MSBuild reads the files around a project.
func (f *msbuildFile) usualLayout() bool {
	for name := range f.properties {
		if layoutRE.MatchString(name) {
			return false
		}
	}
	return !slices.ContainsFunc(f.imports, func(item msbuildItem) bool { return toolchainRE.MatchString(item.value) })
}

// privacy returns what the statements about one reference make of it. MSBuild applies them in an order that depends on
// the files, so it is known when they agree, or when one statement surely changes the only reference.
func (project *msbuildProject) privacy(statements []assetsStatement) Privacy {
	var include, change assetsStatement
	includes, changes := 0, 0
	explicit, shared := true, true // whether each reference has its own value, and whether each default is the usual one
	for _, s := range statements {
		if s.includes {
			includes, include, explicit = includes+1, s, explicit && s.value != privacyUnset
		}
		shared = shared && (!s.definition || s.value == Shared)
	}
	if includes == 0 {
		return PrivacyUnknown
	}
	result, same := max(include.value, Shared), true
	for _, s := range statements {
		if s.definition && (explicit || shared) {
			continue // it changes nothing
		}
		same = same && max(s.value, Shared) == result
		if !s.includes {
			changes, change = changes+1, s
		}
	}
	switch {
	case same:
		return result
	case includes == 1 && changes == 1 && !change.conditional && !change.wild && project.follows(include, change):
		return change.value
	}
	return PrivacyUnknown
}

// follows reports whether the change surely applies to the reference that the include adds.
func (project *msbuildProject) follows(include, change assetsStatement) bool {
	phase := project.phases[change.file]
	switch {
	case change.definition: // the place does not matter
		return project.usual && phase != unknownPhase && !project.unsure[change.file.path()]
	case change.file == include.file && !include.global:
		return change.order > include.order
	}
	// NuGet adds a GlobalPackageReference after the project file.
	return project.usual && phase == 2 && !project.unsure[change.file.path()] && (include.global || project.phases[include.file] < 2)
}

// defaults returns the definitions of project references that apply to the framework of one. Two of them stand for all,
// because privacy only asks whether they agree, and whether there is more than one.
func (b *msbuildReader) defaults(project, one *msbuildProject) (kept []assetsStatement) {
	for _, file := range project.defaults {
		for _, definition := range file.projectDefaults {
			if !b.spend(1) {
				return nil
			}
			if definition.assets.value == privacyUnset || one.never(definition.condition) {
				continue
			}
			s := assetsStatement{&definition.assets, file, false}
			if len(kept) < 2 {
				kept = append(kept, s)
			} else if kept[0].value == kept[1].value {
				kept[1] = s
			}
		}
	}
	return kept
}

// projectPrivacy returns whether the reference, which is in effect, reaches other projects. The caller has paid for the
// comparisons with the changes in changedReferences.
func (project *msbuildProject) projectPrivacy(reference *projectReference, one *msbuildProject, defaults []assetsStatement) Privacy {
	if len(reference.paths) == 0 || project.hidesProjects {
		return PrivacyUnknown
	}
	statements := append(make([]assetsStatement, 0, 4), assetsStatement{&reference.settings.assets, reference.file, true})
	for _, change := range project.changes {
		if change.settings.removes || change.settings.assets.value == privacyUnset {
			continue
		}
		assets := &change.settings.assets
		if one.never(change.condition) || !change.all && !assets.wild && !slices.ContainsFunc(reference.paths, func(p string) bool { return change.paths[p] }) {
			continue
		}
		if !change.certain || !change.all && len(reference.paths) != 1 {
			wild := *assets
			wild.wild = true
			assets = &wild
		}
		statements = append(statements, assetsStatement{assets, change.file, false})
	}
	return project.privacy(append(statements, defaults...))
}

// changedPackages returns, by the condition that has to hold, the lowercased ids of the packages whose PrivateAssets an
// element changes that adds no reference to them. It has anyPackage when that can be each one.
func (f *msbuildFile) changedPackages() map[*msbuildCondition]map[string]bool {
	changed := map[*msbuildCondition]map[string]bool{}
	add := func(condition *msbuildCondition, id string) {
		if changed[condition] == nil {
			changed[condition] = map[string]bool{}
		}
		changed[condition][id] = true
	}
	if f.hidesPackages {
		add(nil, anyPackage)
	}
	for id, elements := range f.versions {
		for _, v := range elements {
			if !v.includes && v.assets.value != privacyUnset {
				add(v.condition, id)
			}
		}
	}
	return changed
}

// changedBySDK reports whether the SDK can set PrivateAssets of the package. Its files change the packages of .NET
// Standard and .NET Core after Directory.Build.props, and those of ASP.NET Core unless MSBuild sees a version on them.
func (project *msbuildProject) changedBySDK(id string, statements []assetsStatement) bool {
	switch id {
	case "microsoft.aspnetcore.app", "microsoft.aspnetcore.all":
		return true
	case "netstandard.library", "microsoft.netcore.app":
		return !project.usual || slices.ContainsFunc(statements, func(s assetsStatement) bool {
			phase := project.phases[s.file]
			return s.includes && phase != 1 && phase != 2
		})
	}
	return false
}
