package ownsbom

import (
	"os"
	"path/filepath"
	"strings"
)

// Profile activation, evaluated the way Maven 3 evaluates it for a build, from a static read.
//
// Which profiles are active is partly a property of the file and partly a property of the build invocation.
// The file-side inputs are decided exactly: activeByDefault (on only when no other profile of the same POM is
// active), <property> conditions against the -D properties the build is known to pass, and <file> conditions
// against the checked-out tree. The invocation-side inputs come from the scan's Maven build configuration:
// .mvn/maven.config in the project (the -P and -D arguments every build of it receives), the operator's
// SYNAPSE_MAVEN_PROFILES and SYNAPSE_MAVEN_PROPERTIES, and <activeProfiles> of the operator's settings.xml.
//
// <jdk> and <os> conditions depend on the machine that runs the build, which a scan cannot know, and neither
// can a <property> condition on a JVM system property (java.*, os.*, user.*, env.*) or a <file> condition
// outside the scanned tree. Such a profile is POSSIBLY ACTIVE. Its dependencies are included in the inventory
// and the scan says so, because the soundness rule is that a dependency the build may ship is never dropped:
// a false positive costs review time and a missed dependency costs a missed advisory. Its <properties> and
// <dependencyManagement> are NOT applied to the rest of the model, since overriding a determined version with
// a possible one would replace a version the build may use with one it may not; when such a profile declares
// a dependency the POM also declares, both versions are reported.
//
// Conditions inside one <activation> are ANDed, as in Maven 3.2.2 and later. Explicit activation (-P and
// <activeProfiles>) applies to the scanned project's own POM and its parent lineage, never to the POM of a
// dependency, which is what Maven does when it builds a dependency's model.

// mavenProfileXML is one <profile> of a POM.
type mavenProfileXML struct {
	ID         string `xml:"id"`
	Activation *struct {
		ActiveByDefault string  `xml:"activeByDefault"`
		JDK             *string `xml:"jdk"`
		OS              *struct {
			Name string `xml:"name"`
		} `xml:"os"`
		Property *struct {
			Name  string `xml:"name"`
			Value string `xml:"value"`
		} `xml:"property"`
		File *struct {
			Exists  string `xml:"exists"`
			Missing string `xml:"missing"`
		} `xml:"file"`
	} `xml:"activation"`
	Properties           mavenProps `xml:"properties"`
	DependencyManagement struct {
		Dependencies struct {
			Dependency []mavenDepXML `xml:"dependency"`
		} `xml:"dependencies"`
	} `xml:"dependencyManagement"`
	Dependencies struct {
		Dependency []mavenDepXML `xml:"dependency"`
	} `xml:"dependencies"`
	Repositories struct {
		Repository []mavenRepositoryXML `xml:"repository"`
	} `xml:"repositories"`
}

// profileState is a three-valued activation verdict.
type profileState int

const (
	profileInactive profileState = iota
	profilePossible
	profileActive
)

// and combines two condition verdicts: any inactive condition makes the profile inactive, otherwise any
// undecidable one makes it possible.
func (s profileState) and(o profileState) profileState {
	if s < o {
		return s
	}
	return o
}

// MavenBuildConfig is what the scan knows about how the project is built: the profiles named with -P (an
// entry "!id" or "-id" deactivates) and the user properties passed with -D.
type MavenBuildConfig struct {
	Profiles   []string
	Properties map[string]string
}

// MavenBuildConfigFromEnv reads the operator's SYNAPSE_MAVEN_PROFILES (comma-separated profile ids, "!id" to
// deactivate) and SYNAPSE_MAVEN_PROPERTIES (comma-separated name=value pairs; a bare name means "true", as
// -Dname does), plus the <activeProfiles> of the operator's settings.xml. The returned warning is non-empty
// when an explicitly configured settings.xml could not be read.
func MavenBuildConfigFromEnv() (MavenBuildConfig, string) {
	cfg := MavenBuildConfig{Properties: map[string]string{}}
	settings, warning := operatorMavenSettings()
	for _, id := range settings.ActiveProfiles.ActiveProfile {
		if id = strings.TrimSpace(id); id != "" {
			cfg.Profiles = append(cfg.Profiles, id)
		}
	}
	cfg.Profiles = append(cfg.Profiles, splitProfileList(os.Getenv("SYNAPSE_MAVEN_PROFILES"))...)
	for _, pair := range strings.Split(os.Getenv("SYNAPSE_MAVEN_PROPERTIES"), ",") {
		addDefine(cfg.Properties, pair)
	}
	return cfg, warning
}

func splitProfileList(list string) []string {
	var out []string
	for _, id := range strings.Split(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// addDefine records one -D argument body ("name=value" or "name").
func addDefine(props map[string]string, def string) {
	def = strings.TrimSpace(def)
	if def == "" {
		return
	}
	name, value, found := strings.Cut(def, "=")
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if !found {
		value = "true"
	}
	props[name] = strings.TrimSpace(value)
}

// maxMavenConfigBytes bounds the .mvn/maven.config read; the file holds a handful of arguments.
const maxMavenConfigBytes = 64 << 10

// projectBuildConfig merges the project's .mvn/maven.config with the operator's configuration. Maven prepends
// maven.config to the command line, so the operator's values are applied after it and win on a property both
// set. The .mvn directory is searched from the POM's directory up to the scan root and never above it.
func projectBuildConfig(operator MavenBuildConfig, pomDir, scanRoot string) MavenBuildConfig {
	merged := MavenBuildConfig{Properties: map[string]string{}}
	if data, ok := findMavenConfig(pomDir, scanRoot); ok {
		profiles, props := parseMavenConfigArgs(string(data))
		merged.Profiles = append(merged.Profiles, profiles...)
		for k, v := range props {
			merged.Properties[k] = v
		}
	}
	merged.Profiles = append(merged.Profiles, operator.Profiles...)
	for k, v := range operator.Properties {
		merged.Properties[k] = v
	}
	return merged
}

// findMavenConfig returns .mvn/maven.config from the nearest directory at or above pomDir that has a .mvn
// directory, staying inside scanRoot. With no scan root only pomDir itself is searched.
func findMavenConfig(pomDir, scanRoot string) ([]byte, bool) {
	if pomDir == "" {
		return nil, false
	}
	dir := filepath.Clean(pomDir)
	root := ""
	if scanRoot != "" {
		root = filepath.Clean(scanRoot)
		if !withinDir(root, dir) {
			return nil, false
		}
	}
	for range maxPomParentDepth {
		if isRealDir(filepath.Join(dir, ".mvn")) {
			return readManifestBounded(filepath.Join(dir, ".mvn", "maven.config"), maxMavenConfigBytes)
		}
		// dir starts inside root and stops at it, so the walk never leaves the scanned tree.
		if root == "" || dir == root {
			return nil, false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, false
		}
		dir = parent
	}
	return nil, false
}

// isRealDir reports whether path is a directory and not a symlink to one, so a committed .mvn symlink cannot
// point the read outside the scanned tree.
func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir()
}

// resolvesWithin reports whether path, after following every symlink on its existing prefix, stays inside root.
// A lexical check alone is defeated by a committed symlink such as l -> /, which would turn file activation
// into an oracle for files on the scanning host.
func resolvesWithin(root, path string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	probe := filepath.Clean(path)
	for {
		if real, err := filepath.EvalSymlinks(probe); err == nil {
			return withinDir(realRoot, real)
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return false
		}
		probe = parent
	}
}

// readManifestBounded reads a regular, non-symlink file under a size cap.
func readManifestBounded(path string, limit int64) ([]byte, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, false
	}
	data, err := os.ReadFile(path) // #nosec G304 -- fixed basename under a directory inside the scan root
	if err != nil {
		return nil, false
	}
	return data, true
}

// withinDir reports whether path is root or below it, lexically.
func withinDir(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// parseMavenConfigArgs extracts -P/--activate-profiles and -D/--define from maven.config text. Arguments are
// whitespace separated; one pair of surrounding quotes is removed. Every other argument is ignored.
func parseMavenConfigArgs(text string) ([]string, map[string]string) {
	var tokens []string
	for _, f := range strings.Fields(text) {
		tokens = append(tokens, strings.Trim(f, `"'`))
	}
	var profiles []string
	props := map[string]string{}
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		next := func() string {
			if i+1 < len(tokens) {
				i++
				return tokens[i]
			}
			return ""
		}
		switch {
		case tok == "-P" || tok == "--activate-profiles":
			profiles = append(profiles, splitProfileList(next())...)
		case strings.HasPrefix(tok, "--activate-profiles="):
			profiles = append(profiles, splitProfileList(strings.TrimPrefix(tok, "--activate-profiles="))...)
		case strings.HasPrefix(tok, "-P"):
			profiles = append(profiles, splitProfileList(tok[2:])...)
		case tok == "-D" || tok == "--define":
			addDefine(props, next())
		case strings.HasPrefix(tok, "--define="):
			addDefine(props, strings.TrimPrefix(tok, "--define="))
		case strings.HasPrefix(tok, "-D"):
			addDefine(props, tok[2:])
		}
	}
	return profiles, props
}

// profileSelection is the explicit activation and deactivation sets of one build configuration.
type profileSelection struct {
	on, off map[string]bool
	props   map[string]string
}

func newProfileSelection(cfg MavenBuildConfig) profileSelection {
	sel := profileSelection{on: map[string]bool{}, off: map[string]bool{}, props: cfg.Properties}
	if sel.props == nil {
		sel.props = map[string]string{}
	}
	for _, id := range cfg.Profiles {
		id = strings.TrimSpace(id)
		switch {
		case len(id) > 1 && (id[0] == '!' || id[0] == '-'):
			sel.off[id[1:]] = true
		case len(id) > 1 && id[0] == '+':
			sel.on[id[1:]] = true // Maven accepts +id as an explicit activation
		case id != "":
			sel.on[id] = true
		}
	}
	return sel
}

// profileContext is what one POM's profiles are evaluated against.
type profileContext struct {
	sel profileSelection
	// lineage is true for the scanned project's own POM and its parents, the only POMs explicit activation
	// applies to.
	lineage bool
	// projectDir is the scanned project's directory, the base of a <file> condition. Empty for a POM read from
	// a repository, whose <file> conditions refer to a machine the scan does not see.
	projectDir string
	// scanRoot bounds a <file> condition: a path that leaves the scanned tree is undecidable.
	scanRoot string
}

// profileVerdict is one profile's activation and, for anything short of active, the reason.
type profileVerdict struct {
	profile *mavenProfileXML
	state   profileState
	reason  string
}

// evaluateProfiles decides every profile of one POM. activeByDefault is resolved last because it depends on
// whether any other profile of the same POM is active.
func evaluateProfiles(profiles []mavenProfileXML, pc profileContext) []profileVerdict {
	out := make([]profileVerdict, len(profiles))
	anyActive, anyPossible := false, false
	for i := range profiles {
		p := &profiles[i]
		v := evaluateProfile(p, pc)
		out[i] = v
		switch v.state {
		case profileActive:
			anyActive = true
		case profilePossible:
			anyPossible = true
		}
	}
	for i := range out {
		p := out[i].profile
		if out[i].state != profileInactive || p.Activation == nil ||
			!strings.EqualFold(strings.TrimSpace(p.Activation.ActiveByDefault), "true") {
			continue
		}
		if pc.lineage && pc.sel.off[strings.TrimSpace(p.ID)] {
			continue
		}
		// Maven's DefaultProfileSelector makes a profile whose conditions failed a default candidate all the
		// same, so a failed condition does not exclude an activeByDefault profile here either.
		switch {
		case anyActive:
			out[i].reason = "activeByDefault, but another profile of the same POM is active"
		case anyPossible:
			out[i].state = profilePossible
			out[i].reason = "activeByDefault, unless a possibly active profile of the same POM is active"
		default:
			out[i].state = profileActive
			out[i].reason = ""
		}
	}
	return out
}

const reasonDeactivated = "deactivated by the build configuration"

func hasActivationConditions(p *mavenProfileXML) bool {
	a := p.Activation
	return a != nil && (a.JDK != nil || a.OS != nil || a.Property != nil || a.File != nil)
}

func evaluateProfile(p *mavenProfileXML, pc profileContext) profileVerdict {
	id := strings.TrimSpace(p.ID)
	v := profileVerdict{profile: p, state: profileInactive}
	if pc.lineage && pc.sel.off[id] {
		v.reason = reasonDeactivated
		return v
	}
	if pc.lineage && pc.sel.on[id] {
		v.state = profileActive
		return v
	}
	if p.Activation == nil {
		v.reason = "no activation; only an explicit -P activates it"
		return v
	}
	if !hasActivationConditions(p) {
		v.reason = "no activation condition; only an explicit -P activates it"
		return v
	}
	state := profileActive
	var reasons []string
	note := func(s profileState, why string) {
		state = state.and(s)
		if s != profileActive && why != "" {
			reasons = append(reasons, why)
		}
	}
	a := p.Activation
	if a.JDK != nil {
		note(profilePossible, "activation by JDK version depends on the build machine")
	}
	if a.OS != nil {
		note(profilePossible, "activation by operating system depends on the build machine")
	}
	if a.Property != nil {
		note(evaluatePropertyActivation(a.Property.Name, a.Property.Value, pc.sel.props))
	}
	if a.File != nil {
		note(evaluateFileActivation(a.File.Exists, a.File.Missing, pc))
	}
	v.state = state
	v.reason = strings.Join(reasons, "; ")
	return v
}

// evaluatePropertyActivation ports PropertyProfileActivator: with a <value>, the property must equal it ("!v"
// negates); without one, the property must be set to a non-empty value ("!name" negates). The properties are
// the build's -D user properties; POM <properties> never activate a profile in Maven 3.
func evaluatePropertyActivation(rawName, rawValue string, props map[string]string) (profileState, string) {
	name := strings.TrimSpace(rawName)
	reverseName := strings.HasPrefix(name, "!")
	name = strings.TrimSpace(strings.TrimPrefix(name, "!"))
	if name == "" {
		return profileInactive, "property activation names no property"
	}
	value := strings.TrimSpace(rawValue)
	if isMachineProperty(name) || strings.Contains(value, "${") {
		return profilePossible, "activation by property " + name + " depends on the build machine"
	}
	current, set := props[name]
	set = set && current != ""
	if value != "" {
		reverseValue := strings.HasPrefix(value, "!")
		value = strings.TrimPrefix(value, "!")
		match := set && current == value
		if reverseValue {
			match = !match
		}
		if match {
			return profileActive, ""
		}
		return profileInactive, "property " + name + " does not have the value the activation requires"
	}
	if reverseName {
		set = !set
	}
	if set {
		return profileActive, ""
	}
	if reverseName {
		return profileInactive, "property " + name + " is set in the build configuration"
	}
	return profileInactive, "property " + name + " is not set in the build configuration"
}

// isMachineProperty reports whether a property is supplied by the JVM or the environment of the machine that
// runs the build rather than by the build invocation.
func isMachineProperty(name string) bool {
	for _, prefix := range []string{"java.", "os.", "user.", "file.", "line.", "path.", "sun.", "jdk.", "env."} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// evaluateFileActivation ports FileProfileActivator for a checked-out tree: <exists> takes precedence over
// <missing>, ${basedir} and ${project.basedir} are the project directory, and a relative path is relative to
// it. A path that is absolute, uses any other property, or leaves the scanned tree is undecidable, because it
// describes the build machine rather than the repository.
func evaluateFileActivation(exists, missing string, pc profileContext) (profileState, string) {
	path := strings.TrimSpace(exists)
	wantExists := true
	if path == "" {
		path = strings.TrimSpace(missing)
		wantExists = false
	}
	if path == "" {
		return profileInactive, "file activation names no file"
	}
	if pc.projectDir == "" {
		return profilePossible, "activation by file in a dependency's POM depends on the build machine"
	}
	fromBasedir := false
	for _, prop := range []string{"${basedir}", "${project.basedir}"} {
		if strings.Contains(path, prop) {
			fromBasedir = true
			path = strings.ReplaceAll(path, prop, pc.projectDir)
		}
	}
	if strings.Contains(path, "${") {
		return profilePossible, "activation by file uses a property the scan cannot resolve"
	}
	absolute := filepath.IsAbs(path) || strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`)
	switch {
	case absolute && !fromBasedir:
		return profilePossible, "activation by an absolute file path depends on the build machine"
	case !absolute:
		path = filepath.Join(pc.projectDir, filepath.FromSlash(path))
	}
	bound := pc.scanRoot
	if bound == "" {
		bound = pc.projectDir
	}
	if !withinDir(filepath.Clean(bound), filepath.Clean(path)) || !resolvesWithin(bound, path) {
		return profilePossible, "activation by a file outside the scanned tree depends on the build machine"
	}
	_, err := os.Stat(path)
	present := err == nil
	if present == wantExists {
		return profileActive, ""
	}
	if wantExists {
		return profileInactive, "the file its activation requires does not exist"
	}
	return profileInactive, "the file its activation requires to be missing exists"
}

// conditionalDeps are the dependencies of one possibly-active profile, with the property and management view
// the profile itself would see.
type conditionalDeps struct {
	label  string // "<artifactId> profile <id>"
	reason string
	deps   []mavenDepXML
	owner  *effectivePOM
}

// injectProfiles applies the ACTIVE profiles of a raw POM to a copy of it, in declaration order, the way
// Maven's DefaultProfileInjector does before inheritance: a profile's properties override the POM's, and its
// dependencies, managed dependencies and repositories merge in by key with the profile's entry winning. The
// possibly-active profiles are returned separately and are not injected.
func injectProfiles(raw *mavenPOMXML, verdicts []profileVerdict) (*mavenPOMXML, []profileVerdict) {
	out := *raw
	out.Profiles.Profile = nil
	out.Properties = mavenProps{}
	for k, v := range raw.Properties {
		out.Properties[k] = v
	}
	out.Dependencies.Dependency = append([]mavenDepXML(nil), raw.Dependencies.Dependency...)
	out.DependencyManagement.Dependencies.Dependency = append([]mavenDepXML(nil), raw.DependencyManagement.Dependencies.Dependency...)
	out.Repositories.Repository = append([]mavenRepositoryXML(nil), raw.Repositories.Repository...)
	var possible []profileVerdict
	for _, v := range verdicts {
		switch v.state {
		case profilePossible:
			possible = append(possible, v)
			continue
		case profileInactive:
			continue
		}
		p := v.profile
		for k, val := range p.Properties {
			out.Properties[k] = val
		}
		out.Dependencies.Dependency = mergeDeps(out.Dependencies.Dependency, p.Dependencies.Dependency)
		out.DependencyManagement.Dependencies.Dependency = mergeDeps(out.DependencyManagement.Dependencies.Dependency,
			p.DependencyManagement.Dependencies.Dependency)
		out.Repositories.Repository = mergeRepos(out.Repositories.Repository, p.Repositories.Repository)
	}
	return &out, possible
}

// depKey is Maven's dependency management key: groupId:artifactId:type:classifier, with jar as the default
// type. It is taken from the raw strings, because profile injection happens before interpolation.
func depKey(d mavenDepXML) string {
	typ := strings.TrimSpace(d.Type)
	if typ == "" {
		typ = "jar"
	}
	return strings.TrimSpace(d.GroupID) + ":" + strings.TrimSpace(d.ArtifactID) + ":" + typ + ":" + strings.TrimSpace(d.Classifier)
}

// mergeDeps merges source into target by key: a source entry replaces the target entry with the same key in
// place, and a new key is appended.
func mergeDeps(target, source []mavenDepXML) []mavenDepXML {
	if len(source) == 0 {
		return target
	}
	index := make(map[string]int, len(target))
	for i, d := range target {
		index[depKey(d)] = i
	}
	for _, d := range source {
		if i, ok := index[depKey(d)]; ok {
			target[i] = d
			continue
		}
		index[depKey(d)] = len(target)
		target = append(target, d)
	}
	return target
}

func mergeRepos(target, source []mavenRepositoryXML) []mavenRepositoryXML {
	if len(source) == 0 {
		return target
	}
	index := make(map[string]int, len(target))
	for i, r := range target {
		index[strings.TrimSpace(r.ID)] = i
	}
	for _, r := range source {
		if i, ok := index[strings.TrimSpace(r.ID)]; ok {
			target[i] = r
			continue
		}
		index[strings.TrimSpace(r.ID)] = len(target)
		target = append(target, r)
	}
	return target
}
