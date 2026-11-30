package ownsbom

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// A pom.xml on its own names almost nothing useful. A Spring Boot or JHipster project declares starters with
// no <version> at all, because the parent BOM manages every one, and the transitive tree where most CVEs live
// (spring-core, snakeyaml, tomcat-embed-core, jackson-databind) appears in no pom.xml in the repository. So a
// direct-literal parse of a real Java service reports zero components while the project actually depends on
// several hundred artifacts. Measured on ten live JHipster services, Trivy resolved 1768 vulnerabilities and
// this engine reported 174, all of them from the npm side of the same repositories.
//
// This file closes that by resolving the tree from the LOCAL MAVEN REPOSITORY (~/.m2/repository): the parent
// chain, imported BOMs, property interpolation and the transitive walk are all done by reading .pom files
// that are already on disk. It executes nothing, reaches no network, and needs no toolchain, which is what
// separates it from the opt-in mavenresolve adapter that shells out to `mvn`. On any machine that has built
// the project once (a developer's, a CI runner with a cached ~/.m2) the full tree is available for free.
//
// Profiles are evaluated as Maven evaluates them (maven_profiles.go), version ranges are resolved against
// repository metadata (maven_range.go), and mirrors from the operator's settings.xml decide where a fetch
// goes (maven_settings.go). Classifiers are not modelled: the artifact path is taken as the standard layout.
//
// A dependency whose version stays unresolved after the parent chain and the managed set is SKIPPED, never
// emitted unversioned: an unversioned row is coverage the scan does not have. A skipped version RANGE is
// stated in the scan's warnings, because a range is a version the build has and the scan could not read.

const (
	maxPomBytes        = 2 << 20 // one .pom is small; cap the read defensively
	maxPomParentDepth  = 16      // bound the <parent> walk
	maxPomReads        = 20000   // bound total .pom reads for one project
	maxTreeNodes       = 20000   // bound the emitted component count
	maxTreeDepth       = 32      // bound the transitive walk
	maxPropertyPasses  = 8       // bound ${a} -> ${b} -> literal chains
	maxImportBOMsPerPO = 64      // bound <scope>import</scope> fan-out per POM
)

// mavenCoord is a resolved groupId:artifactId:version.
type mavenCoord struct{ group, artifact, version string }

func (c mavenCoord) ga() string { return c.group + ":" + c.artifact }

// mavenProps carries a POM's <properties> block, whose child element names are arbitrary.
type mavenProps map[string]string

// UnmarshalXML reads every child element of <properties> as a name/value pair.
func (p *mavenProps) UnmarshalXML(d *xml.Decoder, _ xml.StartElement) error {
	if *p == nil {
		*p = mavenProps{}
	}
	for {
		tok, err := d.Token()
		if err != nil {
			return err // including io.EOF, which ends the element in practice
		}
		switch t := tok.(type) {
		case xml.StartElement:
			var value string
			if err := d.DecodeElement(&value, &t); err != nil {
				return err
			}
			(*p)[t.Name.Local] = strings.TrimSpace(value)
		case xml.EndElement:
			return nil
		}
	}
}

type mavenDepXML struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
	Classifier string `xml:"classifier"`
	Optional   string `xml:"optional"`
	Exclusions struct {
		Exclusion []struct {
			GroupID    string `xml:"groupId"`
			ArtifactID string `xml:"artifactId"`
		} `xml:"exclusion"`
	} `xml:"exclusions"`
}

type mavenPOMXML struct {
	Parent struct {
		GroupID      string  `xml:"groupId"`
		ArtifactID   string  `xml:"artifactId"`
		Version      string  `xml:"version"`
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	GroupID    string     `xml:"groupId"`
	ArtifactID string     `xml:"artifactId"`
	Version    string     `xml:"version"`
	Properties mavenProps `xml:"properties"`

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
	Profiles struct {
		Profile []mavenProfileXML `xml:"profile"`
	} `xml:"profiles"`

	// possible holds the possibly-active profiles once injectProfiles has run; profiles are then empty, so a
	// second pass over the same model is a no-op.
	possible []profileVerdict
	injected bool
}

type mavenRepositoryXML struct {
	ID  string `xml:"id"`
	URL string `xml:"url"`
}

// managedDep is one <dependencyManagement> entry together with the properties of the POM that DECLARED it.
//
// Carrying the declaring POM's properties is what makes a managed version correct. A BOM pins its own modules
// with <version>${project.version}</version>, and its entries are inherited by every project that imports it.
// Interpolating such an entry with the INHERITING project's properties substituted that project's own version
// instead: on a live service it reported feign-reactor-cloud at the scanned project's 0.0.1-SNAPSHOT rather
// than 3.2.5. Worse, when the interpolation produced no resolvable version the managed entry was discarded and
// a transitive declaration won, so a Spring Boot project resolved jackson 2.12.3 where its own BOM pins
// 2.13.3 -- an inventory that names versions the build never uses.
type managedDep struct {
	dep   mavenDepXML
	props map[string]string
}

// effectivePOM is one POM after its parent chain and imported BOMs have been merged in.
type effectivePOM struct {
	coord   mavenCoord
	props   map[string]string
	managed map[string]managedDep // "group:artifact" -> the managed entry and its declaring properties
	deps    []mavenDepXML         // own plus inherited <dependencies>, in declaration order
	// possibleProfiles are the possibly-active profiles of this POM and its ancestors, kept raw so each
	// descendant resolves them against its own effective model, as Maven interpolates after inheritance.
	possibleProfiles []possibleProfile
	// possible are those profiles' dependencies, resolved against this POM's effective model.
	possible []conditionalDeps
}

// possibleProfile is one possibly-active profile and the POM that declared it.
type possibleProfile struct {
	label   string
	reason  string
	profile *mavenProfileXML
}

// pomCacheKey separates a POM read as part of the scanned project's lineage from the same POM read as a
// dependency's: explicit profile activation applies to the first only.
type pomCacheKey struct {
	coord   mavenCoord
	lineage bool
}

// mavenLocalRepo reads effective POMs out of a local Maven repository. It memoises by coordinate, because a
// Spring Boot tree reaches the same parent POM from hundreds of nodes.
type mavenLocalRepo struct {
	root  string
	cache map[pomCacheKey]*effectivePOM
	reads int
	// fetcher resolves a POM the local repository does not have. It is nil for a local-only resolution, which
	// is what an --offline scan and every unit test use.
	fetcher POMFetcher
	// repositories are the SCANNED PROJECT's declared repositories, used in order before Maven Central. A
	// repository declared by a third-party dependency is deliberately not used.
	repositories []MavenRepository
	ctx          context.Context
	fetches      int

	// profiles is the scan's build configuration and the directories a <file> activation is evaluated in.
	profiles   profileSelection
	projectDir string
	scanRoot   string
	// ranges resolves version ranges against repository metadata; notes collects what did not resolve.
	ranges *rangeResolver
	notes  *producerNotes
}

// localMavenRepoRoot locates the local repository without running anything. The MAVEN_REPO_LOCAL override
// comes first, then the <localRepository> of the operator's settings.xml (SYNAPSE_MAVEN_SETTINGS, else
// ~/.m2/settings.xml), then Maven's default. It returns
// "" when no directory exists, and the caller then falls back to the direct-literal parse.
func localMavenRepoRoot() string {
	if dir := strings.TrimSpace(os.Getenv("MAVEN_REPO_LOCAL")); dir != "" {
		if isDir(dir) {
			return dir
		}
		return ""
	}
	if path, _ := mavenSettingsPath(); path != "" {
		if dir := settingsLocalRepository(path); dir != "" && isDir(dir) {
			return dir
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	if dir := filepath.Join(home, ".m2", "repository"); isDir(dir) {
		return dir
	}
	return ""
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// settingsLocalRepository reads <localRepository> from a settings.xml. Anything unreadable yields "" so the
// caller falls through to the default location; a settings file is never required.
func settingsLocalRepository(path string) string {
	data, err := readBounded(path, maxPomBytes)
	if err != nil {
		return ""
	}
	var settings struct {
		LocalRepository string `xml:"localRepository"`
	}
	if err := xml.Unmarshal(data, &settings); err != nil {
		return ""
	}
	dir := strings.TrimSpace(settings.LocalRepository)
	if dir == "" {
		return ""
	}
	// settings.xml may interpolate ${user.home}; that is the only property worth honouring here.
	if home, err := os.UserHomeDir(); err == nil {
		dir = strings.ReplaceAll(dir, "${user.home}", home)
	}
	if strings.Contains(dir, "${") {
		return "" // an unresolved property would build a wrong path
	}
	return dir
}

func readBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	return os.ReadFile(path)
}

// pomPath builds the standard-layout path of a coordinate's .pom inside the local repository.
func (r *mavenLocalRepo) pomPath(c mavenCoord) string {
	parts := append(strings.Split(c.group, "."), c.artifact, c.version, c.artifact+"-"+c.version+".pom")
	return filepath.Join(append([]string{r.root}, parts...)...)
}

// effective returns the coordinate's effective POM, reading it and its ancestry from the local repository.
// A missing or unparsable .pom yields nil, which costs that subtree and never fails the scan.
func (r *mavenLocalRepo) effective(c mavenCoord, depth int, lineage bool) *effectivePOM {
	if depth > maxPomParentDepth || !validMavenCoordinate(c.group, c.artifact, c.version) {
		return nil // also keeps a crafted coordinate from building a path outside the local repository
	}
	key := pomCacheKey{coord: c, lineage: lineage}
	if cached, ok := r.cache[key]; ok {
		return cached // may be nil: a known-missing POM is not retried
	}
	r.cache[key] = nil // break a cyclic parent chain before recursing
	if r.reads >= maxPomReads {
		return nil
	}
	r.reads++
	var data []byte
	err := os.ErrNotExist
	if r.root != "" {
		// With no local repository the standard-layout path would be relative to the working directory.
		data, err = readBounded(r.pomPath(c), maxPomBytes)
	}
	if err != nil {
		// Nothing on disk. On a machine that has never run Maven, which is what a CI runner is, that is every
		// POM, so fetching is the difference between the full tree and almost nothing.
		fetched, ok := r.fetch(c)
		if !ok {
			return nil
		}
		data = fetched
	}
	var raw mavenPOMXML
	if err := xml.Unmarshal(data, &raw); err != nil {
		return nil
	}
	eff := r.build(&raw, c, depth, "", lineage)
	r.cache[key] = eff
	return eff
}

// fetch retrieves a POM the local repository does not hold. It is bounded by the fetcher's own request budget
// and returns false for anything it could not get, which costs that subtree and never the scan.
func (r *mavenLocalRepo) fetch(c mavenCoord) ([]byte, bool) {
	if r.fetcher == nil {
		return nil, false
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false
	}
	data, ok := r.fetcher.FetchPOM(ctx, c.group, c.artifact, c.version, r.repositories)
	if ok {
		r.fetches++
	}
	return data, ok
}

// build merges a parsed POM with its parent chain and its imported BOMs. dir is the on-disk directory of a
// PROJECT pom.xml, used to follow a <relativePath> parent that is not installed in the local repository yet;
// it is empty for a POM that came out of the repository. lineage is true for the scanned project and its
// parents, the POMs explicit profile activation applies to.
func (r *mavenLocalRepo) build(raw *mavenPOMXML, self mavenCoord, depth int, dir string, lineage bool) *effectivePOM {
	// Profiles are injected into the raw model before inheritance, which is the order Maven's model builder
	// uses: an active profile of a parent shapes what the child inherits.
	raw = r.applyProfiles(raw, self, lineage)
	parentCoord := mavenCoord{
		group:    strings.TrimSpace(raw.Parent.GroupID),
		artifact: strings.TrimSpace(raw.Parent.ArtifactID),
		version:  strings.TrimSpace(raw.Parent.Version),
	}
	// Maven 3.2.2 and later accept a range as the parent version. Resolve it like any other range; an
	// unresolved one is stated, and the parent is then unknown rather than looked up under a bracketed path.
	parentCoord.version = r.resolveCoordinateVersion(parentCoord)
	var parent *effectivePOM
	if parentCoord.artifact != "" {
		if dir != "" {
			if p := r.parentFromRelativePath(dir, raw, parentCoord, depth); p != nil {
				parent = p
			}
		}
		if parent == nil {
			parent = r.effective(parentCoord, depth+1, lineage)
		}
	}

	// A POM may omit its own groupId/version and inherit both from the parent.
	coord := self
	if coord.group == "" {
		coord.group = firstNonEmpty(strings.TrimSpace(raw.GroupID), parentCoord.group)
	}
	if coord.artifact == "" {
		coord.artifact = strings.TrimSpace(raw.ArtifactID)
	}
	if coord.version == "" {
		coord.version = firstNonEmpty(strings.TrimSpace(raw.Version), parentCoord.version)
	}

	props := map[string]string{}
	if parent != nil {
		for k, v := range parent.props {
			props[k] = v
		}
	}
	for k, v := range raw.Properties {
		props[k] = v
	}
	// The project coordinates are addressable as properties and are what ${project.version} means.
	props["project.groupId"] = coord.group
	props["project.artifactId"] = coord.artifact
	props["project.version"] = coord.version
	props["pom.groupId"] = coord.group
	props["pom.artifactId"] = coord.artifact
	props["pom.version"] = coord.version
	props["version"] = coord.version
	// ${project.parent.version} is how a multi-module release pins its own siblings, and it is not the same
	// as ${project.version} when a module carries its own version. swagger-core declares swagger-models and
	// swagger-annotations this way, so without these two artifacts went unresolved on 8 of 10 live services.
	if parentCoord.artifact != "" {
		parentVersion := interpolate(parentCoord.version, props)
		parentGroup := firstNonEmpty(parentCoord.group, coord.group)
		props["project.parent.groupId"] = parentGroup
		props["project.parent.artifactId"] = parentCoord.artifact
		props["project.parent.version"] = parentVersion
		props["pom.parent.groupId"] = parentGroup
		props["pom.parent.artifactId"] = parentCoord.artifact
		props["pom.parent.version"] = parentVersion
	}

	// dependencyManagement precedence, in the order Maven's model builder applies it and the order that
	// decides a real Spring Cloud project's versions:
	//
	//   1. an entry the POM declares itself wins over everything;
	//   2. an entry INHERITED FROM THE PARENT wins over an imported BOM, because the parent's management is
	//      merged into the model before imports are resolved and an import only fills what is unmanaged;
	//   3. among the imports the FIRST declaration wins.
	//
	// Getting (2) backwards resolved spring-retry to 1.3.1 on a JHipster service: jhipster-dependencies takes
	// Spring Boot 2.7.3 from its parent, which pins 1.3.3, while the spring-cloud BOM it imports carries an
	// older Boot that pins 1.3.1. Letting the import win named a version the build never uses.
	managed := map[string]managedDep{}
	imports := 0
	for _, d := range raw.DependencyManagement.Dependencies.Dependency {
		if !isBOMImport(d) {
			continue
		}
		if imports >= maxImportBOMsPerPO {
			break
		}
		imports++
		bomCoord := mavenCoord{
			group:    interpolate(strings.TrimSpace(d.GroupID), props),
			artifact: interpolate(strings.TrimSpace(d.ArtifactID), props),
			version:  interpolate(strings.TrimSpace(d.Version), props),
		}
		bomCoord.version = r.resolveCoordinateVersion(bomCoord)
		bom := r.effective(bomCoord, depth+1, false)
		if bom == nil {
			continue
		}
		for k, v := range bom.managed {
			if _, earlier := managed[k]; earlier {
				continue // an earlier import in this POM already decided this artifact
			}
			managed[k] = v
		}
	}
	if parent != nil {
		for k, v := range parent.managed {
			managed[k] = v // an inherited entry overrides an imported one
		}
	}
	for _, d := range raw.DependencyManagement.Dependencies.Dependency {
		if isBOMImport(d) {
			continue
		}
		group := interpolate(strings.TrimSpace(d.GroupID), props)
		artifact := interpolate(strings.TrimSpace(d.ArtifactID), props)
		if group == "" || artifact == "" {
			continue
		}
		managed[group+":"+artifact] = managedDep{dep: d, props: props}
	}

	// <dependencies> are inherited: the parent's come first, and a child entry with the same management key
	// replaces the parent's in place, which is how Maven's inheritance assembler merges them.
	var deps []mavenDepXML
	if parent != nil {
		deps = append(deps, parent.deps...)
	}
	deps = mergeDeps(deps, raw.Dependencies.Dependency)

	var profiles []possibleProfile
	if parent != nil {
		profiles = append(profiles, parent.possibleProfiles...)
	}
	for _, v := range raw.possible {
		profiles = append(profiles, possibleProfile{label: pomLabel(raw, coord) + " profile " + profileName(v.profile), reason: v.reason, profile: v.profile})
	}
	eff := &effectivePOM{coord: coord, props: props, managed: managed, deps: deps, possibleProfiles: profiles}
	eff.possible = r.possibleProfileDeps(eff, depth)
	return eff
}

// resolveCoordinateVersion resolves a range in a parent or import coordinate. It returns the version
// unchanged when it is not a range, and "" when the range does not resolve.
func (r *mavenLocalRepo) resolveCoordinateVersion(c mavenCoord) string {
	if !isMavenVersionRange(c.version) {
		return c.version
	}
	if r.ranges == nil || c.group == "" || c.artifact == "" {
		return ""
	}
	if v, ok := r.ranges.resolve(c.group, c.artifact, c.version); ok {
		return v
	}
	return ""
}

// applyProfiles evaluates and injects a raw POM's profiles once, recording what the scan should be told.
func (r *mavenLocalRepo) applyProfiles(raw *mavenPOMXML, self mavenCoord, lineage bool) *mavenPOMXML {
	if raw.injected {
		return raw
	}
	pc := profileContext{sel: r.profiles, lineage: lineage, scanRoot: r.scanRoot}
	if lineage {
		pc.projectDir = r.projectDir
	}
	verdicts := evaluateProfiles(raw.Profiles.Profile, pc)
	out, possible := injectProfiles(raw, verdicts)
	out.possible = possible
	out.injected = true
	r.notes.add(profileNotes(pomLabel(raw, self), verdicts, lineage)...)
	return out
}

// possibleProfileDeps builds the dependencies of the possibly-active profiles a POM has or inherits. Each
// sees this POM's effective properties and managed versions overlaid by the profile's, which is what the
// profile's declarations would resolve against if it were active; the overlay is never applied to the POM's
// other dependencies. A BOM the profile imports fills only what the overlay does not already manage, as an
// import does in Maven.
func (r *mavenLocalRepo) possibleProfileDeps(eff *effectivePOM, depth int) []conditionalDeps {
	var out []conditionalDeps
	for _, pp := range eff.possibleProfiles {
		p := pp.profile
		if len(p.Dependencies.Dependency) == 0 {
			continue
		}
		overlayProps := make(map[string]string, len(eff.props)+len(p.Properties))
		for k, val := range eff.props {
			overlayProps[k] = val
		}
		for k, val := range p.Properties {
			overlayProps[k] = val
		}
		overlayManaged := make(map[string]managedDep, len(eff.managed))
		for k, val := range eff.managed {
			overlayManaged[k] = val
		}
		var imports []mavenDepXML
		for _, d := range p.DependencyManagement.Dependencies.Dependency {
			if isBOMImport(d) {
				imports = append(imports, d)
				continue
			}
			group := interpolate(strings.TrimSpace(d.GroupID), overlayProps)
			artifact := interpolate(strings.TrimSpace(d.ArtifactID), overlayProps)
			if group != "" && artifact != "" {
				overlayManaged[group+":"+artifact] = managedDep{dep: d, props: overlayProps}
			}
		}
		for i, d := range imports {
			if i >= maxImportBOMsPerPO {
				break
			}
			c := mavenCoord{
				group:    interpolate(strings.TrimSpace(d.GroupID), overlayProps),
				artifact: interpolate(strings.TrimSpace(d.ArtifactID), overlayProps),
				version:  interpolate(strings.TrimSpace(d.Version), overlayProps),
			}
			c.version = r.resolveCoordinateVersion(c)
			bom := r.effective(c, depth+1, false)
			if bom == nil {
				continue
			}
			for k, v := range bom.managed {
				if _, managed := overlayManaged[k]; !managed {
					overlayManaged[k] = v
				}
			}
		}
		out = append(out, conditionalDeps{
			label:  pp.label,
			reason: pp.reason,
			deps:   p.Dependencies.Dependency,
			owner:  &effectivePOM{coord: eff.coord, props: overlayProps, managed: overlayManaged},
		})
	}
	return out
}

// pomLabel names a POM in a note by its coordinate.
func pomLabel(raw *mavenPOMXML, self mavenCoord) string {
	group := firstNonEmpty(self.group, strings.TrimSpace(raw.GroupID), strings.TrimSpace(raw.Parent.GroupID))
	artifact := firstNonEmpty(self.artifact, strings.TrimSpace(raw.ArtifactID))
	version := firstNonEmpty(self.version, strings.TrimSpace(raw.Version), strings.TrimSpace(raw.Parent.Version))
	label := group + ":" + artifact
	if version != "" && !strings.Contains(version, "${") {
		label += ":" + version
	}
	return label
}

func profileName(p *mavenProfileXML) string {
	if id := strings.TrimSpace(p.ID); id != "" {
		return id
	}
	return "(unnamed)"
}

// profileNotes states what profile evaluation decided that changes the inventory. A possibly-active profile
// is always stated, since its dependencies are reported on a condition. An inactive profile is stated only for
// the scanned project's lineage and only when it declares dependencies, which is the case an operator can act
// on by naming the profile the build activates.
func profileNotes(label string, verdicts []profileVerdict, lineage bool) []string {
	var out []string
	for _, v := range verdicts {
		p := v.profile
		deps := len(p.Dependencies.Dependency)
		overrides := len(p.Properties) > 0 || len(p.DependencyManagement.Dependencies.Dependency) > 0
		name := profileName(p)
		switch v.state {
		case profilePossible:
			if deps == 0 && !overrides {
				continue
			}
			text := "maven: " + label + " profile " + name + " may be active (" + v.reason + ")"
			if deps > 0 {
				text += "; its " + plural(deps, "dependency", "dependencies") + " are reported as possibly active"
			}
			if overrides {
				text += "; its property and dependencyManagement overrides are not applied to the other dependencies"
			}
			out = append(out, text)
		case profileInactive:
			if !lineage || deps == 0 || v.reason == "" {
				continue
			}
			text := "maven: " + label + " profile " + name + " is inactive (" + v.reason + "); its " +
				plural(deps, "dependency", "dependencies") + " are not in the inventory"
			if p.ID != "" && v.reason != reasonDeactivated {
				text += "; set SYNAPSE_MAVEN_PROFILES=" + strings.TrimSpace(p.ID) + " if the build activates it"
			}
			out = append(out, text)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// parentFromRelativePath follows a <relativePath> parent on disk. A multi-module project's parent is often
// not installed in the local repository, and without this every module in the reactor resolves nothing.
func (r *mavenLocalRepo) parentFromRelativePath(dir string, raw *mavenPOMXML, parentCoord mavenCoord, depth int) *effectivePOM {
	rel := "../pom.xml" // Maven's default when <relativePath> is absent
	if raw.Parent.RelativePath != nil {
		rel = strings.TrimSpace(*raw.Parent.RelativePath)
		if rel == "" {
			return nil // an EMPTY relativePath explicitly means "resolve from the repository"
		}
	}
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		path = filepath.Join(path, "pom.xml")
	}
	if r.reads >= maxPomReads {
		return nil
	}
	r.reads++
	data, err := readBounded(path, maxPomBytes)
	if err != nil {
		return nil
	}
	var parentRaw mavenPOMXML
	if err := xml.Unmarshal(data, &parentRaw); err != nil {
		return nil
	}
	if depth+1 > maxPomParentDepth {
		return nil
	}
	return r.build(&parentRaw, parentCoord, depth+1, filepath.Dir(path), true)
}

func isBOMImport(d mavenDepXML) bool {
	return strings.EqualFold(strings.TrimSpace(d.Scope), "import") &&
		strings.EqualFold(strings.TrimSpace(d.Type), "pom")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// interpolate expands ${property} references using the POM's effective property set. A reference that does
// not resolve is left as it is, so the caller's IsResolvedVersion check rejects it rather than guessing.
func interpolate(value string, props map[string]string) string {
	for pass := 0; pass < maxPropertyPasses && strings.Contains(value, "${"); pass++ {
		changed := false
		var b strings.Builder
		for i := 0; i < len(value); {
			if strings.HasPrefix(value[i:], "${") {
				if end := strings.Index(value[i:], "}"); end > 0 {
					name := value[i+2 : i+end]
					if replacement, ok := props[name]; ok && !strings.Contains(replacement, "${"+name+"}") {
						b.WriteString(replacement)
						i += end + 1
						changed = true
						continue
					}
				}
			}
			b.WriteByte(value[i])
			i++
		}
		value = b.String()
		if !changed {
			break
		}
	}
	return value
}

// mavenTreeNode is one dependency on the resolution queue.
type mavenTreeNode struct {
	coord      mavenCoord
	scope      string
	depth      int
	exclusions map[string]struct{} // "group:artifact", inherited down the branch
	parent     string              // the PURL of the node that required this one, empty at the root
	// declared is the version range the requiring POM stated when coord.version was resolved from one.
	declared string
	// conditional names the possibly-active profile this node, or an ancestor of it, came from.
	conditional       string
	conditionalReason string
}

// resolveMavenTree walks the project's dependency tree breadth-first out of the local repository and returns
// the components and edges. Breadth-first is what implements Maven's NEAREST-WINS rule: the first version
// reached for a group:artifact is the one closest to the root, so later sightings are ignored.
//
// Scope follows Maven's transitivity table: a test or provided dependency is not transitive, and an optional
// dependency is not transitive either, so neither contributes its own subtree. The ROOT project's managed
// versions take precedence over a transitive declaration, which is Maven's behaviour and the reason a Spring
// Boot BOM pins the whole tree.
//
// A version range is resolved where it is declared, against repository metadata, and the edge into the
// component carries the declared range in RequestedRanges. A range that cannot be resolved skips the
// component and is stated as a note.
//
// The walk has two passes. The first resolves the tree the build has whatever its machine: no possibly-active
// profile takes part, so a conditional declaration can never take nearest-wins from a determined one. The
// second walks the possibly-active profiles' dependencies on their own. A conditional artifact the first pass
// never reached is added; one it reached at another version is added beside it when the conditional sighting
// is at least as near the root, since it could then win in a build where the profile is active.
func resolveMavenTree(repo *mavenLocalRepo, root *effectivePOM, location string, baseScope string) ([]sbom.Component, []sbom.Dependency) {
	set := newComponentSet()
	seen := map[string]bool{}        // "group:artifact" -> already resolved (nearest wins)
	purlOf := map[string]string{}    // "group:artifact" -> emitted PURL, for edge resolution
	versionOf := map[string]string{} // "group:artifact" -> the version nearest-wins selected
	depthOf := map[string]int{}      // "group:artifact" -> the depth it was selected at
	edgeSeen := map[string]bool{}
	var edges []sbom.Dependency
	rootRef := mavenRootRef(root.coord)

	queue := make([]mavenTreeNode, 0, len(root.deps))
	var deferred []mavenTreeNode // possibly-active dependencies, walked after the determined tree
	enqueue := func(target *[]mavenTreeNode, owner *effectivePOM, deps []mavenDepXML, depth int, inherited map[string]struct{}, parentPURL, parentScope string, transitive bool, cond, condReason string) {
		for _, d := range deps {
			group := interpolate(strings.TrimSpace(d.GroupID), owner.props)
			artifact := interpolate(strings.TrimSpace(d.ArtifactID), owner.props)
			if group == "" || artifact == "" {
				continue
			}
			key := group + ":" + artifact
			if _, excluded := inherited[key]; excluded {
				continue
			}
			if _, wildcard := inherited["*:"+artifact]; wildcard {
				continue
			}
			if _, wildcard := inherited[group+":*"]; wildcard {
				continue
			}
			if transitive && strings.EqualFold(strings.TrimSpace(d.Optional), "true") {
				continue // an optional dependency is not inherited by a consumer
			}
			scope := strings.ToLower(strings.TrimSpace(d.Scope))
			// The ROOT project's managed set wins over a transitive declaration, and the owner's own managed
			// set supplies a version for a dependency that declares none. The first source that states a
			// version expression decides it: a managed range that cannot be resolved is unresolved, never
			// replaced by a declaration the build does not use.
			version, found := "", false
			if entry, ok := root.managed[key]; ok && transitive {
				version, found = versionExpression(entry.dep.Version, entry.props)
				if scope == "" {
					scope = strings.ToLower(strings.TrimSpace(entry.dep.Scope))
				}
			}
			if !found {
				version, found = versionExpression(d.Version, owner.props)
			}
			if !found {
				if entry, ok := owner.managed[key]; ok {
					version, found = versionExpression(entry.dep.Version, entry.props)
					if found && scope == "" {
						scope = strings.ToLower(strings.TrimSpace(entry.dep.Scope))
					}
				}
			}
			if !found {
				if cond != "" {
					repo.notes.add("maven: " + key + " from " + cond + " has no version the scan can resolve; it is not in the inventory")
				}
				continue // never emit an unversioned row: no advisory can match it
			}
			if transitive && !scopeIsTransitive(scope) {
				continue
			}
			declared := ""
			if isMavenVersionRange(version) {
				resolved, ok := repo.ranges.resolve(group, artifact, version)
				if !ok {
					continue // stated as a note by the resolver
				}
				declared, version = version, resolved
			}
			if transitive {
				scope = inheritedScope(parentScope, scope)
			}
			next := make(map[string]struct{}, len(inherited)+len(d.Exclusions.Exclusion))
			for k := range inherited {
				next[k] = struct{}{}
			}
			for _, e := range d.Exclusions.Exclusion {
				eg := interpolate(strings.TrimSpace(e.GroupID), owner.props)
				ea := interpolate(strings.TrimSpace(e.ArtifactID), owner.props)
				if eg != "" && ea != "" {
					next[eg+":"+ea] = struct{}{}
				}
			}
			*target = append(*target, mavenTreeNode{
				coord:             mavenCoord{group: group, artifact: artifact, version: version},
				scope:             scope,
				depth:             depth,
				exclusions:        next,
				parent:            parentPURL,
				declared:          declared,
				conditional:       cond,
				conditionalReason: condReason,
			})
		}
	}
	// enqueueOwner queues a POM's own dependencies and, into the deferred pass, those of its possibly-active
	// profiles. Under a conditional ancestor everything is conditional and deferred.
	enqueueOwner := func(owner *effectivePOM, depth int, inherited map[string]struct{}, parentPURL, parentScope string, transitive bool, cond, condReason string) {
		if cond == "" {
			enqueue(&queue, owner, owner.deps, depth, inherited, parentPURL, parentScope, transitive, "", "")
		} else {
			enqueue(&deferred, owner, owner.deps, depth, inherited, parentPURL, parentScope, transitive, cond, condReason)
		}
		for _, c := range owner.possible {
			label, reason := c.label, c.reason
			if cond != "" {
				label, reason = cond, condReason // an ancestor's condition already covers the whole subtree
			}
			enqueue(&deferred, c.owner, c.deps, depth, inherited, parentPURL, parentScope, transitive, label, reason)
		}
	}
	addComponent := func(node mavenTreeNode, purl, from string) {
		set.add(sbom.Component{
			Name:     node.coord.ga(),
			Version:  node.coord.version,
			PURL:     purl,
			Location: location,
			Scope:    mavenScope(node.scope, baseScope),
		})
		addMavenEdge(&edges, edgeSeen, from, purl, node.declared)
	}
	purlFor := func(c mavenCoord) string {
		return "pkg:maven/" + c.group + "/" + c.artifact + "@" + c.version
	}
	edgeSource := func(node mavenTreeNode) string {
		if node.parent == "" && node.declared != "" {
			return rootRef // a direct dependency's declared range needs an edge to ride on
		}
		return node.parent
	}
	walkChildren := func(node mavenTreeNode, purl string) {
		if node.depth >= maxTreeDepth {
			return
		}
		child := repo.effective(node.coord, 0, false)
		if child == nil {
			return // its .pom is not in the local repository: the subtree is unknown, not empty
		}
		enqueueOwner(child, node.depth+1, node.exclusions, purl, node.scope, true, node.conditional, node.conditionalReason)
	}

	enqueueOwner(root, 1, map[string]struct{}{}, "", "", false, "", "")
	for head := 0; head < len(queue); head++ {
		node := queue[head]
		if len(seen) >= maxTreeNodes {
			break
		}
		key := node.coord.ga()
		purl := purlFor(node.coord)
		if seen[key] {
			// Nearest already won, but the EDGE is still real: this node depends on the winning version.
			if winner, ok := purlOf[key]; ok && node.parent != "" && node.parent != winner {
				addMavenEdge(&edges, edgeSeen, node.parent, winner, "")
			}
			continue
		}
		seen[key] = true
		purlOf[key] = purl
		versionOf[key] = node.coord.version
		depthOf[key] = node.depth
		addComponent(node, purl, edgeSource(node))
		walkChildren(node, purl)
	}

	condPURL := map[string]string{} // "group:artifact" -> the conditional version nearest-wins selected
	alternate := map[string]bool{}  // PURLs added beside a determined version
	for head := 0; head < len(deferred); head++ {
		node := deferred[head]
		if len(seen)+len(condPURL) >= maxTreeNodes {
			break
		}
		key := node.coord.ga()
		purl := purlFor(node.coord)
		if seen[key] {
			if purl == purlOf[key] {
				if node.parent != "" && node.parent != purl {
					addMavenEdge(&edges, edgeSeen, node.parent, purl, node.declared)
				}
				continue
			}
			if node.depth > depthOf[key] || alternate[purl] {
				continue // the determined version is nearer, so it wins in every build
			}
			alternate[purl] = true
			repo.notes.add("maven: " + key + " resolves to " + versionOf[key] + ", or to " + node.coord.version +
				" when " + node.conditional + " is active (" + node.conditionalReason + "); both versions are reported")
			addComponent(node, purl, edgeSource(node))
			continue
		}
		if winner, ok := condPURL[key]; ok {
			if node.parent != "" && node.parent != winner {
				addMavenEdge(&edges, edgeSeen, node.parent, winner, "")
			}
			continue
		}
		condPURL[key] = purl
		addComponent(node, purl, edgeSource(node))
		walkChildren(node, purl)
	}
	return set.components(), edges
}

// versionExpression interpolates a declared version and reports whether it is one the walk can use: a
// resolved literal or range syntax. An expression left with an unresolved ${property} is not one.
func versionExpression(raw string, props map[string]string) (string, bool) {
	v := interpolate(strings.TrimSpace(raw), props)
	if sbom.IsResolvedVersion(v) || isMavenVersionRange(v) {
		return v, true
	}
	return "", false
}

// mavenRootRef is the scanned project's own identity, the source of an edge that carries a direct
// dependency's declared range. It is a graph node, never a component.
func mavenRootRef(c mavenCoord) string {
	if c.group == "" || c.artifact == "" {
		return ""
	}
	ref := "pkg:maven/" + c.group + "/" + c.artifact
	if sbom.IsResolvedVersion(c.version) {
		ref += "@" + c.version
	}
	return ref
}

func addMavenEdge(edges *[]sbom.Dependency, seen map[string]bool, from, to, declared string) {
	if from == "" || to == "" || from == to {
		return
	}
	key := from + "\x00" + to
	if seen[key] {
		return
	}
	seen[key] = true
	edge := sbom.Dependency{Ref: from, DependsOn: []string{to}}
	if declared != "" {
		edge.RequestedRanges = map[string]string{to: declared}
	}
	*edges = append(*edges, edge)
}

// inheritedScope applies Maven's scope table to a transitive dependency: the scope a consumer sees depends on
// the scope of the dependency that PULLED IT IN, not only on how the child declares itself. A compile-scope
// child of a TEST dependency is test scope in the consumer, and the same holds for provided and runtime.
//
// Losing this counted another project's test fixtures as production risk: on one live service 29 artifacts
// reached only through archunit, blockhound and docker-java test dependencies were scoped production, which
// inflates exactly the number an operator triages first.
func inheritedScope(parentScope, childScope string) string {
	switch parentScope {
	case "test":
		return "test"
	case "provided", "system":
		return "provided"
	case "runtime":
		return "runtime"
	}
	return childScope
}

// scopeIsTransitive reports whether a dependency in this scope is inherited by a consumer. Maven's table:
// compile and runtime are, test and provided are not, and system is a local path that names no artifact to
// resolve further.
func scopeIsTransitive(scope string) bool {
	switch scope {
	case "", "compile", "runtime":
		return true
	}
	return false
}

// mavenScope maps a Maven scope onto the SBOM scope the risk model uses. test and provided do not ship in
// the deployed artifact, so they are development scope; everything else follows the manifest's own scope.
func mavenScope(scope, base string) string {
	switch scope {
	case "test":
		return sbom.ScopeTest
	case "provided", "system":
		return sbom.ScopeDevelopment
	}
	return base
}

// projectRepositories returns the https repositories the SCANNED PROJECT declares, in declaration order, with
// the ids a settings.xml <mirrorOf> matches. They are tried before Maven Central, which is what lets an
// internal artifact be fetched from the repository that actually holds it rather than demanded of a public
// mirror that has never heard of it. A repository declared by a third-party dependency is deliberately not
// collected. Pass the model after profile injection so an active profile's <repositories> count.
func projectRepositories(raw *mavenPOMXML) []MavenRepository {
	out := make([]MavenRepository, 0, len(raw.Repositories.Repository))
	for _, entry := range raw.Repositories.Repository {
		url := strings.TrimSpace(entry.URL)
		if url == "" || strings.Contains(url, "${") {
			continue // an unresolved property would build a wrong host
		}
		out = append(out, MavenRepository{ID: strings.TrimSpace(entry.ID), URL: url})
	}
	return out
}

// mavenResolution is what one project resolution needs besides the manifest: the fetcher, the build
// configuration profiles are evaluated against, and the collector for what did not resolve.
type mavenResolution struct {
	fetcher  POMFetcher
	profiles profileSelection
	notes    *producerNotes
}

// resolveMavenFromLocalRepository builds the full tree for a project pom.xml. It returns ok=false when there
// is no local repository, when the POM does not parse, or when the tree came out no larger than the
// direct-literal parse, so the caller keeps its existing result rather than trading it for a smaller one.
func resolveMavenFromLocalRepository(ctx context.Context, in ParseInput, direct int, res mavenResolution) ([]sbom.Component, []sbom.Dependency, bool) {
	root := localMavenRepoRoot()
	// With no local repository AND no fetcher there is nothing to resolve from. With a fetcher there is: a CI
	// runner has no ~/.m2, and that is exactly the case this path exists for.
	if root == "" && res.fetcher == nil {
		return nil, nil, false
	}
	var raw mavenPOMXML
	if err := xml.Unmarshal(in.Content, &raw); err != nil {
		return nil, nil, false
	}
	repo := &mavenLocalRepo{
		root:       root,
		cache:      map[pomCacheKey]*effectivePOM{},
		fetcher:    res.fetcher,
		ctx:        ctx,
		profiles:   res.profiles,
		projectDir: in.Dir,
		scanRoot:   in.Root,
		notes:      res.notes,
	}
	self := mavenCoord{
		group:    strings.TrimSpace(raw.GroupID),
		artifact: strings.TrimSpace(raw.ArtifactID),
		version:  strings.TrimSpace(raw.Version),
	}
	// The project's own active profiles can declare repositories, so they are injected before the repository
	// list is fixed; build sees the injected model and does not inject twice.
	applied := repo.applyProfiles(&raw, self, true)
	repo.repositories = projectRepositories(applied)
	repo.ranges = newRangeResolver(ctx, res.fetcher, repo.repositories, res.notes)
	eff := repo.build(applied, self, 0, in.Dir, true)
	if eff == nil {
		return nil, nil, false
	}
	comps, edges := resolveMavenTree(repo, eff, in.Path, sbom.ClassifyScope(in.Path, ""))
	if len(comps) <= direct {
		return nil, nil, false
	}
	return comps, edges, true
}
