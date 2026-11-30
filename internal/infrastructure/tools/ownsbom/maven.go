package ownsbom

import (
	"context"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Maven is the owned Java parser. Its floor reads a pom.xml's DIRECT <dependencies>, including those of the
// project's active profiles, into maven components (pkg:maven/<group>/<artifact>@<version>, Name
// <group>:<artifact>). On that floor only a LITERAL <version>, a hard pin [x], or a range resolved against
// repository metadata yields a version; a ${property} or a version inherited from a parent or a BOM is
// resolved by the full-tree path in maven_local.go, so those deps are SKIPPED here rather than emitted with an
// unresolved version. <scope>test</scope> maps to background test scope. Uses stdlib encoding/xml, and
// because the schema only binds <project><dependencies>, the <dependencyManagement> BOM (version
// constraints, not real deps) is naturally excluded. No third-party library, vendor-neutral.
type Maven struct {
	// Fetcher resolves a POM the local Maven repository does not hold. Nil means local-only resolution, which
	// is what an --offline scan uses; a CI runner has no local repository at all, so this is what closes the
	// difference between the full tree and the handful of literal versions a pom.xml states outright. When it
	// also implements MavenMetadataFetcher, version ranges resolve against repository metadata.
	Fetcher POMFetcher
	// Build is the operator's Maven build configuration (-P profiles and -D properties). The project's own
	// .mvn/maven.config is merged in per manifest.
	Build MavenBuildConfig
}

// Ecosystem identifies this parser's package ecosystem.
func (Maven) Ecosystem() string { return "maven" }

// Markers are the manifest basenames Maven claims.
func (Maven) Markers() []string { return []string{"pom.xml"} }

// Parse extracts a pom.xml's dependencies as maven components.
//
// It first tries the full tree from the LOCAL MAVEN REPOSITORY (see maven_local.go): the parent chain,
// imported BOMs, properties, profiles and the transitive walk resolved by reading .pom files already on disk,
// with no toolchain and no network. That is what a real Java service needs, because a Spring Boot pom.xml
// declares starters with no version and names none of the transitive tree.
//
// When there is no local repository, or it resolves no more than the direct-literal parse does, the literal
// parse below stands. It is the floor, never replaced by something smaller. Each path collects its own notes;
// a returned tree reports its own, and a returned floor reports both, since the tree's unresolved ranges are
// still unresolved.
func (m Maven) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	fetcher := fetcherFor(ctx, m.Fetcher)
	sel := newProfileSelection(projectBuildConfig(m.Build, in.Dir, in.Root))
	literalNotes := &producerNotes{}
	literal, err := literalMavenComponents(ctx, in, sel, fetcher, literalNotes)
	if err != nil {
		return nil, nil, err
	}
	treeNotes := &producerNotes{}
	res := mavenResolution{fetcher: fetcher, profiles: sel, notes: treeNotes}
	if comps, edges, ok := resolveMavenFromLocalRepository(ctx, in, len(literal), res); ok {
		producerNotesFrom(ctx).add(treeNotes.lines()...)
		return comps, edges, nil
	}
	// The floor stands, but whatever the tree walk could not resolve is still unresolved in the build: a
	// managed or transitive range the floor never sees must not disappear from the report with the tree.
	producerNotesFrom(ctx).add(literalNotes.lines()...)
	producerNotesFrom(ctx).add(treeNotes.lines()...)
	return literal, nil, nil
}

// literalMavenComponents is the floor: the project's own direct dependencies, plus those its active and
// possibly-active profiles declare, with a version the POM states outright or a range that resolves.
func literalMavenComponents(ctx context.Context, in ParseInput, sel profileSelection, fetcher POMFetcher, notes *producerNotes) ([]sbom.Component, error) {
	var raw mavenPOMXML
	if err := xml.Unmarshal(in.Content, &raw); err != nil {
		// The full model failed to decode where the dependency list alone may not, so keep the old floor.
		return minimalMavenComponents(in)
	}
	pc := profileContext{sel: sel, lineage: true, projectDir: in.Dir, scanRoot: in.Root}
	verdicts := evaluateProfiles(raw.Profiles.Profile, pc)
	applied, possible := injectProfiles(&raw, verdicts)
	self := mavenCoord{group: strings.TrimSpace(raw.GroupID), artifact: strings.TrimSpace(raw.ArtifactID), version: strings.TrimSpace(raw.Version)}
	notes.add(profileNotes(pomLabel(&raw, self), verdicts, true)...)

	ranges := newRangeResolver(ctx, fetcher, projectRepositories(applied), notes)
	baseScope := sbom.ClassifyScope(in.Path, "")
	set := newComponentSet()
	add := func(d mavenDepXML) {
		group := strings.TrimSpace(d.GroupID)
		artifact := strings.TrimSpace(d.ArtifactID)
		version := strings.TrimSpace(d.Version)
		if group == "" || artifact == "" {
			return
		}
		if isMavenVersionRange(version) {
			resolved, ok := ranges.resolve(group, artifact, version)
			if !ok {
				return
			}
			version = resolved
		}
		// Skip a dep with no resolvable version: a ${property} ref, or a version inherited from a parent /
		// dependencyManagement BOM (omitted <version>). IsResolvedVersion rejects ${…} (non-digit start).
		if !sbom.IsResolvedVersion(version) {
			return
		}
		scope := baseScope
		if strings.EqualFold(strings.TrimSpace(d.Scope), "test") {
			scope = sbom.ScopeTest
		}
		set.add(sbom.Component{
			Name:     group + ":" + artifact,
			Version:  version,
			PURL:     "pkg:maven/" + group + "/" + artifact + "@" + version,
			Location: in.Path,
			Scope:    scope,
		})
	}
	for _, d := range applied.Dependencies.Dependency {
		add(d)
	}
	for _, v := range possible {
		for _, d := range v.profile.Dependencies.Dependency {
			add(d)
		}
	}
	return set.components(), nil
}

// minimalMavenComponents is the original direct-literal read, kept for a POM whose full model does not decode.
func minimalMavenComponents(in ParseInput) ([]sbom.Component, error) {
	var pom struct {
		Dependencies struct {
			Dependency []struct {
				GroupID    string `xml:"groupId"`
				ArtifactID string `xml:"artifactId"`
				Version    string `xml:"version"`
				Scope      string `xml:"scope"`
			} `xml:"dependency"`
		} `xml:"dependencies"`
	}
	if err := xml.Unmarshal(in.Content, &pom); err != nil {
		return nil, fmt.Errorf("parse pom.xml: %w", err)
	}
	baseScope := sbom.ClassifyScope(in.Path, "")
	set := newComponentSet()
	for _, d := range pom.Dependencies.Dependency {
		group := strings.TrimSpace(d.GroupID)
		artifact := strings.TrimSpace(d.ArtifactID)
		version := strings.TrimSpace(d.Version)
		if group == "" || artifact == "" || !sbom.IsResolvedVersion(version) {
			continue
		}
		scope := baseScope
		if strings.EqualFold(strings.TrimSpace(d.Scope), "test") {
			scope = sbom.ScopeTest
		}
		set.add(sbom.Component{
			Name:     group + ":" + artifact,
			Version:  version,
			PURL:     "pkg:maven/" + group + "/" + artifact + "@" + version,
			Location: in.Path,
			Scope:    scope,
		})
	}
	return set.components(), nil
}
