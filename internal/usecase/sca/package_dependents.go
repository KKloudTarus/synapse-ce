package sca

import (
	"context"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// importReachabilityEcosystems are the ecosystems whose verdict rests on first-party imports, and whose lock files say
// which packages depend on each other. NuGet reads its own restore graph.
var importReachabilityEcosystems = map[string]bool{"pypi": true, "npm": true, "cargo": true, "composer": true, "gem": true}

// SetPackageDependents configures the reader of lock files. Without one, no package gets a not-reachable verdict from
// the absence of an import, because another package can use it.
func (s *Service) SetPackageDependents(r ports.PackageDependents) { s.packageDependents = r }

// namedEcosystems are those whose packages can run because a command or a setting names them. A crate runs only when
// source uses it.
var namedEcosystems = map[string]bool{"pypi": true, "npm": true, "composer": true, "gem": true}

// SetPackageMentions configures the search for packages that the tree names outside its manifests. names returns the
// other names of a package, such as the one that source imports, and an empty one when nothing has to name it. Without
// a search, no package of these ecosystems gets a not-reachable verdict.
func (s *Service) SetPackageMentions(m ports.PackageMentions, names func(purlType, pkg string) []string) {
	s.packageMentions, s.packageNames = m, names
}

// recordsImportReachability reports whether a recorder is configured that reads UsedByPackages.
func (s *Service) recordsImportReachability() bool {
	return s.reachability != nil || s.jsCallgraphReachability != nil || s.pyReachability != nil || s.pySymbolReachability != nil || s.jsReachability != nil ||
		s.jsSymbolReachability != nil || len(s.srcReachability) > 0
}

// packageUse answers for one scan whether another package can use the package of a finding.
type packageUse map[shared.ID]bool

func (s *Service) packageUseIn(ctx context.Context, dir string, findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) packageUse {
	use := packageUse{}
	if doc == nil {
		return use
	}
	type identity struct{ name, version string }
	purls := map[identity][]string{}
	names := map[string]bool{}
	inGraph := map[string]bool{}
	for _, edge := range doc.Dependencies {
		if len(edge.DependsOn) > 0 {
			inGraph[edge.Ref] = true
		}
		for _, child := range edge.DependsOn {
			inGraph[child] = true
		}
	}
	graph := map[string]bool{}
	for _, c := range doc.Components {
		eco := importEcosystem(c.PURL)
		if !importReachabilityEcosystems[eco] {
			continue
		}
		if inGraph[c.DependencyID()] {
			graph[eco] = true
		}
		key := identity{strings.ToLower(c.Name), c.Version}
		purls[key] = append(purls[key], c.PURL)
		names[key.name] = true
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	needed := map[string]bool{}
	for _, v := range vulns {
		if v.PackagePURL != "" {
			needed[importEcosystem(v.PackagePURL)] = true
		} else {
			for _, purl := range purls[identity{strings.ToLower(v.Component), v.Version}] {
				needed[importEcosystem(purl)] = true
			}
		}
	}
	read := map[string]ports.DependentPackages{}
	remaining := int64(ports.MaxDependencyBytes)
	for _, ecosystem := range []string{"pypi", "npm", "cargo", "composer", "gem"} {
		if needed[ecosystem] && graph[ecosystem] {
			read[ecosystem] = s.readDependents(ctx, dir, ecosystem, doc, &remaining)
		}
	}
	firstParty := map[string]bool{}
	for _, c := range doc.Components {
		id := c.DependencyID()
		local, seen := firstParty[id]
		localCrate := importEcosystem(c.PURL) == "cargo" && read["cargo"].LocalCrates[[2]string{c.Name, c.Version}]
		firstParty[id] = (!seen || local) && (c.FirstParty || localCrate)
	}
	usedRefs := map[string]bool{}
	for _, edge := range doc.Dependencies {
		if !edge.ProjectRoot && !firstParty[edge.Ref] {
			for _, child := range edge.DependsOn {
				usedRefs[child] = true
			}
		}
	}
	sbomUsed := map[string]bool{}
	for _, c := range doc.Components {
		if usedRefs[c.DependencyID()] {
			sbomUsed[c.PURL] = true
		}
	}
	named := map[string][]string{}       // the names to look for, by package URL
	matching := map[shared.ID][]string{} // the packages that a finding can be about
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok {
			continue
		}
		candidates := purls[identity{strings.ToLower(v.Component), v.Version}]
		if v.PackagePURL != "" {
			matching := []string{v.PackagePURL}
			exact := false
			for _, candidate := range candidates {
				if candidate == v.PackagePURL {
					exact = true
				}
				if importEcosystem(candidate) == importEcosystem(v.PackagePURL) {
					matching = append(matching, candidate)
				}
			}
			if !exact && names[strings.ToLower(v.Component)] {
				use[f.ID] = true
			}
			candidates = matching
		}
		if len(candidates) == 0 && names[strings.ToLower(v.Component)] {
			use[f.ID] = true // the recorders match a component by its name alone
		}
		for _, purl := range candidates {
			ecosystem := importEcosystem(purl)
			if !importReachabilityEcosystems[ecosystem] {
				continue
			}
			packages := read[ecosystem]
			if !graph[ecosystem] || sbomUsed[purl] || !packages.Complete || packages.Depended[packages.Normalize(v.Component)] {
				use[f.ID] = true
				break
			}
			if namedEcosystems[ecosystem] {
				matching[f.ID] = append(matching[f.ID], purl)
				named[purl] = s.namesOf(ecosystem, v.Component, packages)
			}
		}
	}
	used := s.mentionedPackages(ctx, dir, named)
	for id, purls := range matching {
		use[id] = use[id] || slices.ContainsFunc(purls, func(purl string) bool { return used[purl] })
	}
	return use
}

// namesOf returns what a command, a setting or a script can call a package.
func (s *Service) namesOf(ecosystem, name string, packages ports.DependentPackages) []string {
	names := append([]string{name}, packages.Programs[packages.Normalize(name)]...)
	if s.packageNames != nil {
		names = append(names, s.packageNames(ecosystem, name)...)
	}
	return names
}

// mentionedPackages returns the packages that the tree names, or all of them when that is not known.
func (s *Service) mentionedPackages(ctx context.Context, dir string, named map[string][]string) map[string]bool {
	used := map[string]bool{}
	var mentioned map[string]bool
	complete := false
	if s.packageMentions != nil && len(named) > 0 {
		var err error
		if mentioned, complete, err = s.packageMentions.Mentioned(ctx, dir, named); err != nil {
			complete = false
		}
	}
	for purl, names := range named {
		if !complete || mentioned[purl] || slices.Contains(names, "") { // it can run under an unknown name, or without one
			used[purl] = true
		}
	}
	return used
}

// readDependents returns an incomplete answer when a component of the document is in no lock file, because its
// dependencies are not known then.
func (s *Service) readDependents(ctx context.Context, dir, ecosystem string, doc *sbom.SBOM, remaining *int64) ports.DependentPackages {
	if s.packageDependents == nil {
		return ports.DependentPackages{}
	}
	packages, err := s.packageDependents.Dependents(ctx, dir, ecosystem, remaining)
	if err != nil || packages.Normalize == nil {
		return ports.DependentPackages{}
	}
	for _, c := range doc.Components {
		if importEcosystem(c.PURL) == ecosystem && !c.FirstParty && !packages.Locked[ports.LockedPackage(packages.Normalize(c.Name), c.Version)] {
			packages.Complete = false
			break
		}
	}
	return packages
}

// mark returns the subjects with UsedByPackages set where it applies.
func (u packageUse) mark(subjects []ports.ReachabilitySubject) []ports.ReachabilitySubject {
	for i := range subjects {
		id := subjects[i].FindingID
		subjects[i].UsedByPackages = u[id]
	}
	return subjects
}

func importEcosystem(purl string) string { return purlType(strings.ToLower(strings.TrimSpace(purl))) }
