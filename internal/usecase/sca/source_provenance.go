package sca

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// recordSourceProvenance copies each detection source's tool and DB version into toolVersions and returns
// the Grype DB marker. When vulnerability matching was selected for this run, a source that exposes
// provenance but reports none after a scan over a non-empty SBOM did not run (today only Grype degrades
// silently this way, its binary or DB missing; OSV and the owned store fail the scan loudly instead).
// That case returns a warning so a silently degraded source cannot read as "0 vulnerabilities".
//
// A run that did not select matching (a license-only scan) never attempted any source, so an empty
// provenance there says nothing about the source and produces no warning. The matching stage's own
// engine outcome already records it as not run.
func recordSourceProvenance(sources []ports.DetectionSource, components int, matchingSelected bool, toolVersions map[string]string) (grypeDB string, warnings []string) {
	for _, src := range sources {
		p, ok := src.(ports.SourceProvenance)
		if !ok {
			continue
		}
		ver, db := p.Provenance()
		if ver != "" {
			toolVersions[src.Name()] = ver
		}
		if db != "" {
			toolVersions[src.Name()+"-db"] = db
			if src.Name() == "grype" {
				grypeDB = db
			}
		}
		if matchingSelected && ver == "" && db == "" && components > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"detection source %q did not run (tool/DB missing or errored) – its vulnerabilities are NOT included", src.Name()))
		}
	}
	return grypeDB, warnings
}
