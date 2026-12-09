package sca

import (
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// UnreadableCoverage carries the provenance of paths an engine could not read. SourceWarnings
// also includes diagnostics from tools and package producers and cannot establish that provenance.
type UnreadableCoverage struct {
	Pass string `json:"pass"`
	ports.UnreadablePaths
}

func newUnreadableCoverage(pass string, paths ports.UnreadablePaths) UnreadableCoverage {
	safe := ports.UnreadablePaths{Total: paths.Total}
	for _, display := range paths.Paths[:min(len(paths.Paths), max(paths.Total, 0), ports.MaxUnreadablePaths)] {
		safe.Paths = append(safe.Paths, ports.NormalizeDisplayPath(display))
	}
	return UnreadableCoverage{Pass: pass, UnreadablePaths: safe}
}

const (
	unreadableInventoryNote = "Some paths could not be read and dependency inventory coverage is partial."
	inventoryGapEffect      = "manifests there were not inventoried and the component list is a lower bound"
	secretGapEffect         = "files there were not searched for secrets"
	configGapEffect         = "configuration there was not evaluated and its findings are a lower bound"
)

var unreadablePasses = [...]struct{ pass, engine, effect string }{
	{"inventory", "the dependency inventory", inventoryGapEffect},
	{"image_inventory", "the image-filesystem dependency inventory", inventoryGapEffect},
	{"sast", "static analysis", "files there were not scanned and SAST findings are a lower bound"},
	{"secrets", "the secret scan", secretGapEffect},
	{"image_secrets", "the image-filesystem secret scan", secretGapEffect},
	{"iac", "the infrastructure-as-code scan", configGapEffect},
	{"image_iac", "the image-filesystem infrastructure-as-code scan", configGapEffect},
	{"code_quality", "code-quality analysis", "files there were not analyzed and code-quality findings are a lower bound"},
}

func (g UnreadableCoverage) warning() string {
	if g.Total <= 0 {
		return ""
	}
	for _, pass := range unreadablePasses {
		if pass.pass != g.Pass {
			continue
		}
		paths := g.Paths
		if more := g.Total - len(paths); more > 0 {
			paths = append(paths[:len(paths):len(paths)], fmt.Sprintf("and %d more", more))
		}
		return fmt.Sprintf("%s could not read %d path(s) below the scan root, so %s: %s. Make them readable to the user running the scan", pass.engine, g.Total, pass.effect, strings.Join(paths, ", "))
	}
	return ""
}

// Previous scans may predate safe path display. Their generated path warnings are rebuilt from
// typed inputs only. Never use the old message as a source of filenames.
func generatedUnreadableWarning(warning string) bool {
	engine, detail, ok := strings.Cut(warning, " could not read ")
	if !ok || !strings.Contains(detail, " path(s) below the scan root,") {
		return false
	}
	for _, pass := range unreadablePasses {
		if engine == pass.engine {
			return true
		}
	}
	return false
}

// Older summaries included filenames. Delimiters in those names are indistinguishable
// from the surrounding prose. Export paths only from the independently normalized structure.
func reportCompletenessNote(note string) string {
	if strings.Contains(note, " path(s) below the scan root,") {
		return unreadableInventoryNote
	}
	return note
}

func hasUnreadablePass(gaps []UnreadableCoverage, pass string) bool {
	return slices.ContainsFunc(gaps, func(g UnreadableCoverage) bool { return g.Pass == pass })
}

// storedUnreadableCoverage includes the structured code-quality gap saved before per-pass coverage existed.
func (r *ScanResult) storedUnreadableCoverage() []UnreadableCoverage {
	gaps := r.UnreadableCoverage
	if q := r.CodeQuality; q != nil && q.Unreadable.Total > 0 && !hasUnreadablePass(gaps, "code_quality") {
		gaps = append(gaps[:len(gaps):len(gaps)], UnreadableCoverage{Pass: "code_quality", UnreadablePaths: q.Unreadable})
	}
	return gaps
}

// noteUnreadable records the same bounded gap for the CLI and for stored document exports.
func (r *ScanResult) noteUnreadable(pass string, paths ports.UnreadablePaths) ports.UnreadablePaths {
	gap := newUnreadableCoverage(pass, paths)
	if warning := gap.warning(); warning != "" {
		r.UnreadableCoverage = append(r.UnreadableCoverage, gap)
		r.SourceWarnings = append(r.SourceWarnings, warning)
	}
	return gap.UnreadablePaths
}

// sbomUnreadable is what the SBOM producer could not read in the generation of doc.
func sbomUnreadable(doc *sbom.SBOM) ports.UnreadablePaths {
	if doc == nil {
		return ports.UnreadablePaths{}
	}
	return ports.UnreadablePaths{Paths: doc.Unreadable, Total: doc.UnreadableTotal}
}
