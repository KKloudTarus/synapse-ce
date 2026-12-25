package sca

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// withheldAdvisories asks every detection source that keeps withheld advisory records which of them name a
// scanned package. A read failure follows the detection-source policy: strict sources abort the scan, and
// the default records a warning, which leaves the vulnerability engine partial because the scan cannot say
// whether a withheld record hides a finding.
func (s *Service) withheldAdvisories(ctx context.Context, doc *sbom.SBOM) ([]ports.WithheldAdvisoryNotice, []string, error) {
	if doc == nil || len(doc.Components) == 0 {
		return nil, nil, nil
	}
	var notices []ports.WithheldAdvisoryNotice
	var warnings []string
	for _, src := range s.sources {
		reporter, ok := src.(ports.WithheldAdvisoryReporter)
		if !ok {
			continue
		}
		found, err := reporter.WithheldAdvisoryNotices(ctx, doc)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, nil, err
			}
			if s.strictSources {
				return nil, nil, fmt.Errorf("read withheld advisory records (%s): %w", src.Name(), err)
			}
			warnings = append(warnings, fmt.Sprintf("detection source %q could not read the advisory records its catalog withheld, so a withheld record may hide a vulnerability: %v", src.Name(), err))
			continue
		}
		notices = append(notices, found...)
	}
	return notices, warnings, nil
}

// withheldHidesFinding reports whether any notice leaves a finding possibly unreported.
func withheldHidesFinding(notices []ports.WithheldAdvisoryNotice) bool {
	for _, notice := range notices {
		if notice.HidesFinding() {
			return true
		}
	}
	return false
}

// hasCoverageWarning reports whether any source warning may mean lost coverage. The notice of a withheld record
// whose ranges exclude the scanned version hides no finding, so it does not count.
func (r *ScanResult) hasCoverageWarning() bool {
	var harmless []ports.WithheldAdvisoryNotice
	for _, notice := range r.WithheldAdvisories {
		if !notice.HidesFinding() {
			harmless = append(harmless, notice)
		}
	}
	ignored := withheldAdvisoryWarnings(harmless)
	return slices.ContainsFunc(r.SourceWarnings, func(warning string) bool { return !slices.Contains(ignored, warning) })
}

// withheldAdvisoryWarnings renders one source warning per notice. Each names the record by its source
// identity, the reason the catalog withheld it, the identities involved, the package version and how the
// record's own ranges relate to that version.
func withheldAdvisoryWarnings(notices []ports.WithheldAdvisoryNotice) []string {
	out := make([]string, 0, len(notices))
	for _, notice := range notices {
		var consequence string
		switch notice.Relationship {
		case ports.WithheldAffects:
			consequence = "its ranges include this version, so its vulnerability may be missing"
		case ports.WithheldUndetermined:
			consequence = "its ranges cannot be evaluated for this version, so its vulnerability may be missing"
		default:
			consequence = "its ranges exclude this version"
		}
		identities := strings.Join(notice.Identities, ", ")
		if identities == "" {
			identities = "none recorded"
		}
		out = append(out, fmt.Sprintf("the advisory catalog withheld record %s from source %s (reason %s; identities %s) that names %s %s %s: %s",
			notice.RecordID, notice.SourceID, notice.Reason, identities, notice.Ecosystem, notice.Package, notice.Version, consequence))
	}
	return out
}

// settleVulnerabilityEngine records the vulnerability engine's coverage once detection finished. A skipped
// source, an empty corpus or missing provenance makes it partial as unavailable. Input the matcher could not
// assess, such as a Go binary's standard library, makes it partial as analysis_incomplete. Otherwise a
// withheld record that includes, or cannot be evaluated for, a scanned version makes it partial as
// advisory_withheld.
func (r *ScanResult) settleVulnerabilityEngine(sourceGap, analysisIncomplete bool, withheld []ports.WithheldAdvisoryNotice) {
	switch {
	case sourceGap:
		r.partialEngine("sca", scanrun.ReasonUnavailable, nil)
	case analysisIncomplete:
		r.partialEngine("sca", scanrun.ReasonAnalysisIncomplete, nil)
	case withheldHidesFinding(withheld):
		r.partialEngine("sca", scanrun.ReasonAdvisoryWithheld, nil)
	default:
		r.completeEngine("sca")
	}
}
