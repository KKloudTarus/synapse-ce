// Package projectcompose wires the Project analysis recorder once for every binary that publishes a
// Project analysis. The API records CI imports and, without a durable queue, its own scans; the worker
// records every scan the API dispatches. Both must build the same analysis (issues, hotspots, quality
// gate, profiles, decoration), so both configure the recorder here (#1559 section 2).
package projectcompose

import (
	"errors"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	qualityprofilesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualityprofiles"
)

// AnalysisRecording is everything the recorder reads or writes while it publishes an analysis.
// Decorator is optional; every other field is required.
type AnalysisRecording struct {
	Analyses             ports.ProjectAnalysisStore
	Evidence             ports.EvidenceStore
	ScanJobs             ports.ScanJobStore
	Findings             ports.FindingRepository
	QualityGates         *qualitygatesuc.Service
	QualityGateMutator   ports.QualityGateMutator
	RuleCatalog          ports.RuleCatalog
	QualityProfiles      *qualityprofilesuc.Service
	Decorator            ports.PRDecorator
	ShortLivedBranchKeep int
	CompletionTimeout    time.Duration
}

// ConfigureAnalysisRecording applies the recording dependencies to a Project service. It refuses a
// missing dependency rather than let the recorder publish a partial analysis: the analysis store must
// also persist issue and hotspot projections.
func ConfigureAnalysisRecording(svc *projectuc.Service, r AnalysisRecording) error {
	if svc == nil {
		return errors.New("project analysis recording: project service is required")
	}
	if r.Analyses == nil || r.Evidence == nil || r.ScanJobs == nil || r.Findings == nil || r.QualityGates == nil ||
		r.QualityGateMutator == nil || r.RuleCatalog == nil || r.QualityProfiles == nil {
		return errors.New("project analysis recording: a required dependency is missing")
	}
	issues, ok := r.Analyses.(ports.ProjectIssueStore)
	if !ok {
		return errors.New("project analysis recording: the analysis store does not persist issue projections")
	}
	hotspots, ok := r.Analyses.(ports.ProjectHotspotStore)
	if !ok {
		return errors.New("project analysis recording: the analysis store does not persist hotspot projections")
	}
	svc.SetAnalysisStore(r.Analyses)
	svc.SetEvidenceStore(r.Evidence)
	svc.SetScanJobs(r.ScanJobs)
	svc.SetIssueStore(issues)
	svc.SetHotspotStore(hotspots)
	svc.SetFindingRepository(r.Findings)
	svc.SetQualityGates(r.QualityGates)
	svc.SetQualityGateMutator(r.QualityGateMutator)
	svc.SetRuleCatalog(r.RuleCatalog)
	svc.SetQualityProfiles(r.QualityProfiles)
	if r.Decorator != nil {
		svc.SetPRDecorator(r.Decorator)
	}
	svc.SetShortLivedBranchKeep(r.ShortLivedBranchKeep)
	if r.CompletionTimeout > 0 {
		svc.SetProjectAnalysisCompletionTimeout(r.CompletionTimeout)
	}
	return nil
}
