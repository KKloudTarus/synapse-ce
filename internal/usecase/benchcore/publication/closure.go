package publication

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// ClosureReportSchemaVersion names the closure report document.
const ClosureReportSchemaVersion = "synapse-benchmark-closure-report-v1"

// Closure outcomes. A manifest is closed only when nothing blocks it; every blocking reason is listed.
const (
	ClosureClosed  = "closed"
	ClosureBlocked = "blocked"
)

// Profile statuses. Passed, failed_quality and descriptive are executed profiles with valid evidence:
// an engine that fails its criteria is a valid result and does not block closure. Not executed, blocked
// and invalid are missing or unusable evidence, and a required profile in one of them blocks closure.
const (
	StatusPassed        = "passed"
	StatusFailedQuality = "failed_quality"
	StatusDescriptive   = "descriptive"
	StatusNotExecuted   = "not_executed"
	StatusBlocked       = "blocked"
	StatusInvalid       = "invalid"
)

// Evidence states of one enrolled engine on one profile.
const (
	EvidenceValid       = "valid"
	EvidenceInvalid     = "invalid"
	EvidenceNotExecuted = "not_executed"
	EvidenceBlocked     = "blocked"
)

// Succession statuses.
const (
	SuccessionVerified   = "verified"
	SuccessionUnverified = "unverified"
)

// Work package statuses.
const (
	WorkPackageEntered    = "entered"
	WorkPackageNotEntered = benchcore.WorkPackageNotEntered
)

// Artefact directories. Every artefact sits in one of them, relative to the artefact root, and is a JSON
// document. Reports are the closure evidence, one per enrolled engine and profile; comparison inputs
// are further runs that only a comparison uses, such as a regression baseline.
const (
	DirManifests        = "manifests"
	DirTruth            = "truth"
	DirReports          = "reports"
	DirComparisonInputs = "comparison-inputs"
	DirComparisons      = "comparisons"
)

// Artefact is one file of the artefact directory: its slash-separated path relative to the root and its
// bytes. The caller reads the files; this package reads none.
type Artefact struct {
	Path string
	Data []byte
}

// ClosureReport is the deterministic result of evaluating a manifest against its artefacts. It is
// content-addressed: the same manifest and artefacts give the same id on any host.
type ClosureReport struct {
	SchemaVersion    string                `json:"schema_version"`
	ID               string                `json:"id"`
	Manifest         benchcore.ManifestRef `json:"manifest"`
	Closure          string                `json:"closure"`
	Reasons          []string              `json:"reasons"`
	Succession       Succession            `json:"succession"`
	Controls         []ControlResult       `json:"controls"`
	WorkPackages     []WorkPackageStatus   `json:"work_packages"`
	Profiles         []ProfileStatus       `json:"profiles"`
	Comparisons      []ComparisonStatus    `json:"comparisons"`
	ArtefactProblems []ArtefactProblem     `json:"artefact_problems"`
}

// Succession is the verified chain of manifest revisions that leads to this one.
type Succession struct {
	Status string `json:"status"`
	// Chain lists every revision from the first to this one.
	Chain    []benchcore.ManifestRef `json:"chain"`
	Problems []string                `json:"problems"`
	// Revisions are each later revision's published rationale and change lines.
	Revisions []RevisionChange `json:"revisions"`
	// ScopeReductions are the disclosed removals and downgrades along the chain. Closing this revision
	// is not closing the scope an earlier revision declared.
	ScopeReductions []string `json:"scope_reductions"`
}

// RevisionChange is one revision's disclosed change of scope.
type RevisionChange struct {
	Revision  int      `json:"revision"`
	Rationale string   `json:"rationale"`
	Changes   []string `json:"changes"`
}

// ControlResult is one control suite run by the closure evaluation itself.
type ControlResult struct {
	ID            string `json:"id"`
	Version       string `json:"version"`
	WorkPackage   string `json:"work_package"`
	Passed        bool   `json:"passed"`
	ReceiptDigest string `json:"receipt_digest"`
}

// WorkPackageStatus says whether a work package is entered by a required profile or a control suite.
type WorkPackageStatus struct {
	ID            string   `json:"id"`
	Summary       string   `json:"summary"`
	Required      bool     `json:"required"`
	Status        string   `json:"status"`
	Profiles      []string `json:"profiles"`
	ControlSuites []string `json:"control_suites"`
}

// ProfileIdentities are the frozen identities every report on the profile was checked against.
type ProfileIdentities struct {
	Corpus                    benchcore.Identity `json:"corpus"`
	Truth                     benchcore.Identity `json:"truth"`
	Scorer                    benchcore.Identity `json:"scorer"`
	MatchingPolicy            benchcore.Identity `json:"matching_policy"`
	EnrollmentDigest          string             `json:"enrollment_digest"`
	OperationalProtocolDigest string             `json:"operational_protocol_digest,omitempty"`
}

// ProfileStatus is one profile's closure status with every engine's evidence.
type ProfileStatus struct {
	ID            string            `json:"id"`
	Disposition   string            `json:"disposition"`
	Trigger       string            `json:"trigger,omitempty"`
	WorkPackages  []string          `json:"work_packages"`
	Lanes         []string          `json:"lanes"`
	Authorization string            `json:"authorization"`
	Status        string            `json:"status"`
	Reasons       []string          `json:"reasons"`
	Identities    ProfileIdentities `json:"identities"`
	TruthSupplied bool              `json:"truth_supplied"`
	// RequiresMeasurement is true when the profile enters work package F and publishes an operational
	// protocol: each engine's report must then carry a valid measurement set.
	RequiresMeasurement bool           `json:"requires_measurement"`
	Engines             []EngineStatus `json:"engines"`
}

// EngineStatus is one enrolled engine's evidence and result on one profile. Label is the neutral name
// generated prose uses; the enrollment identity is beside it.
type EngineStatus struct {
	Label                string   `json:"label"`
	EngineID             string   `json:"engine_id"`
	AdapterID            string   `json:"adapter_id"`
	ScoredComponentID    string   `json:"scored_component_id"`
	Track                string   `json:"track"`
	DeclaredCapabilities []string `json:"declared_capabilities"`
	Evidence             string   `json:"evidence"`
	// Quality is passed, failed_quality or descriptive, and only set for valid evidence.
	Quality           string   `json:"quality,omitempty"`
	Grade             string   `json:"grade,omitempty"`
	PerformanceStatus string   `json:"performance_status,omitempty"`
	PerformanceGrade  string   `json:"performance_grade,omitempty"`
	ReportID          string   `json:"report_id,omitempty"`
	ScorecardID       string   `json:"scorecard_id,omitempty"`
	Reasons           []string `json:"reasons"`
	// Failures are the absolute criteria the engine did not meet: the failure list a reader needs.
	Failures []string `json:"failures"`
}

// ComparisonStatus is one supplied comparison after recomputation, with the claims it supports.
type ComparisonStatus struct {
	ID        string   `json:"id"`
	Mode      string   `json:"mode"`
	ProfileID string   `json:"profile_id"`
	Status    string   `json:"status"`
	Verified  bool     `json:"verified"`
	Reasons   []string `json:"reasons"`
	Claims    []Claim  `json:"claims"`
}

// ArtefactProblem is a file that could not be used. Any problem blocks closure: a publication must not
// carry material the core could not validate.
type ArtefactProblem struct {
	Path    string `json:"path"`
	Problem string `json:"problem"`
}

// PublishedReport is a validated report with the profile and label it is published under.
type PublishedReport struct {
	ProfileID string
	Label     string
	Report    benchcore.Report
}

// PublishedManifest is one verified predecessor revision with the bytes it was supplied as.
type PublishedManifest struct {
	Ref  benchcore.ManifestRef
	Data []byte
}

// Evaluation is the closure report with the validated material a bundle publishes.
type Evaluation struct {
	Report       ClosureReport
	Manifest     benchcore.ClosureManifest
	Names        Names
	Predecessors []PublishedManifest
	// Reports are the valid closure reports, sorted by profile and label.
	Reports []PublishedReport
	// Inputs are the valid reports only comparisons use, sorted by profile and report id.
	Inputs []PublishedReport
	// Comparisons are the verified comparisons, sorted by profile and id.
	Comparisons     []benchcore.Comparison
	ControlReceipts []benchcore.ControlReceipt
}

// ErrInvalidClosure is wrapped when the closure cannot be evaluated at all: the manifest itself is
// invalid. Every problem with an artefact is a result, recorded in the report.
var ErrInvalidClosure = errors.New("closure cannot be evaluated")

type decodedReport struct {
	path   string
	report benchcore.Report
}

// Evaluate validates every required profile and control suite of the manifest against the artefacts and
// returns the closure report. It runs the control suites itself, checks the succession chain back to
// revision 1, validates each report against the manifest and holds it to the frozen truth, and recomputes
// each comparison from its reports. A required profile closes only with a valid report for every engine
// it enrolls; an engine that fails its criteria is a valid result, and a missing, blocked or invalid one
// blocks closure.
func Evaluate(m benchcore.ClosureManifest, artefacts []Artefact) (Evaluation, error) {
	if err := m.Validate(); err != nil {
		return Evaluation{}, fmt.Errorf("%w: %v", ErrInvalidClosure, err)
	}
	digest, err := benchcore.DigestManifest(m)
	if err != nil {
		return Evaluation{}, fmt.Errorf("%w: %v", ErrInvalidClosure, err)
	}
	ev := Evaluation{Manifest: m, Names: NeutralNames(m)}
	if err := ev.Names.validate(); err != nil {
		return Evaluation{}, fmt.Errorf("%w: %v", ErrInvalidClosure, err)
	}
	rep := &ev.Report
	rep.SchemaVersion = ClosureReportSchemaVersion
	rep.Manifest = benchcore.ManifestRef{ID: m.ManifestID, Revision: m.Revision, Digest: digest}
	problem := func(p, msg string) {
		rep.ArtefactProblems = append(rep.ArtefactProblems, ArtefactProblem{Path: p, Problem: msg})
	}

	sorted := append([]Artefact(nil), artefacts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	manifests := map[string]PublishedManifest{}
	manifestDocs := map[string]benchcore.ClosureManifest{}
	manifestPaths := map[string]string{}
	truths := map[string]benchcore.TruthSet{} // profile id -> truth
	var closureReports, inputReports []decodedReport
	var comparisons []decodedComparison
	for _, a := range sorted {
		dir, ok := artefactDir(a.Path)
		if !ok {
			problem(a.Path, "not a JSON file in "+strings.Join([]string{DirManifests, DirTruth, DirReports, DirComparisonInputs, DirComparisons}, ", "))
			continue
		}
		switch dir {
		case DirManifests:
			pm, err := benchcore.DecodeManifest(bytes.NewReader(a.Data))
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			d, err := benchcore.DigestManifest(pm)
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			if prev, dup := manifestPaths[d]; dup {
				problem(a.Path, "the same manifest revision as "+prev)
				continue
			}
			manifestPaths[d] = a.Path
			manifests[d] = PublishedManifest{Ref: benchcore.ManifestRef{ID: pm.ManifestID, Revision: pm.Revision, Digest: d}, Data: a.Data}
			manifestDocs[d] = pm
		case DirTruth:
			t, err := benchcore.DecodeTruth(bytes.NewReader(a.Data))
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			d, err := benchcore.DigestTruth(t)
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			matched := false
			for _, p := range m.Profiles {
				if p.Truth.Digest == d {
					if _, dup := truths[p.ID]; dup {
						problem(a.Path, "a second copy of profile "+p.ID+"'s truth set")
					}
					truths[p.ID] = t
					matched = true
				}
			}
			if !matched {
				problem(a.Path, "truth set "+d+" is not the one any profile of this manifest froze")
			}
		case DirReports, DirComparisonInputs:
			r, err := benchcore.DecodeReport(bytes.NewReader(a.Data))
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			if dir == DirReports {
				closureReports = append(closureReports, decodedReport{path: a.Path, report: r})
			} else {
				inputReports = append(inputReports, decodedReport{path: a.Path, report: r})
			}
		case DirComparisons:
			c, err := benchcore.DecodeComparison(bytes.NewReader(a.Data))
			if err != nil {
				problem(a.Path, err.Error())
				continue
			}
			comparisons = append(comparisons, decodedComparison{path: a.Path, comparison: c})
		}
	}

	rep.Succession, ev.Predecessors = succession(m, digest, manifests, manifestDocs, manifestPaths, problem)

	results, receipts, err := benchcore.RunControlSuites(m)
	if err != nil {
		return Evaluation{}, fmt.Errorf("%w: run control suites: %v", ErrInvalidClosure, err)
	}
	ev.ControlReceipts = receipts
	suitePackage := map[string]string{}
	for _, s := range m.ControlSuites {
		suitePackage[s.ID+"@"+s.Version] = s.WorkPackage
	}
	for _, r := range results {
		rep.Controls = append(rep.Controls, ControlResult{ID: r.ID, Version: r.Version, WorkPackage: suitePackage[r.ID+"@"+r.Version], Passed: r.Passed, ReceiptDigest: r.ReceiptDigest})
	}
	sort.Slice(rep.Controls, func(i, j int) bool {
		return rep.Controls[i].ID+"@"+rep.Controls[i].Version < rep.Controls[j].ID+"@"+rep.Controls[j].Version
	})

	rep.WorkPackages = workPackages(m)

	byEngine := map[[2]string][]decodedReport{}
	for _, d := range closureReports {
		key := [2]string{d.report.Scorecard.ProfileID, d.report.Scorecard.Engine.EngineID}
		profile, ok := m.Profile(key[0])
		if !ok {
			problem(d.path, "report is for profile "+key[0]+", which this manifest does not contain")
			continue
		}
		if _, enrolled := profile.Enrollment(key[1]); !enrolled {
			problem(d.path, "report is for engine "+key[1]+", which profile "+profile.ID+" does not enroll")
			continue
		}
		byEngine[key] = append(byEngine[key], d)
	}
	var cards []benchcore.Scorecard
	for _, p := range m.Canonical().Profiles {
		status, published, valid := evaluateProfile(m, p, truths, byEngine, ev.Names)
		rep.Profiles = append(rep.Profiles, status)
		ev.Reports = append(ev.Reports, published...)
		cards = append(cards, valid...)
	}

	pool := map[string]benchcore.Report{}
	closureRun := map[[2]string]string{} // profile, engine -> the closure report id
	for _, r := range ev.Reports {
		pool[r.Report.ID] = r.Report
		closureRun[[2]string{r.ProfileID, r.Report.Scorecard.Engine.EngineID}] = r.Report.ID
	}
	inputs := map[string]decodedReport{}
	for _, d := range inputReports {
		if err := benchcore.ValidateReport(m, d.report); err != nil {
			problem(d.path, err.Error())
			continue
		}
		if _, dup := pool[d.report.ID]; dup {
			problem(d.path, "report "+d.report.ID+" is also supplied elsewhere")
			continue
		}
		pool[d.report.ID] = d.report
		inputs[d.report.ID] = d
	}
	used := map[string]bool{}
	for _, d := range comparisons {
		status, recomputed, ok := verifyComparison(m, rep.Manifest, d.comparison, truths, pool, closureRun, ev.Names)
		rep.Comparisons = append(rep.Comparisons, status)
		if !ok {
			problem(d.path, "comparison "+d.comparison.ID+" could not be reproduced: "+strings.Join(status.Reasons, "; "))
			continue
		}
		ev.Comparisons = append(ev.Comparisons, recomputed)
		for _, p := range recomputed.Participants {
			used[p.ReportID] = true
		}
	}
	for id, d := range inputs {
		if !used[id] {
			problem(d.path, "report "+id+" is a comparison input that no verified comparison uses")
			continue
		}
		ev.Inputs = append(ev.Inputs, PublishedReport{ProfileID: d.report.Scorecard.ProfileID, Label: ev.Names.Label(d.report.Scorecard.Engine.EngineID), Report: d.report})
	}
	sort.Slice(ev.Inputs, func(i, j int) bool {
		if ev.Inputs[i].ProfileID != ev.Inputs[j].ProfileID {
			return ev.Inputs[i].ProfileID < ev.Inputs[j].ProfileID
		}
		return ev.Inputs[i].Report.ID < ev.Inputs[j].Report.ID
	})
	sort.Slice(rep.Comparisons, func(i, j int) bool {
		if rep.Comparisons[i].ProfileID != rep.Comparisons[j].ProfileID {
			return rep.Comparisons[i].ProfileID < rep.Comparisons[j].ProfileID
		}
		return rep.Comparisons[i].ID < rep.Comparisons[j].ID
	})
	sort.Slice(ev.Comparisons, func(i, j int) bool {
		if ev.Comparisons[i].ProfileID != ev.Comparisons[j].ProfileID {
			return ev.Comparisons[i].ProfileID < ev.Comparisons[j].ProfileID
		}
		return ev.Comparisons[i].ID < ev.Comparisons[j].ID
	})
	sort.Slice(rep.ArtefactProblems, func(i, j int) bool {
		if rep.ArtefactProblems[i].Path != rep.ArtefactProblems[j].Path {
			return rep.ArtefactProblems[i].Path < rep.ArtefactProblems[j].Path
		}
		return rep.ArtefactProblems[i].Problem < rep.ArtefactProblems[j].Problem
	})

	rep.Reasons = closureReasons(m, rep, cards)
	rep.Closure = ClosureClosed
	if len(rep.Reasons) > 0 {
		rep.Closure = ClosureBlocked
	}
	normalize(rep)
	id, err := digestClosureReport(*rep)
	if err != nil {
		return Evaluation{}, err
	}
	rep.ID = id
	return ev, nil
}

// artefactDir returns the artefact directory a path belongs to. The path must be relative, clean, inside
// one of the directories and name a JSON file.
func artefactDir(p string) (string, bool) {
	if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p || !strings.HasSuffix(p, ".json") {
		return "", false
	}
	dir, _, found := strings.Cut(p, "/")
	if !found {
		return "", false
	}
	switch dir {
	case DirManifests, DirTruth, DirReports, DirComparisonInputs, DirComparisons:
		return dir, true
	}
	return "", false
}

// succession walks the chain from m back to revision 1 through the supplied manifests and validates every
// step. A predecessor that is not supplied leaves the chain unverified, which blocks closure: an
// undisclosed downgrade in an unseen revision could not be ruled out. Core succession rules cover
// profiles, control suites and operational protocols; this also requires a disclosed change line for a
// required work package or lane that a revision removes or downgrades, and for a profile it narrows.
func succession(m benchcore.ClosureManifest, digest string, manifests map[string]PublishedManifest, docs map[string]benchcore.ClosureManifest,
	paths map[string]string, problem func(string, string)) (Succession, []PublishedManifest) {
	s := Succession{Status: SuccessionVerified}
	chain := []benchcore.ClosureManifest{m}
	refs := []benchcore.ManifestRef{{ID: m.ManifestID, Revision: m.Revision, Digest: digest}}
	used := map[string]bool{digest: true}
	var published []PublishedManifest
	for cur := m; cur.Supersedes != nil; {
		prevDigest := cur.Supersedes.Digest
		prev, ok := docs[prevDigest]
		if !ok {
			s.Problems = append(s.Problems, "revision "+strconv.Itoa(cur.Supersedes.Revision)+" ("+prevDigest+") that revision "+strconv.Itoa(cur.Revision)+" supersedes was not supplied")
			break
		}
		if used[prevDigest] {
			s.Problems = append(s.Problems, "the succession chain repeats "+prevDigest)
			break
		}
		used[prevDigest] = true
		if err := benchcore.ValidateSuccession(prev, cur); err != nil {
			s.Problems = append(s.Problems, "revision "+strconv.Itoa(cur.Revision)+" does not validly succeed revision "+strconv.Itoa(prev.Revision)+": "+err.Error())
		}
		s.Problems = append(s.Problems, undisclosedReductions(prev, cur)...)
		if prev.ManifestID != cur.ManifestID {
			s.Problems = append(s.Problems, "revision "+strconv.Itoa(prev.Revision)+" belongs to manifest "+prev.ManifestID+", not "+cur.ManifestID)
		}
		s.Revisions = append(s.Revisions, RevisionChange{Revision: cur.Revision, Rationale: cur.Supersedes.ScopeChangeRationale, Changes: sortedCopy(cur.Supersedes.Changes)})
		s.ScopeReductions = append(s.ScopeReductions, scopeReductions(prev, cur)...)
		chain = append(chain, prev)
		refs = append(refs, manifests[prevDigest].Ref)
		published = append(published, manifests[prevDigest])
		cur = prev
	}
	if last := chain[len(chain)-1]; last.Supersedes == nil && last.Revision != 1 {
		s.Problems = append(s.Problems, "the earliest revision in the chain is "+strconv.Itoa(last.Revision)+" and names no predecessor")
	}
	for d, p := range paths {
		if !used[d] {
			problem(p, "manifest "+d+" is not in the succession chain of revision "+strconv.Itoa(m.Revision))
		}
	}
	// Oldest first.
	for i, j := 0, len(refs)-1; i < j; i, j = i+1, j-1 {
		refs[i], refs[j] = refs[j], refs[i]
	}
	for i, j := 0, len(published)-1; i < j; i, j = i+1, j-1 {
		published[i], published[j] = published[j], published[i]
	}
	sort.Slice(s.Revisions, func(i, j int) bool { return s.Revisions[i].Revision < s.Revisions[j].Revision })
	s.Chain = refs
	sort.Strings(s.Problems)
	sort.Strings(s.ScopeReductions)
	if len(s.Problems) > 0 {
		s.Status = SuccessionUnverified
	}
	return s, published
}

var dispositionRank = map[string]int{benchcore.DispositionRequired: 3, benchcore.DispositionConditional: 2, benchcore.DispositionOptional: 1}

// scopeReductions lists what next removes or downgrades relative to prev.
func scopeReductions(prev, next benchcore.ClosureManifest) []string {
	at := "revision " + strconv.Itoa(next.Revision) + " "
	var out []string
	for _, before := range prev.Profiles {
		after, ok := next.Profile(before.ID)
		switch {
		case !ok:
			out = append(out, at+"removes profile "+before.ID+" ("+before.Disposition+")")
		case dispositionRank[after.Disposition] < dispositionRank[before.Disposition]:
			out = append(out, at+"downgrades profile "+before.ID+" from "+before.Disposition+" to "+after.Disposition)
		}
		if ok {
			out = append(out, profileNarrowing(at, before, after)...)
		}
	}
	for _, before := range prev.ControlSuites {
		kept := false
		for _, after := range next.ControlSuites {
			kept = kept || after.ID == before.ID
		}
		if !kept {
			out = append(out, at+"removes control suite "+before.ID)
		}
	}
	for id, before := range prev.WorkPackages {
		if after := next.WorkPackages[id]; before.Required && !after.Required {
			out = append(out, at+"makes work package "+id+" not required")
		}
	}
	for _, before := range prev.Lanes {
		after, ok := laneByID(next, before.ID)
		switch {
		case !ok:
			out = append(out, at+"removes lane "+before.ID+" ("+before.Disposition+")")
		case dispositionRank[after.Disposition] < dispositionRank[before.Disposition]:
			out = append(out, at+"downgrades lane "+before.ID+" from "+before.Disposition+" to "+after.Disposition)
		}
	}
	return out
}

// profileNarrowing lists what a kept profile loses between revisions: an enrolled engine, a declared
// capability of a kept engine, or a work package it entered.
func profileNarrowing(at string, before, after benchcore.Profile) []string {
	var out []string
	for _, e := range before.RequiredEnrollment {
		kept, ok := after.Enrollment(e.EngineID)
		if !ok {
			out = append(out, at+"removes engine "+e.EngineID+" from profile "+before.ID)
			continue
		}
		for _, c := range e.DeclaredCapabilities {
			if !contains(kept.DeclaredCapabilities, c) {
				out = append(out, at+"removes capability "+c+" of engine "+e.EngineID+" from profile "+before.ID)
			}
		}
	}
	for _, wp := range before.WorkPackages {
		if !contains(after.WorkPackages, wp) {
			out = append(out, at+"removes work package "+wp+" from profile "+before.ID)
		}
	}
	return out
}

// undisclosedReductions returns a problem for every required work package next makes not required, every
// lane it removes or downgrades, and every kept profile it narrows (an engine, a capability or a work
// package removed), without a change line naming it.
func undisclosedReductions(prev, next benchcore.ClosureManifest) []string {
	disclosed := func(token string) bool {
		for _, c := range next.Supersedes.Changes {
			if strings.Contains(c, token) {
				return true
			}
		}
		return false
	}
	var out []string
	for id, before := range prev.WorkPackages {
		if after := next.WorkPackages[id]; before.Required && !after.Required && !disclosed("work package "+id) {
			out = append(out, "revision "+strconv.Itoa(next.Revision)+" makes work package "+id+" not required without a change line naming work package "+id)
		}
	}
	for _, before := range prev.Lanes {
		after, ok := laneByID(next, before.ID)
		if (!ok || dispositionRank[after.Disposition] < dispositionRank[before.Disposition]) && !disclosed("lane "+before.ID) {
			out = append(out, "revision "+strconv.Itoa(next.Revision)+" removes or downgrades lane "+before.ID+" without a change line naming lane "+before.ID)
		}
	}
	for _, before := range prev.Profiles {
		if after, ok := next.Profile(before.ID); ok && len(profileNarrowing("", before, after)) > 0 && !disclosed(before.ID) {
			out = append(out, "revision "+strconv.Itoa(next.Revision)+" removes an engine, a capability or a work package from profile "+before.ID+" without a change line naming it")
		}
	}
	return out
}

func laneByID(m benchcore.ClosureManifest, id string) (benchcore.Lane, bool) {
	for _, l := range m.Lanes {
		if l.ID == id {
			return l, true
		}
	}
	return benchcore.Lane{}, false
}

func workPackages(m benchcore.ClosureManifest) []WorkPackageStatus {
	notEntered := benchcore.ClosureStatus(m, nil)
	var out []WorkPackageStatus
	for id, wp := range m.WorkPackages {
		s := WorkPackageStatus{ID: id, Summary: wp.Summary, Required: wp.Required, Status: WorkPackageEntered, Profiles: []string{}, ControlSuites: []string{}}
		for _, p := range m.Profiles {
			if p.Disposition == benchcore.DispositionRequired && contains(p.WorkPackages, id) {
				s.Profiles = append(s.Profiles, p.ID)
			}
		}
		for _, c := range m.ControlSuites {
			if c.WorkPackage == id {
				s.ControlSuites = append(s.ControlSuites, c.ID)
			}
		}
		if len(s.Profiles) == 0 && len(s.ControlSuites) == 0 {
			s.Status = WorkPackageNotEntered
		}
		if notEntered["work_package:"+id] == benchcore.WorkPackageNotEntered && s.Status != WorkPackageNotEntered {
			s.Status = WorkPackageNotEntered // the core's own status is authoritative when it disagrees
		}
		sort.Strings(s.Profiles)
		sort.Strings(s.ControlSuites)
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// authorizationBlocks returns why the profile may not execute: its own authorization, or that of a lane
// it runs in, was not obtained.
func authorizationBlocks(m benchcore.ClosureManifest, p benchcore.Profile) ([]string, []string) {
	var reasons, lanes []string
	if p.ExecutionAuthorization.Status == benchcore.AuthorizationNotObtained {
		reasons = append(reasons, "execution authorization ("+p.ExecutionAuthorization.Kind+") is not obtained")
	}
	for _, l := range m.Lanes {
		if contains(l.ProfileIDs, p.ID) {
			lanes = append(lanes, l.ID)
			if l.AuthorizationStatus == benchcore.AuthorizationNotObtained {
				reasons = append(reasons, "lane "+l.ID+" authorization is not obtained")
			}
		}
	}
	sort.Strings(lanes)
	return reasons, lanes
}

// requiresMeasurement reports whether the profile's closure needs a measurement set per engine.
func requiresMeasurement(p benchcore.Profile) bool {
	return p.Operational != nil && contains(p.WorkPackages, "F")
}

func evaluateProfile(m benchcore.ClosureManifest, p benchcore.Profile, truths map[string]benchcore.TruthSet, byEngine map[[2]string][]decodedReport,
	names Names) (ProfileStatus, []PublishedReport, []benchcore.Scorecard) {
	blocks, lanes := authorizationBlocks(m, p)
	enrollment, _ := benchcore.DigestEnrollment(p)
	s := ProfileStatus{
		ID: p.ID, Disposition: p.Disposition, Trigger: p.Trigger, WorkPackages: sortedCopy(p.WorkPackages), Lanes: lanes,
		Authorization: p.ExecutionAuthorization.Status, Reasons: []string{},
		Identities:          ProfileIdentities{Corpus: p.Corpus, Truth: p.Truth, Scorer: p.Scorer, MatchingPolicy: p.MatchingPolicy, EnrollmentDigest: enrollment},
		RequiresMeasurement: requiresMeasurement(p),
	}
	if p.Operational != nil {
		s.Identities.OperationalProtocolDigest, _ = benchcore.DigestProtocol(*p.Operational)
	}
	truth, hasTruth := truths[p.ID]
	s.TruthSupplied = hasTruth
	var published []PublishedReport
	var valid []benchcore.Scorecard
	for _, e := range p.RequiredEnrollment {
		es := EngineStatus{Label: names.Label(e.EngineID), EngineID: e.EngineID, AdapterID: e.AdapterID, ScoredComponentID: e.ScoredComponent.ID,
			Track: e.Track, DeclaredCapabilities: sortedCopy(e.DeclaredCapabilities), Reasons: []string{}, Failures: []string{}}
		if es.Track == "" {
			es.Track = benchcore.TrackUndeclared
		}
		reports := byEngine[[2]string{p.ID, e.EngineID}]
		switch {
		case len(reports) == 0 && len(blocks) > 0:
			es.Evidence = EvidenceBlocked
			es.Reasons = append(es.Reasons, blocks...)
		case len(reports) == 0:
			es.Evidence = EvidenceNotExecuted
			es.Reasons = append(es.Reasons, "no report was supplied")
		case len(reports) > 1:
			es.Evidence = EvidenceInvalid
			es.Reasons = append(es.Reasons, strconv.Itoa(len(reports))+" reports were supplied; closure takes one run per enrolled engine, so a run cannot be chosen after its result is known")
		default:
			r := reports[0].report
			es.ReportID, es.ScorecardID = r.ID, r.Scorecard.ID
			es.Reasons = append(es.Reasons, reportProblems(m, p, truth, hasTruth, r)...)
			if len(blocks) > 0 {
				es.Reasons = append(es.Reasons, "a report was supplied for a profile that may not execute: "+strings.Join(blocks, "; "))
			}
			if len(es.Reasons) > 0 {
				es.Evidence = EvidenceInvalid
				break
			}
			es.Evidence = EvidenceValid
			es.Grade, es.PerformanceStatus, es.PerformanceGrade = r.Scorecard.EngineGrade, r.Performance.Status, r.Performance.Grade
			es.Quality = quality(r)
			es.Failures = failures(r)
			published = append(published, PublishedReport{ProfileID: p.ID, Label: es.Label, Report: r})
			valid = append(valid, r.Scorecard)
		}
		s.Engines = append(s.Engines, es)
	}
	sort.Slice(s.Engines, func(i, j int) bool { return s.Engines[i].EngineID < s.Engines[j].EngineID })
	sort.Slice(published, func(i, j int) bool { return published[i].Label < published[j].Label })
	s.Status = profileStatus(s.Engines)
	if len(s.Engines) == 0 {
		s.Status = StatusNotExecuted
	}
	for _, e := range s.Engines {
		if e.Evidence != EvidenceValid {
			s.Reasons = append(s.Reasons, e.Label+" is "+e.Evidence+": "+strings.Join(e.Reasons, "; "))
		}
	}
	sort.Strings(s.Reasons)
	return s, published, valid
}

// reportProblems returns every reason a report cannot serve as closure evidence for the profile.
func reportProblems(m benchcore.ClosureManifest, p benchcore.Profile, truth benchcore.TruthSet, hasTruth bool, r benchcore.Report) []string {
	var out []string
	if err := benchcore.ValidateReport(m, r); err != nil {
		out = append(out, err.Error())
	}
	if hasTruth {
		out = append(out, truthLayoutProblems(p, truth, r)...)
	} else {
		out = append(out, "no truth set with the profile's frozen digest was supplied, so the report cannot be held to it")
	}
	if r.Scorecard.Validity.Status != "valid" {
		out = append(out, "the measurement is invalid: "+strings.Join(r.Scorecard.Validity.Reasons, "; "))
	}
	if requiresMeasurement(p) {
		switch {
		case r.Performance.Status != benchcore.PerformanceMeasured:
			out = append(out, "the profile enters work package F with an operational protocol, and the report carries no measurement set")
		case r.Performance.Validity == nil || r.Performance.Validity.Status != "valid":
			reasons := []string{}
			if r.Performance.Validity != nil {
				reasons = r.Performance.Validity.Reasons
			}
			out = append(out, "the performance measurement is invalid: "+strings.Join(reasons, "; "))
		}
	}
	return out
}

// truthLayoutProblems holds a report to the frozen truth: its truth support and, per subject and kind,
// its units and positives must be the truth's. ValidateReport cannot see the truth, so a report whose
// subjects were renamed, split, merged or duplicated passes it; this refuses one. It is the closure's
// own check, kept here so the core's scorer identity does not change; compare applies the same rule.
func truthLayoutProblems(p benchcore.Profile, truth benchcore.TruthSet, r benchcore.Report) []string {
	support := map[string][2]int{}
	cells := map[[2]string][2]int{}
	for _, u := range truth.Units {
		s := support[u.UnitKind]
		switch u.Label {
		case benchcore.LabelPositive:
			s[0]++
		case benchcore.LabelNegative:
			s[1]++
		}
		support[u.UnitKind] = s
		k := [2]string{u.SubjectID, u.UnitKind}
		c := cells[k]
		c[0]++
		if u.Label == benchcore.LabelPositive {
			c[1]++
		}
		cells[k] = c
	}
	want := []benchcore.KindSupport{}
	for _, kind := range sortedCopy(p.UnitKinds) {
		want = append(want, benchcore.KindSupport{UnitKind: kind, Positives: support[kind][0], Negatives: support[kind][1]})
	}
	var out []string
	if !reflect.DeepEqual(r.Scorecard.TruthSupport, want) {
		out = append(out, "truth support differs from the frozen truth")
	}
	got := map[[2]string][2]int{}
	seen := map[string]bool{}
	for _, s := range r.Subjects {
		if seen[s.SubjectID] {
			out = append(out, "subject "+s.SubjectID+" is listed twice")
		}
		seen[s.SubjectID] = true
		for _, c := range s.Cells {
			if c.EndToEnd.Denominator > 0 {
				got[[2]string{s.SubjectID, c.UnitKind}] = [2]int{c.EndToEnd.Denominator, c.EndToEnd.Positives}
			}
		}
	}
	if !reflect.DeepEqual(got, cells) {
		out = append(out, "subject cells do not place the frozen truth's units on their subjects")
	}
	return out
}

// quality classifies a valid report: failed_quality when the accuracy grade or a measured performance
// grade fails, passed when the accuracy grade passes and any measured performance passes, and descriptive
// otherwise (support below the minimum or no published criteria).
func quality(r benchcore.Report) string {
	measured := r.Performance.Status == benchcore.PerformanceMeasured
	switch {
	case r.Scorecard.EngineGrade == benchcore.GradeFail || (measured && r.Performance.Grade == benchcore.GradeFail):
		return StatusFailedQuality
	case r.Scorecard.EngineGrade == benchcore.GradePass && (!measured || r.Performance.Grade == benchcore.GradePass):
		return StatusPassed
	}
	return StatusDescriptive
}

// failures lists every absolute criterion a valid report did not meet.
func failures(r benchcore.Report) []string {
	out := []string{}
	for _, k := range r.Assessment.Kinds {
		if !k.SupportMet {
			out = append(out, fmt.Sprintf("%s truth support %d positives and %d negatives is below the minimum", k.UnitKind, k.Positives, k.Negatives))
		}
		for _, c := range k.Checks {
			if c.Applies && !c.Met {
				observed := "undefined"
				if c.Observed != nil {
					observed = strconv.FormatFloat(*c.Observed, 'f', 6, 64)
				}
				out = append(out, fmt.Sprintf("%s %s: observed %s, threshold %s", k.UnitKind, c.Criterion, observed, strconv.FormatFloat(c.Threshold, 'f', -1, 64)))
			}
		}
	}
	if r.Assessment.OutOfScopeFails && r.Assessment.OutOfScopeFindings > 0 {
		out = append(out, strconv.Itoa(r.Assessment.OutOfScopeFindings)+" out-of-scope finding(s) in a closed-world profile")
	}
	for _, c := range r.Performance.Criteria {
		if !c.Met {
			out = append(out, fmt.Sprintf("performance %s %s %s: observed %s, maximum %s", c.Condition, c.Metric, c.Statistic, optionalNumber(c.Observed), strconv.FormatFloat(c.Maximum, 'f', -1, 64)))
		}
	}
	for _, b := range r.Performance.Budget {
		if !b.Met {
			out = append(out, fmt.Sprintf("performance budget %s: %d run(s) over and %d not completed against a ceiling of %d", b.Metric, b.Over, b.NotCompleted, b.Ceiling))
		}
	}
	return out
}

// profileStatus aggregates the engines' evidence. Unusable evidence takes precedence over a result:
// invalid, then blocked, then not executed; then failed_quality, descriptive and passed.
func profileStatus(engines []EngineStatus) string {
	rank := []string{StatusInvalid, StatusBlocked, StatusNotExecuted, StatusFailedQuality, StatusDescriptive, StatusPassed}
	worst := len(rank) - 1
	for _, e := range engines {
		s := e.Evidence
		if s == EvidenceValid {
			s = e.Quality
		}
		for i, r := range rank {
			if r == s && i < worst {
				worst = i
			}
		}
	}
	return rank[worst]
}

func executed(status string) bool {
	return status == StatusPassed || status == StatusFailedQuality || status == StatusDescriptive
}

// closureReasons lists everything that blocks closure. Engine quality failures are not among them.
func closureReasons(m benchcore.ClosureManifest, rep *ClosureReport, cards []benchcore.Scorecard) []string {
	var out []string
	if len(m.ControlSuites) == 0 {
		out = append(out, "the manifest names no control suite, so the benchmark's own validity is not established")
	}
	for _, c := range rep.Controls {
		if !c.Passed {
			out = append(out, "control suite "+c.ID+"@"+c.Version+" did not pass")
		}
	}
	if rep.Succession.Status != SuccessionVerified {
		out = append(out, "the succession chain is unverified: "+strings.Join(rep.Succession.Problems, "; "))
	}
	for _, wp := range rep.WorkPackages {
		if wp.Required && wp.Status == WorkPackageNotEntered {
			out = append(out, "required work package "+wp.ID+" is not entered: no required profile and no control suite names it")
		}
	}
	core := benchcore.ClosureStatus(m, cards)
	required := 0
	for _, p := range rep.Profiles {
		if p.Disposition != benchcore.DispositionRequired {
			continue
		}
		required++
		if !executed(p.Status) {
			out = append(out, "required profile "+p.ID+" is "+p.Status)
			continue
		}
		if core[p.ID] != benchcore.ProfileExecuted {
			out = append(out, "required profile "+p.ID+" is "+core[p.ID]+" by the core's closure status")
		}
	}
	status := map[string]string{}
	for _, p := range rep.Profiles {
		status[p.ID] = p.Status
	}
	for _, l := range m.Canonical().Lanes {
		if l.Disposition != benchcore.DispositionRequired {
			continue
		}
		if len(l.ProfileIDs) == 0 {
			out = append(out, "required lane "+l.ID+" names no profile")
		}
		for _, id := range l.ProfileIDs {
			if !executed(status[id]) {
				out = append(out, "required lane "+l.ID+" holds profile "+id+", which is "+status[id])
			}
		}
	}
	if required == 0 {
		out = append(out, "the manifest requires no profile")
	}
	for _, a := range rep.ArtefactProblems {
		out = append(out, "artefact "+a.Path+": "+a.Problem)
	}
	sort.Strings(out)
	return out
}

// normalize replaces nil slices with empty ones, so the JSON shape does not depend on whether a list
// happened to be empty.
func normalize(r *ClosureReport) {
	if r.Reasons == nil {
		r.Reasons = []string{}
	}
	if r.Succession.Problems == nil {
		r.Succession.Problems = []string{}
	}
	if r.Succession.Revisions == nil {
		r.Succession.Revisions = []RevisionChange{}
	}
	if r.Succession.ScopeReductions == nil {
		r.Succession.ScopeReductions = []string{}
	}
	if r.Controls == nil {
		r.Controls = []ControlResult{}
	}
	if r.Profiles == nil {
		r.Profiles = []ProfileStatus{}
	}
	for i := range r.Profiles {
		if r.Profiles[i].Lanes == nil {
			r.Profiles[i].Lanes = []string{}
		}
		if r.Profiles[i].Engines == nil {
			r.Profiles[i].Engines = []EngineStatus{}
		}
	}
	if r.Comparisons == nil {
		r.Comparisons = []ComparisonStatus{}
	}
	if r.ArtefactProblems == nil {
		r.ArtefactProblems = []ArtefactProblem{}
	}
}

func digestClosureReport(r ClosureReport) (string, error) {
	r.ID = ""
	encoded, err := benchmark.CanonicalJSON(r)
	if err != nil {
		return "", err
	}
	return benchmark.SHA256Digest(encoded), nil
}

// DecodeClosureReport strictly decodes a closure report.
func DecodeClosureReport(data []byte) (ClosureReport, error) {
	var out ClosureReport
	if err := benchmark.StrictDecode(bytes.NewReader(data), &out); err != nil {
		return ClosureReport{}, err
	}
	return out, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}
