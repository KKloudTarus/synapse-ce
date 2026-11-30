package publication

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
)

// The generated documents. Every value in them comes from the manifest, the closure report or a
// validated report; nothing is measured or decided here.

func worldTreatment(closed bool) string {
	if closed {
		return "closed world: a finding that matches no unit is a false report and counts against precision"
	}
	return "open world: a finding that matches no unit waits for adjudication, is counted as unadjudicated and does not count against precision"
}

func identity(id benchcore.Identity) string {
	if id.Version == "" {
		return fmt.Sprintf("`%s` `%s`", id.ID, id.Digest)
	}
	return fmt.Sprintf("`%s` %s `%s`", id.ID, id.Version, id.Digest)
}

func list(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

// methodLimitations are the benchmark's own limitations, stated once in the methodology and referenced
// from the validity document.
func methodLimitations(m benchcore.ClosureManifest) []string {
	out := []string{
		"Scorecards, reports, comparisons and this closure report are content-addressed, not signed. Recomputing them from the same inputs and comparing ids attests that the core computed them; nothing here authenticates who ran an engine or where.",
		"Each report names the scorer identity the manifest froze. The closure evaluation checks that name; the scorer digest is a digest of the scorer's source, which the repository's freeze test recomputes at the receipt's implementation commit.",
		"Truth sets and normalized observations are identified by digest and are not published: the manifest marks neither publishable. Reproducing a report needs access to them under their own licence and privacy terms.",
		"Units that share a subject are not independent samples. Per-cell intervals treat them as independent and are narrower than the subject-level uncertainty.",
		"A unit kind below its profile's minimum truth support grades descriptive; such a cell describes a result and supports no pass.",
		"A run's receipt records its implementation commit and runner; a run on a modified worktree is identified by its source tree digest only when the runner recorded one.",
	}
	for _, p := range m.Profiles {
		if !p.ClosedWorld {
			out = append(out, "Profile "+p.ID+" is open world: absence from its oracle is not a false-positive label, so its precision counts only adjudicated units.")
		}
	}
	return out
}

// Methodology renders the methodology from the manifest and the closure report: scope and coverage,
// corpus and truth identities, scorer and matching policy, thresholds, uncertainty methods, control
// suites, the succession of revisions, and the method's limitations.
func Methodology(ev Evaluation) string {
	m, rep := ev.Manifest, ev.Report
	var b strings.Builder
	fmt.Fprintf(&b, "# Benchmark methodology: %s revision %d\n\n", m.ManifestID, m.Revision)
	fmt.Fprintf(&b, "Manifest `%s` revision %d, digest `%s`. Every value in this document is a field of that manifest or of the closure report `%s`.\n\n", m.ManifestID, m.Revision, rep.Manifest.Digest, rep.ID)

	b.WriteString("## Claim and population\n\n")
	fmt.Fprintf(&b, "%s\n\n%s\n\n", m.Claim, m.PopulationStatement)

	b.WriteString("## Scope and coverage\n\n| Work package | Summary | Required | Status | Required profiles | Control suites |\n| --- | --- | --- | --- | --- | --- |\n")
	for _, wp := range rep.WorkPackages {
		fmt.Fprintf(&b, "| %s | %s | %t | %s | %s | %s |\n", wp.ID, wp.Summary, wp.Required, wp.Status, list(wp.Profiles), list(wp.ControlSuites))
	}
	if len(m.Lanes) > 0 {
		b.WriteString("\n| Lane | Disposition | Authorization | Profiles | Resource record |\n| --- | --- | --- | --- | --- |\n")
		for _, l := range m.Canonical().Lanes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", l.ID, l.Disposition, l.AuthorizationStatus, list(l.ProfileIDs), l.ResourceRecord)
		}
	}

	b.WriteString("\n## Profiles\n")
	for _, p := range m.Canonical().Profiles {
		fmt.Fprintf(&b, "\n### %s\n\n", p.ID)
		fmt.Fprintf(&b, "- task family `%s`; unit kinds %s\n", p.TaskFamily, list(p.UnitKinds))
		fmt.Fprintf(&b, "- %s\n", worldTreatment(p.ClosedWorld))
		fmt.Fprintf(&b, "- disposition `%s`; work packages %s\n", p.Disposition, list(p.WorkPackages))
		if p.Disposition != benchcore.DispositionRequired {
			fmt.Fprintf(&b, "- trigger: %s; rationale: %s\n", p.Trigger, p.Rationale)
		}
		fmt.Fprintf(&b, "- execution authorization `%s`, status `%s`", p.ExecutionAuthorization.Kind, p.ExecutionAuthorization.Status)
		if p.ExecutionAuthorization.Record != "" {
			fmt.Fprintf(&b, ", record %s", p.ExecutionAuthorization.Record)
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "- population: %d subjects, %d truth units, %d positives, %d negatives\n", p.Population.Subjects, p.Population.TruthUnits, p.Population.Positives, p.Population.Negatives)
		fmt.Fprintf(&b, "- supported scope: %s\n", p.SupportedScope)
		fmt.Fprintf(&b, "- corpus %s\n", identity(p.Corpus))
		fmt.Fprintf(&b, "- truth %s; per-unit provenance and authorship stay in the truth set this digest identifies\n", identity(p.Truth))
		if le := p.LegacyEvidence; le != nil {
			fmt.Fprintf(&b, "- legacy evidence `%s` from `%s`, %d cells, inventory digest `%s` (verified %t); migration evidence, not a preregistered result\n", le.Label, le.SourcePath, le.Cells, le.InventoryDigestClaimed, le.InventoryDigestVerified)
		}
		fmt.Fprintf(&b, "- scorer %s\n", identity(p.Scorer))
		fmt.Fprintf(&b, "- matching policy %s\n", identity(p.MatchingPolicy))
		fmt.Fprintf(&b, "- thresholds: recall at least %s, precision at least %s, unknown at most %s (closed world only). %s\n",
			plain(p.Thresholds.MinimumRecall), plain(p.Thresholds.MinimumPrecision), plain(p.Thresholds.MaximumUnknown), p.Thresholds.MarginRationale)
		if !p.CriteriaPublished() {
			b.WriteString("- the profile publishes no recall or precision floor above zero, so its engines grade no_criteria_published\n")
		}
		fmt.Fprintf(&b, "- minimum truth support: %d positives and %d negatives per unit kind. %s\n", p.MinimumTruthSupport.Positives, p.MinimumTruthSupport.Negatives, p.MinimumTruthSupport.Rationale)
		b.WriteString("\n| Engine | Track | Declared capabilities | Scored component provenance |\n| --- | --- | --- | --- |\n")
		for _, e := range p.RequiredEnrollment {
			track := e.Track
			if track == "" {
				track = benchcore.TrackUndeclared
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", ev.Names.Label(e.EngineID), track, list(e.DeclaredCapabilities), e.ScoredComponent.Provenance)
		}
		b.WriteString("\n")
		if c := p.Comparison; c != nil {
			fmt.Fprintf(&b, "- comparison plan: endpoints %s, noninferiority margin %s, superiority margin %s, family-wise confidence %s, %d resamples, seed %d, at least %d clusters, %s. %s\n",
				list(c.Endpoints), plain(c.NoninferiorityMargin), plain(c.SuperiorityMargin), plain(c.Confidence), c.Resamples, c.Seed, c.MinimumClusters, c.Multiplicity, c.Rationale)
		} else {
			b.WriteString("- no comparison plan is preregistered, so any comparison on this profile is descriptive and supports no claim\n")
		}
		if o := p.Operational; o != nil {
			conditions := []string{}
			for _, c := range o.Conditions {
				conditions = append(conditions, fmt.Sprintf("%s (%s, concurrency %d)", c.ID, c.Cache, c.Concurrency))
			}
			fmt.Fprintf(&b, "- operational protocol `%s`: workload %s, %d asset(s), conditions %s, %d repetitions, order %s seed %d, setup %s, metrics %s, %d criteria, %d budgeted metric(s), median interval at %s over %d resamples seed %d. %s\n",
				rep.profile(p.ID).Identities.OperationalProtocolDigest, identity(o.Workload), len(o.Assets), list(conditions), o.Repetitions, o.Order.Design, o.Order.Seed, o.Setup,
				list(o.Metrics), len(o.Criteria), len(o.Budget), plain(o.Analysis.Confidence), o.Analysis.Resamples, o.Analysis.Seed, o.Rationale)
			if requiresMeasurement(p) {
				b.WriteString("- the profile enters work package F, so closure needs a valid measurement set for every engine\n")
			}
		} else {
			b.WriteString("- no operational protocol is published, so performance is not measured on this profile\n")
		}
	}

	b.WriteString("\n## Scoring\n\n")
	b.WriteString("The core matches each normalized finding to truth units by subject, unit kind and identity, or an alternate identity the truth declares, and places every unit in exactly one state: true or false positive, true or false negative, unknown, unsupported, incomplete, execution failed or abstained. ")
	b.WriteString("Each unit kind has an end-to-end cell over every unit and an assessed-only cell over the kinds the engine declared; they are reported side by side and never pooled. ")
	b.WriteString("Recall is true positives over every labelled positive, so an unsupported positive is a miss end to end. Precision is true positives over true positives, false positives and unmatched findings.\n\n")
	b.WriteString("Validity is about the measurement: a scorecard is valid when every control suite passed when the core bound it. The grade is about the engine: `ungraded` for an invalid measurement, `no_criteria_published` without a recall or precision floor, `descriptive` below the minimum truth support, otherwise `pass` or `fail` against every unit kind's end-to-end cell.\n")

	b.WriteString("\n## Uncertainty\n\n")
	method := "Wilson score intervals at 95% on each cell's recall and precision"
	if len(ev.Reports) > 0 {
		im := ev.Reports[0].Report.IntervalMethod
		method = fmt.Sprintf("%s intervals at %s on each cell's recall and precision; %s", im.Method, plain(im.Confidence), im.Assumption)
	}
	fmt.Fprintf(&b, "- standalone reports: %s.\n", method)
	b.WriteString("- comparisons: a paired percentile bootstrap over subjects as clusters, with the profile plan's resamples, seed and Bonferroni-split confidence; a profile without a plan gets no interval-based claim.\n")
	b.WriteString("- performance: a percentile bootstrap interval on each median, with the protocol's resamples, seed and confidence, withheld with one completed run or too few resamples in a tail.\n")

	b.WriteString("\n## Control suites\n\n| Suite | Version | Work package | Fixture digest | Expected outcome digest |\n| --- | --- | --- | --- | --- |\n")
	for _, s := range m.Canonical().ControlSuites {
		fmt.Fprintf(&b, "| %s | %s | %s | `%s` | `%s` |\n", s.ID, s.Version, s.WorkPackage, s.FixtureDigest, s.ExpectedOutcomeDigest)
	}

	b.WriteString("\n## Revisions\n\n")
	for _, ref := range rep.Succession.Chain {
		fmt.Fprintf(&b, "- revision %d `%s`\n", ref.Revision, ref.Digest)
	}
	for _, r := range rep.Succession.Revisions {
		fmt.Fprintf(&b, "\nRevision %d: %s\n\n", r.Revision, r.Rationale)
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "- %s\n", c)
		}
	}
	if len(rep.Succession.ScopeReductions) > 0 {
		b.WriteString("\nScope reductions along the chain. Closing this revision does not close the scope an earlier revision declared:\n\n")
		for _, s := range rep.Succession.ScopeReductions {
			fmt.Fprintf(&b, "- %s\n", s)
		}
	}

	b.WriteString("\n## Limitations of the method\n\n")
	for _, l := range methodLimitations(m) {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return ev.Names.Neutralize(b.String())
}

func (r ClosureReport) profile(id string) ProfileStatus {
	for _, p := range r.Profiles {
		if p.ID == id {
			return p
		}
	}
	return ProfileStatus{}
}

// Validity renders the benchmark's own validity: control suites, succession, identity checks and the
// evidence state of every engine, with no engine grade, so the validity of the measurement is read
// apart from what it measured.
func Validity(ev Evaluation) string {
	rep := ev.Report
	var b strings.Builder
	b.WriteString("# Benchmark validity\n\n")
	fmt.Fprintf(&b, "Manifest `%s` revision %d `%s`; closure report `%s`. This document states whether the benchmark measured validly. Engine grades are in results.md and do not affect anything here.\n\n", rep.Manifest.ID, rep.Manifest.Revision, rep.Manifest.Digest, rep.ID)
	fmt.Fprintf(&b, "Closure: **%s**\n\n", rep.Closure)
	for _, r := range rep.Reasons {
		fmt.Fprintf(&b, "- %s\n", r)
	}

	b.WriteString("\n## Control suites\n\nRun by the closure evaluation itself; a caller cannot supply their results.\n\n| Suite | Version | Work package | Passed | Receipt digest |\n| --- | --- | --- | --- | --- |\n")
	for _, c := range rep.Controls {
		fmt.Fprintf(&b, "| %s | %s | %s | %t | `%s` |\n", c.ID, c.Version, c.WorkPackage, c.Passed, c.ReceiptDigest)
	}

	fmt.Fprintf(&b, "\n## Succession\n\nStatus: **%s**\n\n", rep.Succession.Status)
	for _, p := range rep.Succession.Problems {
		fmt.Fprintf(&b, "- %s\n", p)
	}

	b.WriteString("\n## Identity and evidence checks\n")
	for _, p := range rep.Profiles {
		fmt.Fprintf(&b, "\n### %s (%s)\n\n", p.ID, p.Disposition)
		fmt.Fprintf(&b, "- corpus %s; truth %s; scorer %s; matching policy %s\n", identity(p.Identities.Corpus), identity(p.Identities.Truth), identity(p.Identities.Scorer), identity(p.Identities.MatchingPolicy))
		fmt.Fprintf(&b, "- enrollment digest `%s`; truth set supplied %t; measurement required %t\n", p.Identities.EnrollmentDigest, p.TruthSupplied, p.RequiresMeasurement)
		b.WriteString("\n| Engine | Evidence | Reasons |\n| --- | --- | --- |\n")
		for _, e := range p.Engines {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", e.Label, e.Evidence, tableCell(strings.Join(e.Reasons, "; ")))
		}
	}

	b.WriteString("\n## Artefact problems\n\n")
	if len(rep.ArtefactProblems) == 0 {
		b.WriteString("None.\n")
	}
	for _, a := range rep.ArtefactProblems {
		fmt.Fprintf(&b, "- `%s`: %s\n", a.Path, a.Problem)
	}
	b.WriteString("\n## Limitations\n\nThe limitations of the method are listed once, in methodology.md.\n")
	return ev.Names.Neutralize(b.String())
}

// Results renders each engine's absolute result per profile, its failures, and the gaps that keep the
// manifest from closing. A failing grade is a valid result.
func Results(ev Evaluation) string {
	rep := ev.Report
	var b strings.Builder
	b.WriteString("# Engine results\n\n")
	b.WriteString("Each grade is an absolute result against the profile's published criteria, computed by the core from the engine's own observations. A failing grade is a valid result and does not affect the benchmark's validity. No overall winner is named.\n")
	for _, p := range rep.Profiles {
		fmt.Fprintf(&b, "\n## %s\n\nProfile status: **%s** (%s)\n\n", p.ID, p.Status, p.Disposition)
		b.WriteString("| Engine | Track | Evidence | Grade | Performance | Report |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, e := range p.Engines {
			perf := e.PerformanceStatus
			if e.PerformanceGrade != "" {
				perf += " (" + e.PerformanceGrade + ")"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", e.Label, e.Track, e.Evidence, e.Grade, perf, e.ReportID)
		}
		for _, e := range p.Engines {
			if len(e.Failures) == 0 {
				continue
			}
			fmt.Fprintf(&b, "\nFailures of %s:\n\n", e.Label)
			for _, f := range e.Failures {
				fmt.Fprintf(&b, "- %s\n", f)
			}
		}
	}
	b.WriteString("\n## Gaps\n\n")
	gaps := 0
	for _, wp := range rep.WorkPackages {
		if wp.Required && wp.Status == WorkPackageNotEntered {
			fmt.Fprintf(&b, "- required work package %s (%s) is not entered\n", wp.ID, wp.Summary)
			gaps++
		}
	}
	for _, p := range rep.Profiles {
		if !executed(p.Status) {
			fmt.Fprintf(&b, "- %s profile %s is %s\n", p.Disposition, p.ID, p.Status)
			gaps++
		}
	}
	if gaps == 0 {
		b.WriteString("None.\n")
	}
	return ev.Names.Neutralize(b.String())
}

// ClaimsDocument renders the claims guard's output for every comparison and the market-readiness
// statement.
func ClaimsDocument(ev Evaluation) string {
	rep := ev.Report
	var b strings.Builder
	b.WriteString("# Claims\n\n")
	b.WriteString(NoMarketClaim + "\n\n")
	b.WriteString("A comparative claim appears below only when the core reproduced the comparison from its reports, the comparison is complete, the profile preregistered its plan, and the difference cleared the plan's margin with a favored side that passes the absolute criteria.\n")
	if len(rep.Comparisons) == 0 {
		b.WriteString("\nNo comparison was supplied: no comparative claim.\n")
	}
	for _, c := range rep.Comparisons {
		fmt.Fprintf(&b, "\n## %s comparison on %s\n\nComparison `%s`, status %s, verified %t.\n\n", c.Mode, c.ProfileID, c.ID, c.Status, c.Verified)
		for _, cl := range c.Claims {
			fmt.Fprintf(&b, "- %s\n", cl.Text)
		}
	}
	return ev.Names.Neutralize(b.String())
}

// Summary renders the closure report for a reader.
func Summary(ev Evaluation) string {
	rep := ev.Report
	var b strings.Builder
	fmt.Fprintf(&b, "# Closure: %s revision %d\n\n", rep.Manifest.ID, rep.Manifest.Revision)
	fmt.Fprintf(&b, "Closure report `%s`; manifest digest `%s`.\n\n", rep.ID, rep.Manifest.Digest)
	fmt.Fprintf(&b, "Closure: **%s**\n\n", rep.Closure)
	for _, r := range rep.Reasons {
		fmt.Fprintf(&b, "- %s\n", r)
	}
	b.WriteString("\n| Profile | Disposition | Status | Engines |\n| --- | --- | --- | --- |\n")
	for _, p := range rep.Profiles {
		engines := []string{}
		for _, e := range p.Engines {
			s := e.Evidence
			if e.Quality != "" {
				s = e.Quality
			}
			engines = append(engines, e.Label+" "+s)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", p.ID, p.Disposition, p.Status, list(engines))
	}
	b.WriteString("\nThe mapping from each engine label to its enrollment identity is in closure-report.json.\n")
	return ev.Names.Neutralize(b.String())
}

func tableCell(s string) string {
	if s == "" {
		return "none"
	}
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}

// reproduction renders the exact commands and digests that rebuild every published document.
func reproduction(ev Evaluation, files bundleLayout, sourceDateEpoch *int64) string {
	rep := ev.Report
	var b strings.Builder
	b.WriteString("# Reproduction\n\n")
	b.WriteString("## Licensing and privacy limits\n\n")
	b.WriteString("Truth sets and normalized observations are not in this bundle: the manifest marks neither publishable. Each is identified below by the digest the core computes over its canonical form. Rebuilding a report needs those inputs under their own licence and privacy terms; checking the closure needs only the truth sets.\n\n")

	b.WriteString("## Build the core\n\n")
	b.WriteString("Each report below names the implementation commit its receipt recorded. Build the core at that commit:\n\n```bash\n")
	b.WriteString("git checkout COMMIT\ngo build -o synapse-benchcore ./cmd/synapse-benchcore\n")
	b.WriteString("go test -count=1 -run TestClosureManifestIsFrozen ./internal/usecase/benchcore/scabridge/\n```\n\n")
	b.WriteString("The freeze test recomputes the scorer digest from source and applies to the revision committed at that commit.\n\n")

	b.WriteString("## Check the manifest and the control suites\n\n```bash\n")
	fmt.Fprintf(&b, "synapse-benchcore digest -kind manifest -file %s   # %s\n", fileManifest, rep.Manifest.Digest)
	fmt.Fprintf(&b, "synapse-benchcore controls -manifest %s   # every suite passed: %t\n```\n\n", fileManifest, allPassed(rep.Controls))

	b.WriteString("## Rebuild each report\n\n")
	if len(ev.Reports)+len(ev.Inputs) == 0 {
		b.WriteString("No report was published.\n\n")
	}
	for _, r := range append(append([]PublishedReport(nil), ev.Reports...), ev.Inputs...) {
		c := r.Report.Scorecard
		fmt.Fprintf(&b, "### %s on %s\n\nImplementation commit `%s`.\n\n```bash\n", r.Label, r.ProfileID, r.Report.Receipt.ImplementationCommit)
		fmt.Fprintf(&b, "synapse-benchcore digest -kind truth -file TRUTH.json          # %s\n", c.Truth.Digest)
		fmt.Fprintf(&b, "synapse-benchcore digest -kind observations -file OBSERVATIONS.json   # %s\n", c.ObservationDigest)
		fmt.Fprintf(&b, "synapse-benchcore digest -kind receipt -file %s   # %s\n", files.receipt[r.Report.ID], c.RunStartReceiptDigest)
		measurements := ""
		if r.Report.Measurements != nil {
			measurements = " -measurements MEASUREMENTS.json"
		}
		fmt.Fprintf(&b, "synapse-benchcore scorecard -manifest %s -receipt %s -truth TRUTH.json -observations OBSERVATIONS.json%s > report.json\n", fileManifest, files.receipt[r.Report.ID], measurements)
		fmt.Fprintf(&b, "# report.json is byte-identical to %s, id %s\n```\n\n", files.report[r.Report.ID], r.Report.ID)
		if r.Report.Measurements != nil {
			fmt.Fprintf(&b, "MEASUREMENTS.json is the measurement set %s, built by `synapse-benchcore measure` from the operator's run files.\n\n", r.Report.Performance.MeasurementSetDigest)
		}
	}

	b.WriteString("## Check closure and the comparisons\n\n")
	b.WriteString("Place each profile's truth set in `artefacts/truth/` and run:\n\n```bash\n")
	fmt.Fprintf(&b, "synapse-benchcore closure -manifest %s -artefacts artefacts > closure-report.json\n", fileManifest)
	fmt.Fprintf(&b, "# closure %s, id %s; exit 0 when closed and 3 when blocked\n```\n\n", rep.Closure, rep.ID)
	b.WriteString("The closure command recomputes every published comparison from its reports and the truth set and refuses one that differs. ")
	if !rebuildable(rep) {
		b.WriteString("Artefacts with problems and invalid reports are not published, so the closure report rebuilt from this bundle differs from closure-report.json and has another id.\n\n")
	} else {
		b.WriteString("The rebuilt closure report is byte-identical to closure-report.json.\n\n")
	}

	b.WriteString("## Rebuild this bundle\n\n```bash\n")
	epoch := "0"
	if sourceDateEpoch != nil {
		epoch = strconv.FormatInt(*sourceDateEpoch, 10)
	}
	fmt.Fprintf(&b, "SOURCE_DATE_EPOCH=%s synapse-benchcore publish -manifest %s -artefacts artefacts -tar bundle.tar\n```\n\n", epoch, fileManifest)
	b.WriteString("Every member carries that modification time and no other timestamp. SHA256SUMS lists the digest of every other file in the bundle.\n")
	return ev.Names.Neutralize(b.String())
}

// rebuildable reports whether the bundle's own artefacts reproduce the closure report: nothing the
// evaluation refused was dropped from publication.
func rebuildable(rep ClosureReport) bool {
	if len(rep.ArtefactProblems) > 0 {
		return false
	}
	for _, p := range rep.Profiles {
		for _, e := range p.Engines {
			if e.Evidence == EvidenceInvalid {
				return false
			}
		}
	}
	return true
}

func allPassed(controls []ControlResult) bool {
	for _, c := range controls {
		if !c.Passed {
			return false
		}
	}
	return len(controls) > 0
}
