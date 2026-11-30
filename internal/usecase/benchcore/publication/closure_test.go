package publication

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

func digestOf(t *testing.T, m benchcore.ClosureManifest) string {
	t.Helper()
	d, err := benchcore.DigestManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// successor returns a revision 2 of prev, edited by edit, with the given change lines.
func successor(t *testing.T, prev benchcore.ClosureManifest, changes []string, edit func(*benchcore.ClosureManifest)) benchcore.ClosureManifest {
	t.Helper()
	next := prev
	next.Profiles = append([]benchcore.Profile(nil), prev.Profiles...)
	for i := range next.Profiles {
		next.Profiles[i].RequiredEnrollment = append([]benchcore.Enrollment(nil), prev.Profiles[i].RequiredEnrollment...)
	}
	next.Lanes = append([]benchcore.Lane(nil), prev.Lanes...)
	next.WorkPackages = map[string]benchcore.WorkPackage{}
	for k, v := range prev.WorkPackages {
		next.WorkPackages[k] = v
	}
	next.Revision = prev.Revision + 1
	next.Supersedes = &benchcore.Succession{Revision: prev.Revision, Digest: digestOf(t, prev), ScopeChangeRationale: "fixture change", Changes: changes}
	edit(&next)
	return next
}

// reidentify recomputes a report's content address, as anyone can: ids are digests, not signatures.
// It fails the test if ValidateReport refuses the result, so the case reaches the closure's own truth
// check.
func reidentify(t *testing.T, m benchcore.ClosureManifest, r benchcore.Report) benchcore.Report {
	t.Helper()
	r.ID = ""
	encoded, err := benchmark.CanonicalJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	r.ID = benchmark.SHA256Digest(encoded)
	if err := benchcore.ValidateReport(m, r); err != nil {
		t.Fatalf("the forged report does not pass ValidateReport: %v", err)
	}
	return r
}

func reportPath(engine string) string { return DirReports + "/" + engine + ".json" }

func truthArtefact(t *testing.T) artefactSet {
	return artefactSet{DirTruth + "/truth.json": asJSON(t, fixtureTruth())}
}

// closable returns a manifest that can close and the artefacts that close it: one passing and one failing
// engine, with the truth set.
func closable(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
	t.Helper()
	m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
	a := truthArtefact(t)
	a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
	a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", missesHalf()))
	return m, a
}

func hasReason(reasons []string, part string) bool {
	for _, r := range reasons {
		if strings.Contains(r, part) {
			return true
		}
	}
	return false
}

func engineStatus(t *testing.T, ev Evaluation, profile, engine string) EngineStatus {
	t.Helper()
	for _, p := range ev.Report.Profiles {
		if p.ID != profile {
			continue
		}
		for _, e := range p.Engines {
			if e.EngineID == engine {
				return e
			}
		}
	}
	t.Fatalf("no engine %s on %s", engine, profile)
	return EngineStatus{}
}

// TestAQualityFailureIsAValidResult: one engine passes and one fails its recall floor. The failure is
// reported with the criterion it missed, the profile is failed_quality, and closure is not blocked by it.
func TestAQualityFailureIsAValidResult(t *testing.T) {
	m, a := closable(t)
	ev := evaluateOK(t, m, a)
	if ev.Report.Closure != ClosureClosed || len(ev.Report.Reasons) != 0 {
		t.Fatalf("closure %s reasons %v problems %v", ev.Report.Closure, ev.Report.Reasons, ev.Report.ArtefactProblems)
	}
	if p := ev.Report.profile(fixtureProfile); p.Status != StatusFailedQuality {
		t.Fatalf("profile status %s", p.Status)
	}
	beta := engineStatus(t, ev, fixtureProfile, "beta")
	if beta.Evidence != EvidenceValid || beta.Quality != StatusFailedQuality || beta.Grade != benchcore.GradeFail || !hasReason(beta.Failures, "minimum_recall") {
		t.Fatalf("beta %+v", beta)
	}
	acme := engineStatus(t, ev, fixtureProfile, "acme-scan")
	if acme.Quality != StatusPassed || len(acme.Failures) != 0 {
		t.Fatalf("acme %+v", acme)
	}
	if len(ev.Reports) != 2 || ev.Report.ID == "" || ev.Report.Succession.Status != SuccessionVerified {
		t.Fatalf("reports %d id %q succession %+v", len(ev.Reports), ev.Report.ID, ev.Report.Succession)
	}
}

// TestClosureBlocks covers each condition that blocks closure, and checks that each blocks for the
// stated reason and with the stated profile and engine status.
func TestClosureBlocks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		setup    func(t *testing.T) (benchcore.ClosureManifest, artefactSet)
		reason   string
		profile  string // expected profile status, if set
		evidence string // expected beta evidence on the fixture profile, if set
	}{
		{name: "missing required profile evidence", reason: "required profile " + fixtureProfile + " is not_executed", profile: StatusNotExecuted, evidence: EvidenceNotExecuted,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				delete(a, reportPath("beta"))
				return m, a
			}},
		{name: "unauthorized required profile", reason: "required profile " + labProfile + " is blocked",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m := fixtureManifest(t, "acme-scan", "beta")
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "evidence for an unauthorized profile", reason: "required profile " + labProfile + " is invalid",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m := fixtureManifest(t, "acme-scan", "beta")
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				a[DirReports+"/lab.json"] = asJSON(t, buildReport(t, m, labProfile, "acme-scan", "run-lab", perfect()))
				a[DirTruth+"/lab.json"] = asJSON(t, truthFor(labProfile))
				return m, a
			}},
		{name: "wrong manifest digest", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				other := m
				other.Claim = "a claim written after the run"
				a[reportPath("beta")] = asJSON(t, buildReport(t, other, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "post-run capability change in place", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				changed := m
				changed.Profiles = append([]benchcore.Profile(nil), m.Profiles...)
				changed.Profiles[0].RequiredEnrollment = []benchcore.Enrollment{enrollment("acme-scan"), enrollment("beta")}
				changed.Profiles[0].RequiredEnrollment[1].DeclaredCapabilities = nil
				return changed, a
			}},
		{name: "post-run enrollment change in a successor", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				next := successor(t, m, []string{"profile " + fixtureProfile + " enrollment of beta moves to track tuned"}, func(n *benchcore.ClosureManifest) {
					n.Profiles[0].RequiredEnrollment[1].Track = "tuned"
				})
				a[DirManifests+"/r1.json"] = asJSON(t, m)
				return next, a
			}},
		{name: "undisclosed required to optional downgrade", reason: "does not validly succeed revision 1",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev := fixtureManifest(t, "acme-scan", "beta")
				next := successor(t, prev, []string{"lane lab moves to a later quarter"}, func(n *benchcore.ClosureManifest) {
					n.Profiles[1].Disposition, n.Profiles[1].Trigger, n.Profiles[1].Rationale = benchcore.DispositionOptional, "lab authorized", "no lab yet"
					n.Lanes[1].Disposition = benchcore.DispositionOptional
				})
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
				a[DirManifests+"/r1.json"] = asJSON(t, prev)
				return next, a
			}},
		{name: "undisclosed work package downgrade", reason: "makes work package B not required without a change line",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev, a := closable(t)
				next := successor(t, prev, []string{"unrelated wording"}, func(n *benchcore.ClosureManifest) {
					n.WorkPackages["B"] = benchcore.WorkPackage{Summary: "package B", Required: false}
				})
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
				a[DirManifests+"/r1.json"] = asJSON(t, prev)
				return next, a
			}},
		{name: "predecessor not supplied", reason: "that revision 2 supersedes was not supplied",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev, a := closable(t)
				next := successor(t, prev, []string{"no scope change"}, func(*benchcore.ClosureManifest) {})
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
				return next, a
			}},
		{name: "failed control suite", reason: "control suite " + benchcore.ControlKnownOutcome + "@1 did not pass", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
				m.ControlSuites[0].ExpectedOutcomeDigest = "sha256:another-expectation"
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "no control suite", reason: "names no control suite",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
				m.ControlSuites = nil
				m.Profiles[0].WorkPackages = append(m.Profiles[0].WorkPackages, "D")
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "required work package not entered", reason: "required work package F is not entered",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, _ := closable(t)
				m.WorkPackages["F"] = benchcore.WorkPackage{Summary: "package F", Required: true}
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "truth set not supplied", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				delete(a, DirTruth+"/truth.json")
				return m, a
			}},
		{name: "tampered report", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				r := buildReport(t, m, fixtureProfile, "beta", "run-b", missesHalf())
				r.Scorecard.EngineGrade = benchcore.GradePass
				r.Assessment.Grade = benchcore.GradePass
				a[reportPath("beta")] = asJSON(t, r)
				return m, a
			}},
		{name: "renamed subject with a recomputed id", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				r := buildReport(t, m, fixtureProfile, "beta", "run-b", missesHalf())
				r.Subjects = append([]benchcore.SubjectCells(nil), r.Subjects...)
				r.Subjects[0].SubjectID = "s99"
				a[reportPath("beta")] = asJSON(t, reidentify(t, m, r))
				return m, a
			}},
		{name: "two runs of one engine", reason: "required profile " + fixtureProfile + " is invalid", profile: StatusInvalid, evidence: EvidenceInvalid,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				a[reportPath("beta-rerun")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b2", perfect()))
				return m, a
			}},
		{name: "unexpected file", reason: "artefact notes.txt",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				a["notes.txt"] = []byte("x")
				return m, a
			}},
		{name: "non-JSON file in an artefact directory", reason: "artefact reports/notes.txt",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				a["reports/notes.txt"] = []byte("x")
				return m, a
			}},
		{name: "report at an unclean path", reason: "artefact reports/./beta.json",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				a["reports/./beta.json"] = a[reportPath("beta")]
				delete(a, reportPath("beta"))
				return m, a
			}},
		{name: "report of an unenrolled engine", reason: "which profile " + fixtureProfile + " does not enroll",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				wider := withoutLab(fixtureManifest(t, "acme-scan", "beta", "gamma"))
				a[reportPath("gamma")] = asJSON(t, buildReport(t, wider, fixtureProfile, "gamma", "run-g", perfect()))
				return m, a
			}},
		{name: "required lane holding an optional profile", reason: "required lane lab holds profile " + labProfile + ", which is blocked",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m := fixtureManifest(t, "acme-scan", "beta")
				m.Profiles[1].Disposition, m.Profiles[1].Trigger, m.Profiles[1].Rationale = benchcore.DispositionOptional, "a lab is authorized", "no lab yet"
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "required lane with no profile", reason: "required lane empty names no profile",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, _ := closable(t)
				m.Lanes = append(m.Lanes, benchcore.Lane{ID: "empty", Disposition: benchcore.DispositionRequired, AuthorizationStatus: benchcore.AuthorizationNone})
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
				return m, a
			}},
		{name: "undisclosed lane removal", reason: "removes or downgrades lane lab without a change line naming lane lab",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev := fixtureManifest(t, "acme-scan", "beta")
				next := successor(t, prev, []string{"profile " + labProfile + " required to optional: collaborator review wording"}, func(n *benchcore.ClosureManifest) {
					n.Profiles[1].Disposition, n.Profiles[1].Trigger, n.Profiles[1].Rationale = benchcore.DispositionOptional, "a lab is authorized", "no lab yet"
					n.Lanes = n.Lanes[:1]
				})
				a := truthArtefact(t)
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
				a[DirManifests+"/r1.json"] = asJSON(t, prev)
				return next, a
			}},
		{name: "undisclosed engine removal", reason: "removes an engine, a capability or a work package from profile " + fixtureProfile,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev, a := closable(t)
				next := successor(t, prev, []string{"typo fixes"}, func(n *benchcore.ClosureManifest) {
					n.Profiles[0].RequiredEnrollment = n.Profiles[0].RequiredEnrollment[:1]
				})
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				delete(a, reportPath("beta"))
				a[DirManifests+"/r1.json"] = asJSON(t, prev)
				return next, a
			}},
		{name: "undisclosed work package removal from a profile", reason: "removes an engine, a capability or a work package from profile " + fixtureProfile,
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				prev, a := closable(t)
				next := successor(t, prev, []string{"typo fixes"}, func(n *benchcore.ClosureManifest) {
					n.Profiles[0].WorkPackages = []string{"A", "B", "C", "E"}
					n.WorkPackages["G"] = benchcore.WorkPackage{Summary: "package G", Required: false}
				})
				a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
				a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
				a[DirManifests+"/r1.json"] = asJSON(t, prev)
				return next, a
			}},
		{name: "stray manifest", reason: "is not in the succession chain",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				other := m
				other.ManifestID = "another"
				a[DirManifests+"/other.json"] = asJSON(t, other)
				return m, a
			}},
		{name: "foreign truth set", reason: "is not the one any profile of this manifest froze",
			setup: func(t *testing.T) (benchcore.ClosureManifest, artefactSet) {
				m, a := closable(t)
				truth := fixtureTruth()
				truth.Version = "2"
				a[DirTruth+"/other.json"] = asJSON(t, truth)
				return m, a
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, a := tc.setup(t)
			ev := evaluateOK(t, m, a)
			if ev.Report.Closure != ClosureBlocked {
				t.Fatalf("closure %s, want blocked", ev.Report.Closure)
			}
			if !hasReason(ev.Report.Reasons, tc.reason) {
				t.Fatalf("reasons %v lack %q", ev.Report.Reasons, tc.reason)
			}
			if tc.profile != "" {
				if got := ev.Report.profile(fixtureProfile).Status; got != tc.profile {
					t.Fatalf("profile status %s, want %s", got, tc.profile)
				}
			}
			if tc.evidence != "" {
				if got := engineStatus(t, ev, fixtureProfile, "beta"); got.Evidence != tc.evidence || len(got.Reasons) == 0 {
					t.Fatalf("beta %+v, want %s with reasons", got, tc.evidence)
				}
			}
		})
	}
}

// TestADisclosedDowngradeClosesTheReducedScopeOnly: a revision that downgrades the lab profile with a
// change line naming it may close, and the closure report lists the reduction, so the reduced scope is
// never read as the original one.
func TestADisclosedDowngradeClosesTheReducedScopeOnly(t *testing.T) {
	prev := fixtureManifest(t, "acme-scan", "beta")
	next := successor(t, prev, []string{"profile " + labProfile + " required to optional: no lab before the cutoff", "lane lab required to optional"}, func(n *benchcore.ClosureManifest) {
		n.Profiles[1].Disposition, n.Profiles[1].Trigger, n.Profiles[1].Rationale = benchcore.DispositionOptional, "a lab is authorized", "no lab before the cutoff"
		n.Lanes[1].Disposition = benchcore.DispositionOptional
	})
	a := truthArtefact(t)
	a[reportPath("acme")] = asJSON(t, buildReport(t, next, fixtureProfile, "acme-scan", "run-a", perfect()))
	a[reportPath("beta")] = asJSON(t, buildReport(t, next, fixtureProfile, "beta", "run-b", perfect()))
	a[DirManifests+"/r1.json"] = asJSON(t, prev)
	ev := evaluateOK(t, next, a)
	if ev.Report.Closure != ClosureClosed {
		t.Fatalf("closure %s: %v", ev.Report.Closure, ev.Report.Reasons)
	}
	s := ev.Report.Succession
	if s.Status != SuccessionVerified || len(s.Chain) != 2 || s.Chain[0].Revision != 1 || len(ev.Predecessors) != 1 {
		t.Fatalf("succession %+v", s)
	}
	if !hasReason(s.ScopeReductions, "downgrades profile "+labProfile+" from required to optional") || !hasReason(s.ScopeReductions, "downgrades lane lab") {
		t.Fatalf("scope reductions %v", s.ScopeReductions)
	}
	if lab := ev.Report.profile(labProfile); lab.Status != StatusBlocked || lab.Disposition != benchcore.DispositionOptional {
		t.Fatalf("an optional profile is still reported: %+v", lab)
	}
	if !strings.Contains(Methodology(ev), "Closing this revision does not close the scope an earlier revision declared") {
		t.Fatal("the methodology does not disclose the reduction")
	}
}

// TestCommittedRevisionsFormAVerifiedChain: the committed revisions 1 to 4 verify as one chain, and the
// current revision is blocked by its unentered work packages and its unexecuted profile.
func TestCommittedRevisionsFormAVerifiedChain(t *testing.T) {
	a := artefactSet{}
	var current benchcore.ClosureManifest
	for r := 1; r <= 4; r++ {
		data := readCommitted(t, r)
		if r < 4 {
			a[DirManifests+"/v"+string(rune('0'+r))+".json"] = data
			continue
		}
		m, err := benchcore.DecodeManifest(strings.NewReader(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		current = m
	}
	ev := evaluateOK(t, current, a)
	if ev.Report.Succession.Status != SuccessionVerified || len(ev.Report.Succession.Chain) != 4 {
		t.Fatalf("succession %+v", ev.Report.Succession)
	}
	if ev.Report.Closure != ClosureBlocked || !hasReason(ev.Report.Reasons, "required work package E is not entered") ||
		!hasReason(ev.Report.Reasons, "required profile sca.component-advisory.v1 is not_executed") {
		t.Fatalf("closure %s reasons %v", ev.Report.Closure, ev.Report.Reasons)
	}
	for _, c := range ev.Report.Controls {
		if !c.Passed {
			t.Fatalf("control %s failed", c.ID)
		}
	}
}

// TestTruthLayoutRefusesARenamedSubject: a report whose subject was renamed, or whose subject is listed
// twice, is refused even before its id is checked.
func TestTruthLayoutRefusesARenamedSubject(t *testing.T) {
	m, _ := closable(t)
	r := buildReport(t, m, fixtureProfile, "beta", "run-b", perfect())
	profile, _ := m.Profile(fixtureProfile)
	if problems := truthLayoutProblems(profile, fixtureTruth(), r); len(problems) != 0 {
		t.Fatalf("a faithful report: %v", problems)
	}
	renamed := r
	renamed.Subjects = append([]benchcore.SubjectCells(nil), r.Subjects...)
	renamed.Subjects[0].SubjectID = "elsewhere"
	if problems := truthLayoutProblems(profile, fixtureTruth(), renamed); !hasReason(problems, "subject cells do not place") {
		t.Fatalf("renamed subject: %v", problems)
	}
	duplicated := r
	duplicated.Subjects = append(append([]benchcore.SubjectCells(nil), r.Subjects...), r.Subjects[0])
	if problems := truthLayoutProblems(profile, fixtureTruth(), duplicated); !hasReason(problems, "is listed twice") {
		t.Fatalf("duplicated subject: %v", problems)
	}
	raised := r
	raised.Scorecard.TruthSupport = []benchcore.KindSupport{{UnitKind: fixtureKind, Positives: 999, Negatives: 999}}
	if problems := truthLayoutProblems(profile, fixtureTruth(), raised); !hasReason(problems, "truth support differs") {
		t.Fatalf("raised support: %v", problems)
	}
}

// TestAProfileEnteringFNeedsMeasurements: a profile that enters work package F with an operational
// protocol cannot close on reports that carry no measurement set.
func TestAProfileEnteringFNeedsMeasurements(t *testing.T) {
	m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
	m.WorkPackages["F"] = benchcore.WorkPackage{Summary: "package F", Required: true}
	m.Profiles[0].WorkPackages = append(m.Profiles[0].WorkPackages, "F")
	m.Profiles[0].Operational = &benchcore.OperationalProtocol{
		Workload:    benchcore.Identity{ID: "corpus", Digest: "sha256:corpus"},
		Conditions:  []benchcore.Condition{{ID: "cold", Cache: benchcore.CacheCold, Concurrency: 1, Definition: "caches emptied"}},
		Repetitions: 3, Order: benchcore.OrderPolicy{Design: benchcore.OrderFixed}, Setup: benchcore.SetupExcluded,
		Metrics: []string{benchcore.MetricWallMillis}, Analysis: benchcore.OperationalAnalysis{Confidence: 0.95, Resamples: 1000, Seed: 1}, Rationale: "fixture",
	}
	a := truthArtefact(t)
	a[reportPath("acme")] = asJSON(t, buildReport(t, m, fixtureProfile, "acme-scan", "run-a", perfect()))
	a[reportPath("beta")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b", perfect()))
	ev := evaluateOK(t, m, a)
	p := ev.Report.profile(fixtureProfile)
	if ev.Report.Closure != ClosureBlocked || p.Status != StatusInvalid || !p.RequiresMeasurement {
		t.Fatalf("closure %s profile %+v", ev.Report.Closure, p)
	}
	if e := engineStatus(t, ev, fixtureProfile, "beta"); !hasReason(e.Reasons, "carries no measurement set") {
		t.Fatalf("beta %+v", e)
	}
}

// TestClosureReportIsDeterministic: the same artefacts in any order, under any file names, give the same
// closure report and id.
func TestClosureReportIsDeterministic(t *testing.T) {
	m, a := closable(t)
	first := evaluateOK(t, m, a)
	renamed := artefactSet{}
	for p, d := range a {
		renamed[strings.Replace(p, ".json", "-copy.json", 1)] = d
	}
	list := renamed.list()
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		list[i], list[j] = list[j], list[i]
	}
	second, err := Evaluate(m, list)
	if err != nil {
		t.Fatal(err)
	}
	if first.Report.ID != second.Report.ID || string(asJSON(t, first.Report)) != string(asJSON(t, second.Report)) {
		t.Fatal("the closure report depends on artefact order or names")
	}
}

// TestEvaluateRefusesUnsafeNames: an enrolled identity too short to tell apart from prose, or one the
// neutral labels contain, is refused before anything is generated.
func TestEvaluateRefusesUnsafeNames(t *testing.T) {
	for _, engines := range [][]string{{"ab", "beta"}, {"engine", "beta"}, {"engine-2", "beta"}} {
		m := withoutLab(fixtureManifest(t, engines...))
		if _, err := Evaluate(m, nil); err == nil {
			t.Errorf("engines %v were accepted", engines)
		}
	}
}

// TestReproductionPromisesOnlyWhatRebuilds: with an invalid report dropped from publication, the
// reproduction document does not promise a byte-identical closure report, and the rebuild indeed differs.
func TestReproductionPromisesOnlyWhatRebuilds(t *testing.T) {
	m, a := closable(t)
	a[reportPath("beta-rerun")] = asJSON(t, buildReport(t, m, fixtureProfile, "beta", "run-b2", perfect()))
	ev := evaluateOK(t, m, a)
	b, err := BuildBundle(ev, BundleInput{ManifestData: asJSON(t, m)})
	if err != nil {
		t.Fatal(err)
	}
	again := truthArtefact(t)
	var doc string
	for _, f := range b.Files {
		if rest, ok := strings.CutPrefix(f.Path, dirArtefacts+"/"); ok {
			again[rest] = f.Data
		}
		if f.Path == fileReproduction {
			doc = string(f.Data)
		}
	}
	if strings.Contains(doc, "byte-identical to closure-report.json") || !strings.Contains(doc, "differs from closure-report.json") {
		t.Fatalf("reproduction:\n%s", doc)
	}
	if evaluateOK(t, m, again).Report.ID == ev.Report.ID {
		t.Fatal("the rebuild was expected to differ")
	}
}

func TestEvaluateRefusesAnInvalidManifest(t *testing.T) {
	m, a := closable(t)
	m.SchemaVersion = "other"
	if _, err := Evaluate(m, a.list()); err == nil {
		t.Fatal("an invalid manifest was evaluated")
	}
}
