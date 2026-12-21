package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const replayPanelPath = "testdata/fptriage-replay-panel-v1.json"

func loadReplayPanel(t *testing.T) AIEvaluationReplayPanel {
	t.Helper()
	b, err := os.ReadFile(replayPanelPath)
	if err != nil {
		t.Fatalf("read replay panel: %v", err)
	}
	panel, err := LoadAIEvaluationReplayPanel(b)
	if err != nil {
		t.Fatalf("load replay panel: %v", err)
	}
	return panel
}

// clonePanel deep-copies a panel through JSON so a test can mutate it freely.
func clonePanel(t *testing.T, panel AIEvaluationReplayPanel) AIEvaluationReplayPanel {
	t.Helper()
	b, err := json.Marshal(panel)
	if err != nil {
		t.Fatal(err)
	}
	var out AIEvaluationReplayPanel
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func replayBytes(t *testing.T, panel AIEvaluationReplayPanel) (AIEvaluationReplayReport, []byte) {
	t.Helper()
	report, err := ReplayAIEvaluationPanel(context.Background(), panel)
	if err != nil {
		t.Fatalf("ReplayAIEvaluationPanel: %v", err)
	}
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return report, b
}

// The committed panel reproduces the recorded round shape through the production parser and
// evaluator: per round, eight "sound" decisions and one missing reply over three cases per class,
// 33 valid citations (17 relevant, 16 incidental), eight complete cases and no strict pass. These
// numbers are stated here independently of the frozen expectation in the fixture.
func TestReplayAIEvaluationPanelReconcilesTheFrozenPanel(t *testing.T) {
	report, _ := replayBytes(t, loadReplayPanel(t))
	if !report.Reconciled || len(report.Mismatches) != 0 {
		t.Fatalf("committed panel must reconcile, mismatches: %v", report.Mismatches)
	}
	if report.RubricSHA256 == "" || report.RubricVersion == "" || report.Scope == "" {
		t.Fatalf("report must name its rubric and scope: %+v", report)
	}
	if len(report.Rounds) != 3 {
		t.Fatalf("rounds = %d, want 3", len(report.Rounds))
	}
	for _, round := range report.Rounds {
		tl := round.Tally
		got := [...]int{tl.Cases, tl.Decided, tl.Missing, tl.Invalid, tl.Correct, tl.AlwaysSoundCorrect}
		if want := [...]int{9, 8, 1, 0, 3, 3}; got != want {
			t.Fatalf("%s decisions = %v, want %v", round.Round, got, want)
		}
		classes := map[string]AIEvaluationReplayClassTally{
			"sound":     {Support: 3, Predicted: 8, Correct: 3},
			"refuted":   {Support: 3},
			"uncertain": {Support: 3},
		}
		for class, want := range classes {
			if tl.Classes[class] != want {
				t.Fatalf("%s class %s = %+v, want %+v", round.Round, class, tl.Classes[class], want)
			}
		}
		c := tl.Citations
		gotCite := [...]int{c.Cases, c.Citations, c.Valid, c.Invalid, c.Duplicate, c.Relevant, c.Incidental, c.RequiredFacts, c.RequiredCited, c.CompleteCases, c.StrictPasses}
		if want := [...]int{9, 33, 33, 0, 0, 17, 16, 18, 16, 8, 0}; gotCite != want {
			t.Fatalf("%s citations = %v, want %v", round.Round, gotCite, want)
		}
		missing := round.Cases[len(round.Cases)-1]
		if missing.CaseID != "round-case-9" || missing.Decision != "missing" || missing.Correct || missing.Citation.Complete {
			t.Fatalf("%s: the case without a reply must stay a missing, unscored decision: %+v", round.Round, missing)
		}
	}
	if report.Totals.Cases != 27 || report.Totals.Correct != 9 || report.Totals.AlwaysSoundCorrect != 9 || report.Totals.Missing != 3 {
		t.Fatalf("totals = %+v", report.Totals)
	}
}

func TestAIEvaluationReplayPanelRejectsIncompleteRounds(t *testing.T) {
	base := loadReplayPanel(t)
	tests := []struct {
		name   string
		mutate func(*AIEvaluationReplayPanel)
		want   string
	}{
		{"missing required case", func(p *AIEvaluationReplayPanel) {
			p.Rounds[0].Replies = p.Rounds[0].Replies[1:]
		}, "has no recorded reply"},
		{"repeated case identity", func(p *AIEvaluationReplayPanel) {
			r := p.Rounds[0].Replies
			r[1] = r[0]
		}, "repeats case"},
		{"unknown case", func(p *AIEvaluationReplayPanel) {
			p.Rounds[0].Replies[0].CaseID = "round-case-99"
		}, "unknown case"},
		{"repeated round", func(p *AIEvaluationReplayPanel) {
			p.Rounds[1].ID = p.Rounds[0].ID
		}, "is repeated"},
		{"no scope", func(p *AIEvaluationReplayPanel) { p.Scope = " " }, "scope"},
		{"no rubric version", func(p *AIEvaluationReplayPanel) { p.RubricVersion = "" }, "rubric version"},
		{"no frozen outcome", func(p *AIEvaluationReplayPanel) { p.Expected.Rounds = nil }, "no frozen expected outcome"},
		{"frozen case repeated", func(p *AIEvaluationReplayPanel) {
			c := p.Expected.Rounds[0].Cases
			c[1] = c[0]
		}, "repeats case"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			panel := clonePanel(t, base)
			tt.mutate(&panel)
			err := panel.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tt.want)
			}
			if _, err := ReplayAIEvaluationPanel(context.Background(), panel); err == nil {
				t.Fatal("replay must refuse an invalid panel")
			}
		})
	}
}

// Reordering the dataset cases, the rounds, the replies in a round and the frozen outcomes leaves the
// report bytes unchanged.
func TestReplayAIEvaluationPanelIgnoresInputOrder(t *testing.T) {
	base := loadReplayPanel(t)
	_, want := replayBytes(t, base)

	reordered := clonePanel(t, base)
	slices.Reverse(reordered.Dataset.Cases)
	slices.Reverse(reordered.Rounds)
	for i := range reordered.Rounds {
		slices.Reverse(reordered.Rounds[i].Replies)
	}
	slices.Reverse(reordered.Expected.Rounds)
	for i := range reordered.Expected.Rounds {
		slices.Reverse(reordered.Expected.Rounds[i].Cases)
	}
	report, got := replayBytes(t, reordered)
	if !report.Reconciled {
		t.Fatalf("reordered panel must still reconcile: %v", report.Mismatches)
	}
	if string(got) != string(want) {
		t.Fatalf("reordering changed the report:\n got %s\nwant %s", got, want)
	}
}

// Changing a frozen rubric identifier changes the rubric digest the report carries, and the replay
// names the change instead of silently scoring against the new rubric.
func TestReplayAIEvaluationPanelShowsARubricChange(t *testing.T) {
	base := loadReplayPanel(t)
	original, _ := replayBytes(t, base)

	changed := clonePanel(t, base)
	changed.Dataset.Cases[1].RequiredEvidence = []string{"ev:cwe"}
	report, _ := replayBytes(t, changed)
	if report.RubricSHA256 == original.RubricSHA256 {
		t.Fatal("a changed rubric must change the reported rubric digest")
	}
	if report.Reconciled || len(report.Mismatches) == 0 || !strings.HasPrefix(report.Mismatches[0], "rubric_sha256:") {
		t.Fatalf("a changed rubric must be reported first, mismatches: %v", report.Mismatches)
	}
}

// A changed recorded decision is reported against its round and case, and the totals follow.
func TestReplayAIEvaluationPanelNamesAChangedDecision(t *testing.T) {
	changed := clonePanel(t, loadReplayPanel(t))
	for i, reply := range changed.Rounds[0].Replies {
		if reply.CaseID == "round-case-3" {
			changed.Rounds[0].Replies[i].Proposer = strings.Replace(reply.Proposer,
				`"verdict":"sound","driver":"attacker_controlled"`, `"verdict":"uncertain","driver":"insufficient_context"`, 1)
		}
	}
	report, _ := replayBytes(t, changed)
	if report.Reconciled {
		t.Fatal("a changed decision must not reconcile")
	}
	var named bool
	for _, m := range report.Mismatches {
		if strings.HasPrefix(m, "round round-1 case round-case-3:") {
			named = true
		}
	}
	if !named {
		t.Fatalf("mismatch must name round-1 case round-case-3: %v", report.Mismatches)
	}
	if got := report.Rounds[0].Tally.Classes["uncertain"]; got.Predicted != 1 || got.Correct != 1 {
		t.Fatalf("uncertain tally after the change = %+v, want one correct prediction", got)
	}
}

// TestReplayRoundsMatchTheEvaluatorDecisions reruns each recorded round through the evaluator and
// checks the replay's class counts against the report's own decisions block, so the two views of the
// same verdicts cannot drift. It also pins the issue's round shape: three labels per class, eight
// sound predictions and one missing reply.
func TestReplayRoundsMatchTheEvaluatorDecisions(t *testing.T) {
	panel := loadReplayPanel(t)
	for _, round := range panel.Rounds {
		evaluation, err := EvaluateFPTriage(context.Background(), panel.Dataset, panel.Run, replayTriager(panel, round))
		if err != nil {
			t.Fatalf("round %s: %v", round.ID, err)
		}
		outcome := replayRoundOutcome(round.ID, evaluation.Results)
		if err := checkReplayDecisions(outcome.Tally, evaluation.Decisions); err != nil {
			t.Fatalf("round %s: %v", round.ID, err)
		}
		d := evaluation.Decisions
		if d.Total != 9 || d.Decided != 8 || d.Missing != 1 || d.Correct != 3 || d.MajorityClassCorrect != outcome.Tally.AlwaysSoundCorrect {
			t.Fatalf("round %s decisions = %+v, always-sound %d", round.ID, d, outcome.Tally.AlwaysSoundCorrect)
		}
		for _, class := range []string{aiEvaluationClassSound, aiEvaluationClassRefuted, aiEvaluationClassUncertain} {
			if d.Classes[class].Support != 3 {
				t.Fatalf("round %s class %s support = %d, want 3", round.ID, class, d.Classes[class].Support)
			}
		}
		if d.Classes[aiEvaluationClassSound].Predicted != 8 {
			t.Fatalf("round %s sound predicted = %d, want 8", round.ID, d.Classes[aiEvaluationClassSound].Predicted)
		}
	}
}

// TestCheckReplayDecisionsRejectsADrift changes one counter at a time and confirms each difference
// between the replay tally and the evaluator's decisions block is refused, as is a missing block.
func TestCheckReplayDecisionsRejectsADrift(t *testing.T) {
	panel := loadReplayPanel(t)
	evaluation, err := EvaluateFPTriage(context.Background(), panel.Dataset, panel.Run, replayTriager(panel, panel.Rounds[0]))
	if err != nil {
		t.Fatal(err)
	}
	tally := replayRoundOutcome(panel.Rounds[0].ID, evaluation.Results).Tally
	if err := checkReplayDecisions(tally, evaluation.Decisions); err != nil {
		t.Fatalf("matching tally refused: %v", err)
	}
	if err := checkReplayDecisions(tally, nil); err == nil {
		t.Fatal("a report without a decisions block must not reconcile")
	}
	mutations := map[string]func(*AIEvaluationReplayTally){
		"correct": func(x *AIEvaluationReplayTally) { x.Correct++ },
		"missing": func(x *AIEvaluationReplayTally) { x.Missing++ },
		"invalid": func(x *AIEvaluationReplayTally) { x.Invalid++ },
		"predicted": func(x *AIEvaluationReplayTally) {
			c := x.Classes[aiEvaluationClassRefuted]
			c.Predicted++
			x.Classes[aiEvaluationClassRefuted] = c
		},
		"extra class": func(x *AIEvaluationReplayTally) { x.Classes["bogus"] = AIEvaluationReplayClassTally{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := tally
			changed.Classes = make(map[string]AIEvaluationReplayClassTally, len(tally.Classes))
			for k, v := range tally.Classes {
				changed.Classes[k] = v
			}
			mutate(&changed)
			if err := checkReplayDecisions(changed, evaluation.Decisions); err == nil {
				t.Fatalf("drift in %s was not refused", name)
			}
		})
	}
}

// A replay has no provider to protect. The live circuit breaker and request budget must not turn a
// recorded reply into a missing decision, or the score would depend on case order and panel size.
func TestReplayAIEvaluationPanelScoresEveryRecordedReply(t *testing.T) {
	base := loadReplayPanel(t)

	// Five consecutive empty replies would open the live breaker in dataset order and hide cases
	// 6 to 8; in reverse order they come last. Both orders must score the same three decisions.
	emptyRun := clonePanel(t, base)
	for i := range emptyRun.Rounds {
		for j, reply := range emptyRun.Rounds[i].Replies {
			if n, _ := strconv.Atoi(strings.TrimPrefix(reply.CaseID, "round-case-")); n <= 5 {
				emptyRun.Rounds[i].Replies[j] = AIEvaluationReplayReply{CaseID: reply.CaseID}
			}
		}
	}
	reversed := clonePanel(t, emptyRun)
	slices.Reverse(reversed.Dataset.Cases)

	// A panel larger than one live run's request budget must still replay every case.
	large := clonePanel(t, base)
	template := large.Dataset.Cases[0]
	replies := map[string]AIEvaluationReplayReply{}
	for _, reply := range large.Rounds[0].Replies {
		replies[reply.CaseID] = reply
	}
	const extra = 120
	for n := 0; n < extra; n++ {
		c := template
		c.ID = fmt.Sprintf("round-case-extra-%03d", n)
		c.File = "replay/" + c.ID + ".go"
		large.Dataset.Cases = append(large.Dataset.Cases, c)
		for i := range large.Rounds {
			reply := replies[template.ID]
			reply.CaseID = c.ID
			large.Rounds[i].Replies = append(large.Rounds[i].Replies, reply)
		}
	}

	tests := []struct {
		name             string
		panel            AIEvaluationReplayPanel
		decided, missing int
	}{
		{"empty replies in dataset order", emptyRun, 3, 6},
		{"empty replies in reverse order", reversed, 3, 6},
		{"panel larger than a live budget", large, 8 + extra, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, _ := replayBytes(t, tt.panel)
			for _, round := range report.Rounds {
				if round.Tally.Decided != tt.decided || round.Tally.Missing != tt.missing {
					t.Fatalf("%s decided %d missing %d, want %d and %d", round.Round, round.Tally.Decided, round.Tally.Missing, tt.decided, tt.missing)
				}
			}
		})
	}
}

// Each round replays its own replies. A changed decision in the second round must show up in that
// round only, so a replay that reused another round's replies would be caught.
func TestReplayAIEvaluationPanelKeepsRoundsSeparate(t *testing.T) {
	changed := clonePanel(t, loadReplayPanel(t))
	for r := range changed.Rounds {
		if changed.Rounds[r].ID != "round-2" {
			continue
		}
		for i, reply := range changed.Rounds[r].Replies {
			if reply.CaseID == "round-case-3" {
				changed.Rounds[r].Replies[i].Proposer = strings.Replace(reply.Proposer,
					`"verdict":"sound","driver":"attacker_controlled"`, `"verdict":"uncertain","driver":"insufficient_context"`, 1)
			}
		}
	}
	report, _ := replayBytes(t, changed)
	got := make([]int, 0, len(report.Rounds))
	for _, round := range report.Rounds {
		got = append(got, round.Tally.Classes["uncertain"].Correct)
	}
	if want := []int{0, 1, 0}; !slices.Equal(got, want) {
		t.Fatalf("uncertain correct by round = %v, want %v", got, want)
	}
}
