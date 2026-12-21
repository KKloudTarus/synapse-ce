package sastbench

import (
	"encoding/json"
	"errors"
	"math"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"
)

func loadSyntheticReplay(t *testing.T) PanelReplay {
	t.Helper()
	f, err := os.Open("testdata/panel-replay-synthetic.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	replay, err := LoadPanelReplay(f)
	if err != nil {
		t.Fatal(err)
	}
	return replay
}

// want describes one expected cell. A negative ratio means "undefined" (nil).
type wantCell struct {
	cases, pos, neg, tp, fp, fn, tn, unsupported, missing, dup int
	precision, recall, f1                                      float64
	undefined                                                  []string
}

func checkCell(t *testing.T, name string, got PanelCounts, want wantCell) {
	t.Helper()
	gotInts := []int{got.Cases, got.Positives, got.Negatives, got.TP, got.FP, got.FN, got.TN, got.Unsupported, got.Missing, got.DuplicateDecisions}
	wantInts := []int{want.cases, want.pos, want.neg, want.tp, want.fp, want.fn, want.tn, want.unsupported, want.missing, want.dup}
	if !reflect.DeepEqual(gotInts, wantInts) {
		t.Errorf("%s counts [cases pos neg tp fp fn tn unsupported missing dup] = %v, want %v", name, gotInts, wantInts)
	}
	if got.PrecisionDenom != got.TP+got.FP || got.RecallDenom != got.Positives {
		t.Errorf("%s denominators = %d/%d, want TP+FP=%d and positives=%d", name, got.PrecisionDenom, got.RecallDenom, got.TP+got.FP, got.Positives)
	}
	if sum := got.TP + got.FP + got.FN + got.TN + got.Unsupported + got.Missing; sum != got.Cases {
		t.Errorf("%s buckets sum to %d, want every one of %d cases in exactly one bucket", name, sum, got.Cases)
	}
	checkRatio(t, name+" precision", got.Precision, want.precision)
	checkRatio(t, name+" recall", got.Recall, want.recall)
	checkRatio(t, name+" f1", got.F1, want.f1)
	if !reflect.DeepEqual(got.Undefined, want.undefined) {
		t.Errorf("%s undefined = %v, want %v", name, got.Undefined, want.undefined)
	}
}

func checkRatio(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if want < 0 {
		if got != nil {
			t.Errorf("%s = %v, want undefined", name, *got)
		}
		return
	}
	if got == nil {
		t.Errorf("%s is undefined, want %.4f", name, want)
		return
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Errorf("%s = %.6f, want %.6f", name, *got, want)
	}
}

func scoreByLanguage(t *testing.T, scores []PanelScore) map[string]PanelScore {
	t.Helper()
	out := map[string]PanelScore{}
	for _, s := range scores {
		out[s.Language] = s
	}
	return out
}

func propertyCell(t *testing.T, s PanelScore, property string) PanelCounts {
	t.Helper()
	for _, p := range s.Properties {
		if p.Property == property {
			return p.PanelCounts
		}
	}
	t.Fatalf("%s has no %s cell", s.Language, property)
	return PanelCounts{}
}

// The synthetic fixture covers every bucket: each label against each decision, one missing decision, one
// unsupported negative, one unsupported positive and one agreeing duplicate. Python and Java are scored apart.
func TestReplayPanelsSyntheticFixture(t *testing.T) {
	scores, err := ReplayPanels(loadSyntheticReplay(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(scores) != 2 || scores[0].Language != "java" || scores[1].Language != "python" {
		t.Fatalf("panels = %+v, want java then python", scores)
	}
	by := scoreByLanguage(t, scores)
	py, java := by["python"], by["java"]
	for _, s := range scores {
		if !strings.HasPrefix(s.LabelSource, "synthetic fixture") {
			t.Errorf("%s label source = %q, want it carried from the panel", s.Language, s.LabelSource)
		}
	}

	checkCell(t, "python totals", py.Totals, wantCell{
		cases: 7, pos: 4, neg: 3, tp: 2, fp: 1, fn: 1, tn: 1, unsupported: 1, missing: 1, dup: 1,
		precision: 2.0 / 3.0, recall: 0.5, f1: 2 * (2.0 / 3.0) * 0.5 / (2.0/3.0 + 0.5),
	})
	checkCell(t, "python CWE-22", propertyCell(t, py, "CWE-22"), wantCell{
		cases: 1, neg: 1, unsupported: 1,
		precision: -1, recall: -1, f1: -1, undefined: []string{"precision", "recall", "f1"},
	})
	checkCell(t, "python CWE-78", propertyCell(t, py, "CWE-78"), wantCell{
		cases: 3, pos: 2, neg: 1, tp: 1, fp: 1, fn: 1, dup: 1,
		precision: 0.5, recall: 0.5, f1: 0.5,
	})
	checkCell(t, "python CWE-89", propertyCell(t, py, "CWE-89"), wantCell{
		cases: 3, pos: 2, neg: 1, tp: 1, tn: 1, missing: 1,
		precision: 1, recall: 0.5, f1: 2.0 / 3.0,
	})

	checkCell(t, "java totals", java.Totals, wantCell{
		cases: 5, pos: 2, neg: 3, tp: 1, fp: 2, tn: 1, unsupported: 1,
		precision: 1.0 / 3.0, recall: 0.5, f1: 0.4,
	})
	checkCell(t, "java CWE-79", propertyCell(t, java, "CWE-79"), wantCell{
		cases: 3, pos: 1, neg: 2, tp: 1, fp: 2,
		precision: 1.0 / 3.0, recall: 1, f1: 0.5,
	})
	checkCell(t, "java CWE-90", propertyCell(t, java, "CWE-90"), wantCell{
		cases: 2, pos: 1, neg: 1, tn: 1, unsupported: 1,
		precision: -1, recall: 0, f1: -1, undefined: []string{"precision", "f1"},
	})
}

// Reordering panels, cases and decisions leaves every count and ratio unchanged.
func TestReplayPanelsOrderIndependent(t *testing.T) {
	base := loadSyntheticReplay(t)
	want, err := ReplayPanels(base)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(want)

	rng := rand.New(rand.NewSource(42))
	for round := 0; round < 25; round++ {
		shuffled := PanelReplay{Schema: base.Schema}
		for _, p := range base.Panels {
			q := Panel{Language: p.Language, LabelSource: p.LabelSource}
			q.Cases = append([]AdjudicatedCase(nil), p.Cases...)
			q.Decisions = append([]PanelDecision(nil), p.Decisions...)
			rng.Shuffle(len(q.Cases), func(i, j int) { q.Cases[i], q.Cases[j] = q.Cases[j], q.Cases[i] })
			rng.Shuffle(len(q.Decisions), func(i, j int) { q.Decisions[i], q.Decisions[j] = q.Decisions[j], q.Decisions[i] })
			shuffled.Panels = append(shuffled.Panels, q)
		}
		rng.Shuffle(len(shuffled.Panels), func(i, j int) {
			shuffled.Panels[i], shuffled.Panels[j] = shuffled.Panels[j], shuffled.Panels[i]
		})
		got, err := ReplayPanels(shuffled)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		gotJSON, _ := json.Marshal(got)
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("round %d: reordered input changed the result\n got %s\nwant %s", round, gotJSON, wantJSON)
		}
	}
}

// The scoring policy for one duplicate and one missing decision, checked case by case.
func TestReplayPanelsDuplicateAndMissingPolicy(t *testing.T) {
	cases := []AdjudicatedCase{
		{ID: "a", Property: "CWE-89", Label: LabelPositive},
		{ID: "b", Property: "CWE-89", Label: LabelPositive},
		{ID: "c", Property: "CWE-89", Label: LabelNegative},
	}
	panel := func(decisions ...PanelDecision) PanelReplay {
		return PanelReplay{Schema: PanelReplaySchemaVersion, Panels: []Panel{{Language: "python", LabelSource: "test", Cases: cases, Decisions: decisions}}}
	}

	t.Run("an agreeing duplicate counts once", func(t *testing.T) {
		once, err := ReplayPanels(panel(PanelDecision{"a", DecisionFlagged}, PanelDecision{"b", DecisionNotFlagged}, PanelDecision{"c", DecisionNotFlagged}))
		if err != nil {
			t.Fatal(err)
		}
		twice, err := ReplayPanels(panel(PanelDecision{"a", DecisionFlagged}, PanelDecision{"a", DecisionFlagged}, PanelDecision{"b", DecisionNotFlagged}, PanelDecision{"c", DecisionNotFlagged}))
		if err != nil {
			t.Fatal(err)
		}
		o, w := once[0].Totals, twice[0].Totals
		if w.TP != 1 || w.DuplicateDecisions != 1 || o.DuplicateDecisions != 0 {
			t.Fatalf("duplicate: TP=%d duplicates=%d (single run duplicates=%d), want TP=1 duplicates=1", w.TP, w.DuplicateDecisions, o.DuplicateDecisions)
		}
		w.DuplicateDecisions = 0
		if !reflect.DeepEqual(o, w) {
			t.Fatalf("a duplicate changed a score: once %+v, twice %+v", o, w)
		}
	})

	t.Run("a conflicting duplicate is refused", func(t *testing.T) {
		_, err := ReplayPanels(panel(PanelDecision{"a", DecisionFlagged}, PanelDecision{"a", DecisionNotFlagged}))
		if !errors.Is(err, ErrInvalidPanel) || !strings.Contains(err.Error(), "conflicting decisions") {
			t.Fatalf("err = %v, want a conflicting-decision refusal", err)
		}
	})

	t.Run("a missing positive lowers recall and is neither TP nor FN", func(t *testing.T) {
		scores, err := ReplayPanels(panel(PanelDecision{"a", DecisionFlagged}, PanelDecision{"c", DecisionNotFlagged}))
		if err != nil {
			t.Fatal(err)
		}
		checkCell(t, "missing", scores[0].Totals, wantCell{
			cases: 3, pos: 2, neg: 1, tp: 1, tn: 1, missing: 1,
			precision: 1, recall: 0.5, f1: 2.0 / 3.0,
		})
	})

	t.Run("a missing negative leaves precision unchanged", func(t *testing.T) {
		scores, err := ReplayPanels(panel(PanelDecision{"a", DecisionFlagged}, PanelDecision{"b", DecisionFlagged}))
		if err != nil {
			t.Fatal(err)
		}
		checkCell(t, "missing negative", scores[0].Totals, wantCell{
			cases: 3, pos: 2, neg: 1, tp: 2, missing: 1,
			precision: 1, recall: 1, f1: 1,
		})
	})
}

// A cell with no denominator reports an undefined ratio, never a substituted 0 or 1.
func TestReplayPanelsUndefinedScores(t *testing.T) {
	tests := []struct {
		name      string
		cases     []AdjudicatedCase
		decisions []PanelDecision
		want      wantCell
	}{
		{
			name: "no cases",
			want: wantCell{precision: -1, recall: -1, f1: -1, undefined: []string{"precision", "recall", "f1"}},
		},
		{
			name:      "nothing flagged",
			cases:     []AdjudicatedCase{{ID: "a", Property: "CWE-78", Label: LabelPositive}},
			decisions: []PanelDecision{{"a", DecisionNotFlagged}},
			want:      wantCell{cases: 1, pos: 1, fn: 1, precision: -1, recall: 0, f1: -1, undefined: []string{"precision", "f1"}},
		},
		{
			name:      "no positives",
			cases:     []AdjudicatedCase{{ID: "a", Property: "CWE-78", Label: LabelNegative}},
			decisions: []PanelDecision{{"a", DecisionFlagged}},
			want:      wantCell{cases: 1, neg: 1, fp: 1, precision: 0, recall: -1, f1: -1, undefined: []string{"recall", "f1"}},
		},
		{
			name: "only false positives and misses",
			cases: []AdjudicatedCase{
				{ID: "a", Property: "CWE-78", Label: LabelPositive},
				{ID: "b", Property: "CWE-78", Label: LabelNegative},
			},
			decisions: []PanelDecision{{"a", DecisionNotFlagged}, {"b", DecisionFlagged}},
			want:      wantCell{cases: 2, pos: 1, neg: 1, fp: 1, fn: 1, precision: 0, recall: 0, f1: 0},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scores, err := ReplayPanels(PanelReplay{Schema: PanelReplaySchemaVersion, Panels: []Panel{{Language: "java", LabelSource: "test", Cases: tt.cases, Decisions: tt.decisions}}})
			if err != nil {
				t.Fatal(err)
			}
			checkCell(t, tt.name, scores[0].Totals, tt.want)
		})
	}
}

func TestReplayPanelsRefusals(t *testing.T) {
	good := func() Panel {
		return Panel{
			Language:    "python",
			LabelSource: "test",
			Cases:       []AdjudicatedCase{{ID: "a", Property: "CWE-78", Label: LabelPositive}},
			Decisions:   []PanelDecision{{"a", DecisionFlagged}},
		}
	}
	tests := []struct {
		name   string
		panels func() []Panel
		want   string
	}{
		{"unknown label", func() []Panel { p := good(); p.Cases[0].Label = "true"; return []Panel{p} }, "label"},
		{"unknown decision", func() []Panel { p := good(); p.Decisions[0].Decision = "maybe"; return []Panel{p} }, "decision"},
		{"decision for an unlabelled case", func() []Panel {
			p := good()
			p.Decisions = append(p.Decisions, PanelDecision{"z", DecisionFlagged})
			return []Panel{p}
		}, "unlabelled case"},
		{"case labelled twice", func() []Panel { p := good(); p.Cases = append(p.Cases, p.Cases[0]); return []Panel{p} }, "twice"},
		{"no label source", func() []Panel { p := good(); p.LabelSource = " "; return []Panel{p} }, "label source"},
		{"no language", func() []Panel { p := good(); p.Language = ""; return []Panel{p} }, "no language"},
		{"two panels for one language", func() []Panel { return []Panel{good(), good()} }, "more than one panel"},
		{"case without a property", func() []Panel { p := good(); p.Cases[0].Property = ""; return []Panel{p} }, "property"},
		{"blank case id", func() []Panel { p := good(); p.Cases[0].ID = "  "; return []Panel{p} }, "without an id"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ReplayPanels(PanelReplay{Schema: PanelReplaySchemaVersion, Panels: tt.panels()})
			if !errors.Is(err, ErrInvalidPanel) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want an ErrInvalidPanel naming %q", err, tt.want)
			}
		})
	}
}

func TestLoadPanelReplayRefusesUnknownSchemaAndFields(t *testing.T) {
	const panel = `{"language":"python","label_source":"x","cases":[{"id":"a","property":"CWE-78","label":"positive"}],"decisions":[%s]}`
	for _, doc := range []string{
		`{"schema":"synapse-sast-panel-replay-v0","panels":[]}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[],"score":1}`,
		// encoding/json would let the last of two equal or case-folded names win, reading one input two ways.
		`{"schema":"synapse-sast-panel-replay-v1","panels":[` + strings.Replace(panel, "%s", `{"case_id":"a","decision":"flagged","decision":"not_flagged"}`, 1) + `]}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[` + strings.Replace(panel, "%s", `{"case_id":"a","decision":"flagged","Decision":"not_flagged"}`, 1) + `]}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[` + strings.Replace(panel, "%s", `{"Case_ID":"a","decision":"flagged"}`, 1) + `]}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[],"Schema":"x"}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[]} {"schema":"synapse-sast-panel-replay-v1","panels":[]}`,
		`{"schema":"synapse-sast-panel-replay-v1","panels":[]} trailing`,
	} {
		if _, err := LoadPanelReplay(strings.NewReader(doc)); !errors.Is(err, ErrInvalidPanel) {
			t.Errorf("LoadPanelReplay(%s) err = %v, want ErrInvalidPanel", doc, err)
		}
	}
}

func TestLoadPanelReplayAcceptsExactNames(t *testing.T) {
	doc := `{"schema":"synapse-sast-panel-replay-v1","panels":[{"language":"python","label_source":"x",` +
		`"cases":[{"id":"a","property":"CWE-78","label":"positive"},{"id":"b","property":"CWE-78","label":"negative"}],` +
		`"decisions":[{"case_id":"a","decision":"flagged"},{"case_id":"b","decision":"not_flagged"}]}]}` + "\n"
	replay, err := LoadPanelReplay(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	scores, err := ReplayPanels(replay)
	if err != nil {
		t.Fatal(err)
	}
	if got := scores[0].Totals; got.TP != 1 || got.TN != 1 || got.Cases != 2 {
		t.Fatalf("totals = %+v, want one TP and one TN over two cases", got)
	}
}

func TestEncodePanelReportKeepsEmptyListsAsArrays(t *testing.T) {
	scores, err := ReplayPanels(PanelReplay{Schema: PanelReplaySchemaVersion, Panels: []Panel{{Language: "go", LabelSource: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	if err := EncodePanelReport(&buf, scores); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != PanelReportSchemaVersion {
		t.Fatalf("schema = %v", doc["schema"])
	}
	panel := doc["panels"].([]any)[0].(map[string]any)
	if props, ok := panel["properties"].([]any); !ok || len(props) != 0 {
		t.Fatalf("properties = %#v, want an empty array", panel["properties"])
	}
	totals := panel["totals"].(map[string]any)
	if totals["precision"] != nil || totals["recall"] != nil || totals["f1"] != nil {
		t.Fatalf("empty panel ratios = %v %v %v, want null", totals["precision"], totals["recall"], totals["f1"])
	}

	buf.Reset()
	if err := EncodePanelReport(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"panels": []`) {
		t.Fatalf("nil panels encoded as %s, want an empty array", buf.String())
	}
}
