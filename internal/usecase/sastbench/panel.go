package sastbench

// panel.go replays recorded engine decisions against adjudicated labels and scores each language panel on
// its own. The Python and Java panels draw from different input populations, so their counts are never
// merged: a pooled figure would describe neither population.
//
// The scoring unit is one adjudicated case, the same unit the OWASP and CWE scorecards use. Each case lands
// in exactly one bucket:
//
//   - flagged or not_flagged against a positive or negative label: TP, FN, FP or TN;
//   - unsupported: the engine declared it does not analyse the case (its language or property);
//   - missing: no decision was recorded for the case.
//
// A missing or unsupported positive is a positive the engine did not find, so it stays in the recall
// denominator and lowers recall; it never becomes a TP or an FN. Missing and unsupported negatives leave
// precision unchanged because the engine reported nothing for them. A ratio with no denominator is nil,
// never 0 or 1, so an empty panel cannot read as a perfect or a failed score.
//
// Duplicates follow one rule: a case decided twice with the same decision counts once and is reported in
// DuplicateDecisions; a case decided twice with different decisions is refused, because one unit cannot hold
// two verdicts. A decision for a case the panel does not label is refused as well. All of this is
// order-independent: the result depends only on the multiset of cases and decisions.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// PanelReplaySchemaVersion tags the replay document.
const PanelReplaySchemaVersion = "synapse-sast-panel-replay-v1"

// Adjudicated labels and recorded decisions.
const (
	LabelPositive = "positive"
	LabelNegative = "negative"

	DecisionFlagged     = "flagged"
	DecisionNotFlagged  = "not_flagged"
	DecisionUnsupported = "unsupported"
)

// ErrInvalidPanel is wrapped by every replay refusal.
var ErrInvalidPanel = errors.New("invalid sast panel replay")

// AdjudicatedCase is one labelled unit: a case in one language, for one property (a CWE), with the label a
// reviewer assigned.
type AdjudicatedCase struct {
	ID       string `json:"id"`
	Property string `json:"property"`
	Label    string `json:"label"`
}

// PanelDecision is one recorded engine decision for a case.
type PanelDecision struct {
	CaseID   string `json:"case_id"`
	Decision string `json:"decision"`
}

// Panel is one language's adjudicated cases and the decisions recorded for them. LabelSource names who or
// what produced the labels, so a report never presents labels without their origin.
type Panel struct {
	Language    string            `json:"language"`
	LabelSource string            `json:"label_source"`
	Cases       []AdjudicatedCase `json:"cases"`
	Decisions   []PanelDecision   `json:"decisions"`
}

// PanelReplay is the document a replay reads.
type PanelReplay struct {
	Schema string  `json:"schema"`
	Panels []Panel `json:"panels"`
}

// PanelCounts is one cell's raw counts and the ratios derived from them. Precision, Recall and F1 are nil
// when undefined; Undefined names each nil ratio so a reader cannot miss it.
type PanelCounts struct {
	Cases              int      `json:"cases"`
	Positives          int      `json:"positives"`
	Negatives          int      `json:"negatives"`
	TP                 int      `json:"true_positives"`
	FP                 int      `json:"false_positives"`
	FN                 int      `json:"false_negatives"`
	TN                 int      `json:"true_negatives"`
	Unsupported        int      `json:"unsupported"`
	Missing            int      `json:"missing_decisions"`
	DuplicateDecisions int      `json:"duplicate_decisions"`
	PrecisionDenom     int      `json:"precision_denominator"`
	RecallDenom        int      `json:"recall_denominator"`
	Precision          *float64 `json:"precision"`
	Recall             *float64 `json:"recall"`
	F1                 *float64 `json:"f1"`
	Undefined          []string `json:"undefined,omitempty"`
}

// PropertyScore is one property's cell within a panel.
type PropertyScore struct {
	Property string `json:"property"`
	PanelCounts
}

// PanelScore is one language panel's result: its totals and one cell per property, sorted by property.
type PanelScore struct {
	Language    string          `json:"language"`
	LabelSource string          `json:"label_source"`
	Totals      PanelCounts     `json:"totals"`
	Properties  []PropertyScore `json:"properties"`
}

// panelReplayKeys is every member name a replay document may use, spelled exactly. encoding/json matches
// member names case-insensitively and lets the last of two equal names win, so {"decision":"flagged",
// "Decision":"not_flagged"} would decode to not_flagged without an error. LoadPanelReplay refuses any name
// outside this set and any two names in one object that fold to the same spelling, so one input can never be
// read two ways.
var panelReplayKeys = map[string]bool{
	"schema": true, "panels": true,
	"language": true, "label_source": true, "cases": true, "decisions": true,
	"id": true, "property": true, "label": true,
	"case_id": true, "decision": true,
}

// LoadPanelReplay strictly decodes a replay document: one JSON value, exact member names, no duplicate
// members, no unknown fields, and the current schema.
func LoadPanelReplay(r io.Reader) (PanelReplay, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return PanelReplay{}, fmt.Errorf("%w: read: %v", ErrInvalidPanel, err)
	}
	if err := checkPanelReplayKeys(body); err != nil {
		return PanelReplay{}, fmt.Errorf("%w: %v", ErrInvalidPanel, err)
	}
	var out PanelReplay
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return PanelReplay{}, fmt.Errorf("%w: decode: %v", ErrInvalidPanel, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return PanelReplay{}, fmt.Errorf("%w: trailing data after the replay document", ErrInvalidPanel)
	}
	if out.Schema != PanelReplaySchemaVersion {
		return PanelReplay{}, fmt.Errorf("%w: schema %q, want %q", ErrInvalidPanel, out.Schema, PanelReplaySchemaVersion)
	}
	return out, nil
}

// checkPanelReplayKeys walks the token stream and refuses a member name outside panelReplayKeys or a name
// that repeats, ignoring case, within one object. A malformed document is left to the decoder to report.
func checkPanelReplayKeys(body []byte) error {
	type frame struct {
		object    bool
		keys      map[string]bool
		expectKey bool
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var stack []*frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				if top != nil && top.object {
					top.expectKey = false
				}
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, expectKey: true})
			case '[':
				if top != nil && top.object {
					top.expectKey = false
				}
				stack = append(stack, &frame{})
			default:
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				valueDone()
			}
		case string:
			if top != nil && top.object && top.expectKey {
				if !panelReplayKeys[t] {
					return fmt.Errorf("unknown member %q", t)
				}
				folded := strings.ToLower(t)
				if top.keys[folded] {
					return fmt.Errorf("member %q appears twice in one object", t)
				}
				top.keys[folded] = true
				top.expectKey = false
				continue
			}
			valueDone()
		default:
			valueDone()
		}
	}
}

// PanelReportSchemaVersion tags the document EncodePanelReport writes.
const PanelReportSchemaVersion = "synapse-sast-panel-report-v1"

// PanelReport is the replay result: one score per language panel, never pooled.
type PanelReport struct {
	Schema string       `json:"schema"`
	Panels []PanelScore `json:"panels"`
}

// EncodePanelReport writes the replay result as indented JSON with a trailing newline.
func EncodePanelReport(w io.Writer, panels []PanelScore) error {
	if panels == nil {
		panels = []PanelScore{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(PanelReport{Schema: PanelReportSchemaVersion, Panels: panels})
}

// ReplayPanels scores every panel separately and returns the results sorted by language. A language may
// appear in only one panel.
func ReplayPanels(replay PanelReplay) ([]PanelScore, error) {
	seen := make(map[string]bool, len(replay.Panels))
	out := make([]PanelScore, 0, len(replay.Panels))
	for _, p := range replay.Panels {
		lang := strings.TrimSpace(p.Language)
		if lang == "" {
			return nil, fmt.Errorf("%w: a panel has no language", ErrInvalidPanel)
		}
		if seen[lang] {
			return nil, fmt.Errorf("%w: language %q has more than one panel", ErrInvalidPanel, lang)
		}
		seen[lang] = true
		score, err := replayPanel(p)
		if err != nil {
			return nil, err
		}
		out = append(out, score)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Language < out[j].Language })
	return out, nil
}

func replayPanel(p Panel) (PanelScore, error) {
	if strings.TrimSpace(p.LabelSource) == "" {
		return PanelScore{}, fmt.Errorf("%w: panel %q has no label source", ErrInvalidPanel, p.Language)
	}
	cases := make(map[string]AdjudicatedCase, len(p.Cases))
	for _, c := range p.Cases {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Property) == "" {
			return PanelScore{}, fmt.Errorf("%w: panel %q has a case without an id or property", ErrInvalidPanel, p.Language)
		}
		if c.Label != LabelPositive && c.Label != LabelNegative {
			return PanelScore{}, fmt.Errorf("%w: panel %q case %q has label %q", ErrInvalidPanel, p.Language, c.ID, c.Label)
		}
		if _, dup := cases[c.ID]; dup {
			return PanelScore{}, fmt.Errorf("%w: panel %q labels case %q twice", ErrInvalidPanel, p.Language, c.ID)
		}
		cases[c.ID] = c
	}

	decided := make(map[string]string, len(p.Decisions))
	duplicates := make(map[string]int)
	for _, d := range p.Decisions {
		if _, ok := cases[d.CaseID]; !ok {
			return PanelScore{}, fmt.Errorf("%w: panel %q has a decision for unlabelled case %q", ErrInvalidPanel, p.Language, d.CaseID)
		}
		switch d.Decision {
		case DecisionFlagged, DecisionNotFlagged, DecisionUnsupported:
		default:
			return PanelScore{}, fmt.Errorf("%w: panel %q case %q has decision %q", ErrInvalidPanel, p.Language, d.CaseID, d.Decision)
		}
		prior, ok := decided[d.CaseID]
		if !ok {
			decided[d.CaseID] = d.Decision
			continue
		}
		if prior != d.Decision {
			return PanelScore{}, fmt.Errorf("%w: panel %q case %q has conflicting decisions %q and %q", ErrInvalidPanel, p.Language, d.CaseID, prior, d.Decision)
		}
		duplicates[d.CaseID]++
	}

	totals := PanelCounts{}
	byProperty := map[string]*PanelCounts{}
	for id, c := range cases {
		cell := byProperty[c.Property]
		if cell == nil {
			cell = &PanelCounts{}
			byProperty[c.Property] = cell
		}
		decision, ok := decided[id]
		for _, counts := range []*PanelCounts{&totals, cell} {
			counts.tally(c.Label, decision, ok)
			counts.DuplicateDecisions += duplicates[id]
		}
	}

	totals.derive()
	score := PanelScore{Language: strings.TrimSpace(p.Language), LabelSource: p.LabelSource, Totals: totals, Properties: []PropertyScore{}}
	for property, cell := range byProperty {
		cell.derive()
		score.Properties = append(score.Properties, PropertyScore{Property: property, PanelCounts: *cell})
	}
	sort.Slice(score.Properties, func(i, j int) bool { return score.Properties[i].Property < score.Properties[j].Property })
	return score, nil
}

func (c *PanelCounts) tally(label, decision string, decided bool) {
	c.Cases++
	positive := label == LabelPositive
	if positive {
		c.Positives++
	} else {
		c.Negatives++
	}
	switch {
	case !decided:
		c.Missing++
	case decision == DecisionUnsupported:
		c.Unsupported++
	case positive && decision == DecisionFlagged:
		c.TP++
	case positive:
		c.FN++
	case decision == DecisionFlagged:
		c.FP++
	default:
		c.TN++
	}
}

func (c *PanelCounts) derive() {
	c.PrecisionDenom = c.TP + c.FP
	c.RecallDenom = c.Positives
	c.Precision = ratio(c.TP, c.PrecisionDenom)
	c.Recall = ratio(c.TP, c.RecallDenom)
	// F1 exists only when both of its inputs do. Both defined and both zero is a real F1 of 0 (the engine
	// reported only false positives and found no positive), the same value 2TP/(2TP+FP+FN) gives.
	if c.Precision != nil && c.Recall != nil {
		f1 := 0.0
		if sum := *c.Precision + *c.Recall; sum > 0 {
			f1 = 2 * *c.Precision * *c.Recall / sum
		}
		c.F1 = &f1
	}
	c.Undefined = nil
	if c.Precision == nil {
		c.Undefined = append(c.Undefined, "precision")
	}
	if c.Recall == nil {
		c.Undefined = append(c.Undefined, "recall")
	}
	if c.F1 == nil {
		c.Undefined = append(c.Undefined, "f1")
	}
}

func ratio(num, denom int) *float64 {
	if denom == 0 {
		return nil
	}
	v := float64(num) / float64(denom)
	return &v
}
