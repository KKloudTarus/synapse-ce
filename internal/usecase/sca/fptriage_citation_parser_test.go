package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/fptriage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// fixedReplyLLM answers each proposer request with a fixed reply chosen by the case ID in the prompt,
// and every verifier request with one valid reply. It drives the real reply parser, so the evaluator
// sees what the production coordinator keeps and drops.
type fixedReplyLLM struct {
	mu       sync.Mutex
	proposer map[string]string
}

func (l *fixedReplyLLM) Chat(_ context.Context, req ports.ChatRequest) (ports.ChatResponse, error) {
	if req.Model == "fixture-verifier" {
		return ports.ChatResponse{Content: `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":["ev:cwe"]}`, FinishReason: "stop"}, nil
	}
	prompt := req.Messages[len(req.Messages)-1].Content
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, reply := range l.proposer {
		if strings.Contains(prompt, "[eval:"+id+"]") || strings.Contains(prompt, "citation/"+id+".go") {
			return ports.ChatResponse{Content: reply, FinishReason: "stop"}, nil
		}
	}
	return ports.ChatResponse{Content: `{}`, FinishReason: "stop"}, nil
}

func proposerReply(citations string) string {
	return `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":` + citations + `}`
}

// The parser trims a padded identifier and rejects a reply with a repeated or unknown one. Offline
// scoring must still see the identifiers as the model wrote them: the padded required identifier is
// invalid, and the rejected replies keep their citations in the validity denominator.
func TestEvaluateFPTriageScoresReplyCitationsThroughTheParser(t *testing.T) {
	required := []string{citeCWE, citeLocation}
	dataset := citationDataset(
		citationCase("clean", AIEvaluationTruePositive, required, nil),
		citationCase("padded", AIEvaluationTruePositive, required, nil),
		citationCase("repeated", AIEvaluationTruePositive, required, nil),
		citationCase("unknown", AIEvaluationTruePositive, required, nil),
	)
	llm := &fixedReplyLLM{proposer: map[string]string{
		"clean":    proposerReply(`["ev:cwe","ev:source_location"]`),
		"padded":   proposerReply(`["ev:cwe"," ev:source_location"]`),
		"repeated": proposerReply(`["ev:cwe","ev:source_location","ev:cwe"]`),
		"unknown":  proposerReply(`["ev:cwe","ev:source_location","ev:invented"]`),
	}}
	coord := fptriage.NewWithIdentity(llm, "fixture-provider", "fixture-proposer").
		WithIndependentVerifier(llm, "fixture-provider", "fixture-verifier", ports.AIIndependenceModelFamily)
	reader := NewAIEvaluationSourceReader(dataset)
	triager := fptriage.NewTriager(coord, func(string) ports.SourceSnippetReader { return reader })

	report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report.Validate: %v", err)
	}
	type want struct {
		covered                          bool
		cited, valid, invalid, duplicate int
		requiredCited                    int
		complete, strict                 bool
	}
	wants := map[string]want{
		"clean":    {covered: true, cited: 2, valid: 2, requiredCited: 2, complete: true, strict: true},
		"padded":   {covered: true, cited: 2, valid: 1, invalid: 1, requiredCited: 1},
		"repeated": {covered: false, cited: 3, valid: 2, duplicate: 1, requiredCited: 2},
		"unknown":  {covered: false, cited: 3, valid: 2, invalid: 1, requiredCited: 2},
	}
	for _, r := range report.Results {
		w, ok := wants[r.CaseID]
		if !ok {
			t.Fatalf("unexpected case %q", r.CaseID)
		}
		c := r.Citation
		if c == nil || c.CitationSource != citationSourceReply {
			t.Fatalf("%s: citation = %+v, want a reply-sourced score", r.CaseID, c)
		}
		got := want{covered: r.Covered, cited: c.Cited, valid: c.Valid, invalid: c.Invalid, duplicate: c.Duplicate,
			requiredCited: c.RequiredCited, complete: c.Complete, strict: c.StrictPass}
		if got != w {
			t.Fatalf("%s: got %+v, want %+v", r.CaseID, got, w)
		}
	}
	if m := report.Citations; m == nil || m.Citations != 10 || m.Valid != 7 {
		t.Fatalf("aggregate = %+v, want 10 citations with 7 valid", report.Citations)
	}
}

// A reply token that is not an evidence identifier counts as invalid, and its repeat as a duplicate,
// but its text stays out of the IDs-only report and out of a report read back from those bytes. A
// non-string element of evidence_tokens is one invalid citation on its own, so the string identifiers
// beside it still count. The parser rejects every reply below, so none is covered and none passes.
func TestEvaluateFPTriageKeepsRejectedReplyTextOutOfTheReport(t *testing.T) {
	const marker = "harmless-marker-7f3a91"
	type counts struct {
		covered                          bool
		source                           string
		replyIDs                         []string
		rejected, repeats                int
		cited, valid, invalid, duplicate int
		strict                           bool
	}
	for _, tc := range []struct {
		name      string
		citations string
		want      counts
	}{
		{
			// Both required identifiers, then the marker twice and once padded. The first marker and
			// the padded one are invalid; the second marker repeats the first.
			name:      "marker tokens",
			citations: `["ev:cwe","ev:source_location","` + marker + `","` + marker + `"," ` + marker + `"]`,
			want: counts{source: citationSourceReply, replyIDs: []string{citeCWE, citeLocation}, rejected: 2, repeats: 1,
				cited: 5, valid: 2, invalid: 2, duplicate: 1},
		},
		{
			// A number between the two required identifiers. Decoding the whole array as strings
			// would drop all three; each element is counted on its own instead.
			name:      "mixed-type number",
			citations: `["ev:cwe",42,"ev:source_location"]`,
			want: counts{source: citationSourceReply, replyIDs: []string{citeCWE, citeLocation}, rejected: 1,
				cited: 3, valid: 2, invalid: 1},
		},
		{
			// The same shape with the marker inside an object, so its absence from the report is checkable.
			name:      "mixed-type object",
			citations: `["ev:cwe",{"note":"` + marker + `"},"ev:source_location"]`,
			want: counts{source: citationSourceReply, replyIDs: []string{citeCWE, citeLocation}, rejected: 1,
				cited: 3, valid: 2, invalid: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			required := []string{citeCWE, citeLocation}
			dataset := citationDataset(citationCase("marker", AIEvaluationTruePositive, required, nil))
			llm := &fixedReplyLLM{proposer: map[string]string{"marker": proposerReply(tc.citations)}}
			coord := fptriage.NewWithIdentity(llm, "fixture-provider", "fixture-proposer").
				WithIndependentVerifier(llm, "fixture-provider", "fixture-verifier", ports.AIIndependenceModelFamily)
			reader := NewAIEvaluationSourceReader(dataset)
			triager := fptriage.NewTriager(coord, func(string) ports.SourceSnippetReader { return reader })

			report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
			if err != nil {
				t.Fatalf("EvaluateFPTriage: %v", err)
			}
			if len(report.Results) != 1 || report.Results[0].Citation == nil {
				t.Fatalf("results = %+v, want one citation-scored case", report.Results)
			}
			snapshot := func(r AIEvaluationResult) counts {
				c := r.Citation
				return counts{covered: r.Covered, source: c.CitationSource, replyIDs: c.ReplyCitations, rejected: c.ReplyRejected,
					repeats: c.ReplyRejectedRepeats, cited: c.Cited, valid: c.Valid, invalid: c.Invalid, duplicate: c.Duplicate,
					strict: c.StrictPass}
			}
			if got := snapshot(report.Results[0]); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("citation = %+v, want %+v", got, tc.want)
			}

			encoded, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), marker) {
				t.Fatalf("serialized report contains the rejected reply text %q", marker)
			}
			loaded, err := LoadAIEvaluationReport(encoded)
			if err != nil {
				t.Fatalf("LoadAIEvaluationReport: %v", err)
			}
			if got := snapshot(loaded.Results[0]); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("read-back citation = %+v, want %+v", got, tc.want)
			}
			reencoded, err := json.Marshal(loaded)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(reencoded), marker) {
				t.Fatalf("read-back report contains the rejected reply text %q", marker)
			}
		})
	}
}

// A stored report cannot smuggle reply text back in: a reply citation that is not a supplied
// identifier, or rejected counts that cannot come from a reply, fail validation. The base record is a
// reply the parser rejected, since its unknown and repeated tokens leave the case uncovered.
func TestValidateRejectsReplyTextInAStoredCitation(t *testing.T) {
	base := AIEvaluationCitation{
		Required: []string{citeCWE}, Supplied: []string{citeCWE, citeLocation},
		CitationSource: citationSourceReply, ReplyCitations: []string{citeCWE}, ReplyRejected: 1, ReplyRejectedRepeats: 1,
	}
	for _, tc := range []struct {
		name   string
		mutate func(*AIEvaluationCitation)
		tamper func(*AIEvaluationCitation)
		ok     bool
	}{
		{name: "supplied identifiers and counts", mutate: func(*AIEvaluationCitation) {}, ok: true},
		{name: "reply text in reply citations", mutate: func(c *AIEvaluationCitation) { c.ReplyCitations = []string{citeCWE, "harmless-marker-7f3a91"} }},
		{name: "padded supplied identifier", mutate: func(c *AIEvaluationCitation) { c.ReplyCitations = []string{" " + citeCWE} }},
		{name: "negative rejected count", mutate: func(c *AIEvaluationCitation) { c.ReplyRejected = -1 }},
		{name: "repeat without a first rejected token", mutate: func(c *AIEvaluationCitation) { c.ReplyRejected = 0 }},
		{name: "rejected counts under a critique source", mutate: func(c *AIEvaluationCitation) {
			c.CitationSource, c.ReplyCitations, c.ReplyRejectedRepeats = citationSourceCritique, nil, 0
		}, tamper: func(c *AIEvaluationCitation) { c.ReplyRejected = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rubric := base
			rubric.ReplyCitations = append([]string(nil), base.ReplyCitations...)
			tc.mutate(&rubric)
			scored := scoreCitation(rubric, false, ports.AICritique{})
			if tc.tamper != nil {
				// Scoring drops reply counts under a critique source, so write them into the stored
				// record directly.
				tc.tamper(&scored)
			}
			err := validateCitationResult(AIEvaluationResult{CaseID: "stored", Citation: &scored})
			if tc.ok && err != nil {
				t.Fatalf("validate: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("validate accepted the stored citation, want an error")
			}
		})
	}
}

// A stored record must not re-score a covered reply into agreement with itself. The reply below
// cites ev:cwe and ev:scope against a rubric that requires ev:source_location, so it is covered,
// rejects nothing and fails strict scoring. Rewriting only ReplyCitations to the two required
// identifiers, then recomputing the score, the metrics and the run ID, would pass strict scoring
// while the parsed critique still lacks the location. Validation and read-back must refuse that
// record. The same identifiers in another order, as the parser sorts them, stay valid; a repeated
// identifier, which the parser would have rejected, does not.
func TestStoredReplyCitationsMustMatchTheParsedCritique(t *testing.T) {
	required := []string{citeCWE, citeLocation}
	dataset := citationDataset(citationCase("pair", AIEvaluationTruePositive, required, nil))
	llm := &fixedReplyLLM{proposer: map[string]string{"pair": proposerReply(`["ev:cwe","ev:scope"]`)}}
	coord := fptriage.NewWithIdentity(llm, "fixture-provider", "fixture-proposer").
		WithIndependentVerifier(llm, "fixture-provider", "fixture-verifier", ports.AIIndependenceModelFamily)
	reader := NewAIEvaluationSourceReader(dataset)
	triager := fptriage.NewTriager(coord, func(string) ports.SourceSnippetReader { return reader })

	report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	if len(report.Results) != 1 || report.Results[0].Citation == nil {
		t.Fatalf("results = %+v, want one citation-scored case", report.Results)
	}
	original := report.Results[0]
	c := original.Citation
	if !original.Covered || c.CitationSource != citationSourceReply || c.ReplyRejected != 0 || c.ReplyRejectedRepeats != 0 || c.StrictPass {
		t.Fatalf("original = covered %v %+v, want a covered reply with no rejected token that fails strict scoring", original.Covered, c)
	}
	if want := []string{citeCWE, citeScope}; !reflect.DeepEqual(original.Critique.EvidenceTokens, want) {
		t.Fatalf("parsed critique = %v, want %v", original.Critique.EvidenceTokens, want)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAIEvaluationReport(encoded); err != nil {
		t.Fatalf("LoadAIEvaluationReport(original): %v", err)
	}

	for _, tc := range []struct {
		name  string
		reply []string
		ok    bool
	}{
		{name: "required identifiers under the original critique", reply: []string{citeCWE, citeLocation}},
		{name: "parsed identifiers in reply order", reply: []string{citeScope, citeCWE}, ok: true},
		{name: "repeated identifier", reply: []string{citeCWE, citeScope, citeCWE}},
		{name: "one parsed identifier dropped", reply: []string{citeCWE}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := cloneReport(t, report)
			rubric := *tampered.Results[0].Citation
			rubric.ReplyCitations = append([]string(nil), tc.reply...)
			scored := scoreCitation(rubric, tampered.Results[0].Covered, tampered.Results[0].Critique)
			tampered.Results[0].Citation = &scored
			tampered.Citations = evaluationCitationMetrics(tampered.Results)
			tampered.RunID = evaluationRunID(tampered)
			if tc.name == "required identifiers under the original critique" && !scored.StrictPass {
				t.Fatalf("re-scored citation = %+v, want the forged strict pass this test guards against", scored)
			}

			validateErr := tampered.Validate()
			b, err := json.Marshal(tampered)
			if err != nil {
				t.Fatal(err)
			}
			_, loadErr := LoadAIEvaluationReport(b)
			if tc.ok {
				if validateErr != nil || loadErr != nil {
					t.Fatalf("validate = %v, load = %v, want both to accept", validateErr, loadErr)
				}
				return
			}
			if validateErr == nil || loadErr == nil {
				t.Fatalf("validate = %v, load = %v, want both to reject", validateErr, loadErr)
			}
		})
	}
}

// A covered reply with a rejected token is checked against the parsed critique too. The reply below
// pads ev:cwe and cites ev:scope against a rubric that requires only ev:source_location. The parser
// trims the padded token, so the critique holds ev:cwe and ev:scope, while the record keeps ev:scope
// and counts one rejected token. Swapping the kept identifier for the required one, then recomputing
// the score, the metrics and the run ID, would credit a complete citation the critique never made.
// Validation and read-back must refuse that record and any count the parsed critique cannot explain.
// They must also refuse a parsed critique the parser could not have produced: keeping ev:scope and the
// rejected token while the critique names an identifier that was never supplied.
func TestStoredPaddedReplyCitationsMustMatchTheParsedCritique(t *testing.T) {
	required := []string{citeLocation}
	dataset := citationDataset(citationCase("padded", AIEvaluationTruePositive, required, nil))
	llm := &fixedReplyLLM{proposer: map[string]string{"padded": proposerReply(`[" ev:cwe","ev:scope"]`)}}
	coord := fptriage.NewWithIdentity(llm, "fixture-provider", "fixture-proposer").
		WithIndependentVerifier(llm, "fixture-provider", "fixture-verifier", ports.AIIndependenceModelFamily)
	reader := NewAIEvaluationSourceReader(dataset)
	triager := fptriage.NewTriager(coord, func(string) ports.SourceSnippetReader { return reader })

	report, err := EvaluateFPTriage(context.Background(), dataset, citationRun(), triager)
	if err != nil {
		t.Fatalf("EvaluateFPTriage: %v", err)
	}
	if len(report.Results) != 1 || report.Results[0].Citation == nil {
		t.Fatalf("results = %+v, want one citation-scored case", report.Results)
	}
	original := report.Results[0]
	c := original.Citation
	if !original.Covered || c.CitationSource != citationSourceReply || !reflect.DeepEqual(c.ReplyCitations, []string{citeScope}) ||
		c.ReplyRejected != 1 || c.ReplyRejectedRepeats != 0 || c.Complete || c.RequiredCited != 0 {
		t.Fatalf("original = covered %v %+v, want a covered reply keeping ev:scope with one rejected token and no required citation", original.Covered, c)
	}
	if want := []string{citeCWE, citeScope}; !reflect.DeepEqual(original.Critique.EvidenceTokens, want) {
		t.Fatalf("parsed critique = %v, want %v", original.Critique.EvidenceTokens, want)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("report.Validate(original): %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAIEvaluationReport(encoded); err != nil {
		t.Fatalf("LoadAIEvaluationReport(original): %v", err)
	}

	for _, tc := range []struct {
		name     string
		reply    []string
		rejected int
		parsed   []string
		ok       bool
	}{
		{name: "required identifier kept in place of the parsed one", reply: []string{citeLocation}, rejected: 1},
		{name: "parsed identifier replaced by an unsupplied one", reply: []string{citeScope}, rejected: 1, parsed: []string{"ev:invented", citeScope}},
		{name: "the other parsed identifier kept", reply: []string{citeCWE}, rejected: 1, ok: true},
		{name: "rejected token dropped", reply: []string{citeScope}},
		{name: "extra rejected token", reply: []string{citeScope}, rejected: 2},
		{name: "both parsed identifiers kept beside the rejected token", reply: []string{citeCWE, citeScope}, rejected: 1},
		{name: "kept identifier repeated", reply: []string{citeScope, citeScope}, rejected: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := cloneReport(t, report)
			if tc.parsed != nil {
				tampered.Results[0].Critique.EvidenceTokens = append([]string(nil), tc.parsed...)
			}
			rubric := *tampered.Results[0].Citation
			rubric.ReplyCitations = append([]string(nil), tc.reply...)
			rubric.ReplyRejected = tc.rejected
			scored := scoreCitation(rubric, tampered.Results[0].Covered, tampered.Results[0].Critique)
			tampered.Results[0].Citation = &scored
			tampered.Citations = evaluationCitationMetrics(tampered.Results)
			tampered.RunID = evaluationRunID(tampered)
			if tc.name == "required identifier kept in place of the parsed one" && (!scored.Complete || scored.RequiredCited != 1) {
				t.Fatalf("re-scored citation = %+v, want the forged complete citation this test guards against", scored)
			}

			validateErr := tampered.Validate()
			b, err := json.Marshal(tampered)
			if err != nil {
				t.Fatal(err)
			}
			_, loadErr := LoadAIEvaluationReport(b)
			if tc.ok {
				if validateErr != nil || loadErr != nil {
					t.Fatalf("validate = %v, load = %v, want both to accept", validateErr, loadErr)
				}
				return
			}
			if validateErr == nil || loadErr == nil {
				t.Fatalf("validate = %v, load = %v, want both to reject", validateErr, loadErr)
			}
		})
	}
}

// replyMatchesParsedCitations follows the parser: every rejected token of a covered reply is a padded
// identifier the parser trimmed into the critique, so kept and rejected tokens together account for
// the parsed identifiers. Every parsed identifier must be supplied, and the parser accepts at most
// fptriage.MaxEvidenceCitations of them.
func TestReplyMatchesParsedCitations(t *testing.T) {
	parsed := []string{citeCWE, citeScope}
	supplied := setOf([]string{citeCWE, citeScope, citeLocation})
	atLimit := make([]string, 0, fptriage.MaxEvidenceCitations+1)
	for i := 0; i <= fptriage.MaxEvidenceCitations; i++ {
		atLimit = append(atLimit, fmt.Sprintf("ev:id_%02d", i))
	}
	wide := setOf(atLimit)
	for _, tc := range []struct {
		name              string
		reply             []string
		rejected, repeats int
		parsed            []string
		supplied          map[string]struct{}
		want              bool
	}{
		{name: "exact match in reply order", reply: []string{citeScope, citeCWE}, parsed: parsed, want: true},
		{name: "one padded identifier", reply: []string{citeScope}, rejected: 1, parsed: parsed, want: true},
		{name: "every identifier padded", rejected: 2, parsed: parsed, want: true},
		{name: "kept identifier outside the critique", reply: []string{citeLocation}, rejected: 1, parsed: parsed},
		{name: "rejected count too low", reply: []string{citeScope}, parsed: parsed},
		{name: "rejected count too high", reply: []string{citeScope}, rejected: 2, parsed: parsed},
		{name: "repeated unknown token", reply: []string{citeScope}, rejected: 1, repeats: 1, parsed: parsed},
		{name: "kept identifier repeated", reply: []string{citeScope, citeScope}, parsed: parsed},
		{name: "empty critique", parsed: nil},
		{name: "unsorted critique", reply: []string{citeScope, citeCWE}, parsed: []string{citeScope, citeCWE}},
		{name: "padded token trimmed into an unsupplied identifier", reply: []string{citeScope}, rejected: 1, parsed: []string{"ev:invented", citeScope}},
		{name: "unsupplied identifier with no rejected token", reply: []string{"ev:invented", citeScope}, parsed: []string{"ev:invented", citeScope}},
		{name: "parser limit reached", reply: atLimit[1:fptriage.MaxEvidenceCitations], rejected: 1, parsed: atLimit[:fptriage.MaxEvidenceCitations], supplied: wide, want: true},
		{name: "parser limit exceeded", reply: atLimit[1:], rejected: 1, parsed: atLimit, supplied: wide},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := tc.supplied
			if set == nil {
				set = supplied
			}
			if got := replyMatchesParsedCitations(tc.reply, tc.rejected, tc.repeats, tc.parsed, set); got != tc.want {
				t.Fatalf("replyMatchesParsedCitations(%v, %d, %d, %v) = %v, want %v", tc.reply, tc.rejected, tc.repeats, tc.parsed, got, tc.want)
			}
		})
	}
}
