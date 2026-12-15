package sca

import (
	"context"
	"encoding/json"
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
// but its text stays out of the IDs-only report and out of a report read back from those bytes. The
// reply below cites both required identifiers, then a harmless marker twice and once padded.
func TestEvaluateFPTriageKeepsRejectedReplyTextOutOfTheReport(t *testing.T) {
	const marker = "harmless-marker-7f3a91"
	required := []string{citeCWE, citeLocation}
	dataset := citationDataset(citationCase("marker", AIEvaluationTruePositive, required, nil))
	llm := &fixedReplyLLM{proposer: map[string]string{
		"marker": proposerReply(`["ev:cwe","ev:source_location","` + marker + `","` + marker + `"," ` + marker + `"]`),
	}}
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
	type counts struct {
		source                           string
		replyIDs                         []string
		rejected, repeats                int
		cited, valid, invalid, duplicate int
	}
	snapshot := func(c *AIEvaluationCitation) counts {
		return counts{source: c.CitationSource, replyIDs: c.ReplyCitations, rejected: c.ReplyRejected, repeats: c.ReplyRejectedRepeats,
			cited: c.Cited, valid: c.Valid, invalid: c.Invalid, duplicate: c.Duplicate}
	}
	// The first marker and the padded one are invalid; the second marker repeats the first.
	want := counts{source: citationSourceReply, replyIDs: []string{citeCWE, citeLocation}, rejected: 2, repeats: 1,
		cited: 5, valid: 2, invalid: 2, duplicate: 1}
	if got := snapshot(report.Results[0].Citation); !reflect.DeepEqual(got, want) {
		t.Fatalf("citation = %+v, want %+v", got, want)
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
	if got := snapshot(loaded.Results[0].Citation); !reflect.DeepEqual(got, want) {
		t.Fatalf("read-back citation = %+v, want %+v", got, want)
	}
	reencoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reencoded), marker) {
		t.Fatalf("read-back report contains the rejected reply text %q", marker)
	}
}

// A stored report cannot smuggle reply text back in: a reply citation that is not a supplied
// identifier, or rejected counts that cannot come from a reply, fail validation.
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
			scored := scoreCitation(rubric, true, ports.AICritique{Verdict: "sound", Driver: "attacker_controlled", Confidence: 90})
			if tc.tamper != nil {
				// Scoring drops reply counts under a critique source, so write them into the stored
				// record directly.
				tc.tamper(&scored)
			}
			err := validateCitationResult(AIEvaluationResult{CaseID: "stored", Covered: true,
				Critique: ports.AICritique{Verdict: "sound", Driver: "attacker_controlled", Confidence: 90}, Citation: &scored})
			if tc.ok && err != nil {
				t.Fatalf("validate: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("validate accepted the stored citation, want an error")
			}
		})
	}
}
