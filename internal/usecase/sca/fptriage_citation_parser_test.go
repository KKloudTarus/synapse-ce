package sca

import (
	"context"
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
