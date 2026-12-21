package fptriage

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The collector sees the proposer's citations exactly as written, while the parser keeps its
// production decisions: it trims a padded identifier and rejects a repeated or unknown one.
func TestCitationDiagnosticsKeepRawRepliesWithoutChangingDecisions(t *testing.T) {
	tests := []struct {
		name       string
		reply      string
		wantRaw    []string
		wantErr    bool
		wantTokens string
	}{
		{name: "padded identifier is trimmed by the parser", reply: `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":[" ev:cwe"]}`, wantRaw: []string{" ev:cwe"}, wantTokens: "ev:cwe"},
		{name: "repeated identifier rejects the reply", reply: `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":["ev:cwe","ev:cwe"]}`, wantRaw: []string{"ev:cwe", "ev:cwe"}, wantErr: true},
		{name: "unknown identifier rejects the reply", reply: `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":["ev:cwe","ev:invented"]}`, wantRaw: []string{"ev:cwe", "ev:invented"}, wantErr: true},
		{name: "reply without JSON records no citations", reply: `not json`, wantRaw: []string{}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			llm := &evidenceLLM{replies: map[string]string{"proposer": tt.reply}}
			diagnostics := ports.NewAITriageCitationDiagnostics()
			ctx := ports.WithAITriageCitationDiagnostics(context.Background(), diagnostics)
			got := New(llm, "proposer").AssessWithEvidence(ctx, []finding.Finding{evidenceCandidate()}, nil, evidenceContext())[0]
			if (got.Err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", got.Err, tt.wantErr)
			}
			if !tt.wantErr && strings.Join(got.EvidenceTokens, ",") != tt.wantTokens {
				t.Fatalf("parsed tokens = %v, want %s", got.EvidenceTokens, tt.wantTokens)
			}
			raw, recorded := diagnostics.Raw(evidenceCandidate().DedupKey)
			if !recorded || strings.Join(raw, "|") != strings.Join(tt.wantRaw, "|") || len(raw) != len(tt.wantRaw) {
				t.Fatalf("raw = %q (recorded %v), want %q", raw, recorded, tt.wantRaw)
			}
		})
	}
}

// Without a collector in the context nothing is recorded and the decision is the same.
func TestCitationDiagnosticsAbsentInScans(t *testing.T) {
	llm := &evidenceLLM{replies: map[string]string{"proposer": `{"verdict":"sound","driver":"attacker_controlled","confidence":90,"evidence_tokens":[" ev:cwe"]}`}}
	got := New(llm, "proposer").AssessWithEvidence(context.Background(), []finding.Finding{evidenceCandidate()}, nil, evidenceContext())[0]
	if got.Err != nil || strings.Join(got.EvidenceTokens, ",") != "ev:cwe" {
		t.Fatalf("critique = %+v", got)
	}
}
