package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func gateFinding(key string, sev shared.Severity, scope string) finding.Finding {
	return finding.Finding{DedupKey: key, Severity: sev, Scope: scope, Title: key}
}

func TestEvaluateFindingGateCountsFindingsWithoutASeverity(t *testing.T) {
	findings := []finding.Finding{
		gateFinding("high", shared.SeverityHigh, ""),
		gateFinding("low", shared.SeverityLow, ""),
		gateFinding("unknown", shared.SeverityUnknown, ""),
		gateFinding("empty", "", ""),
		gateFinding("bogus", "severe", ""),
		gateFinding("unknown-test", shared.SeverityUnknown, sbom.ScopeTest),
		gateFinding("high-test", shared.SeverityHigh, sbom.ScopeTest),
		gateFinding("unknown-accepted", shared.SeverityUnknown, ""),
		gateFinding("unknown-verify", shared.SeverityUnknown, ""),
		gateFinding("unknown-ai", shared.SeverityUnknown, ""),
		gateFinding("high-ai", shared.SeverityHigh, ""),
	}
	res := &scauc.ScanResult{
		Findings:           findings,
		SuppressedFindings: []scauc.SuppressedFinding{{DedupKey: "unknown-accepted"}},
		NeedsVerification:  []scauc.NeedsVerifyFinding{{DedupKey: "unknown-verify"}},
	}
	ai := map[string]bool{"unknown-ai": true, "high-ai": true}

	cases := []struct {
		name          string
		failOn        shared.Severity
		failOnUnknown bool
		includeTest   bool
		want          findingGate
	}{
		{name: "default high", failOn: shared.SeverityHigh,
			want: findingGate{FailOn: shared.SeverityHigh, AtOrAbove: 1, UnratedNotJudged: 3, BackgroundExempt: 2, AIExempt: 1}},
		{name: "info is still above unrated", failOn: shared.SeverityInfo,
			want: findingGate{FailOn: shared.SeverityInfo, AtOrAbove: 2, UnratedNotJudged: 3, BackgroundExempt: 2, AIExempt: 1}},
		{name: "fail on unknown", failOn: shared.SeverityHigh, failOnUnknown: true,
			want: findingGate{FailOn: shared.SeverityHigh, FailOnUnknown: true, AtOrAbove: 1, UnratedJudged: 3, BackgroundExempt: 2, AIExempt: 1}},
		{name: "include test gates test scope", failOn: shared.SeverityHigh, includeTest: true,
			want: findingGate{FailOn: shared.SeverityHigh, AtOrAbove: 2, UnratedNotJudged: 4, AIExempt: 1}},
		{name: "include test with fail on unknown", failOn: shared.SeverityHigh, failOnUnknown: true, includeTest: true,
			want: findingGate{FailOn: shared.SeverityHigh, FailOnUnknown: true, AtOrAbove: 2, UnratedJudged: 4, AIExempt: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateFindingGate(res, tc.failOn, tc.failOnUnknown, tc.includeTest, ai)
			if got != tc.want {
				t.Fatalf("gate = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEvaluateFindingGateWithoutUnratedFindingsIsUnchanged(t *testing.T) {
	res := &scauc.ScanResult{Findings: []finding.Finding{gateFinding("a", shared.SeverityCritical, ""), gateFinding("b", shared.SeverityMedium, "")}}
	got := evaluateFindingGate(res, shared.SeverityHigh, false, false, nil)
	if got.AtOrAbove != 1 || got.UnratedNotJudged != 0 || got.UnratedJudged != 0 {
		t.Fatalf("gate = %+v", got)
	}
	var buf bytes.Buffer
	got.writeNotices(&buf)
	if buf.Len() != 0 {
		t.Fatalf("unexpected notices: %q", buf.String())
	}
	if evaluateFindingGate(nil, shared.SeverityHigh, true, false, nil).failing() != 0 {
		t.Fatal("a nil result must not fail the gate")
	}
}

func TestFindingGateNoticesAndVerdict(t *testing.T) {
	cases := []struct {
		name       string
		gate       findingGate
		wantNotice string
		wantErr    string
	}{
		{name: "clean", gate: findingGate{FailOn: shared.SeverityInfo}},
		{name: "unrated left out", gate: findingGate{FailOn: shared.SeverityInfo, UnratedNotJudged: 2},
			wantNotice: "2 finding(s) without a severity reported but not judged by --fail-on info (use --fail-on-unknown to fail on them)"},
		{name: "test scope", gate: findingGate{FailOn: shared.SeverityHigh, BackgroundExempt: 2},
			wantNotice: "2 background/test-scope finding(s) at or above high or without a severity reported but exempt from the gate (use --include-test to gate them; one without a severity also needs --fail-on-unknown)"},
		{name: "unrated judged only", gate: findingGate{FailOn: shared.SeverityHigh, FailOnUnknown: true, UnratedJudged: 2},
			wantErr: "2 finding(s) without a severity (--fail-on-unknown)"},
		{name: "both", gate: findingGate{FailOn: shared.SeverityHigh, FailOnUnknown: true, AtOrAbove: 1, UnratedJudged: 2},
			wantErr: "1 finding(s) at or above high and 2 without a severity (--fail-on-unknown)"},
		{name: "rated only", gate: findingGate{FailOn: shared.SeverityHigh, AtOrAbove: 3, UnratedNotJudged: 1},
			wantNotice: "1 finding(s) without a severity", wantErr: "3 finding(s) at or above high"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			tc.gate.writeNotices(&buf)
			if tc.wantNotice == "" && strings.Contains(buf.String(), "without a severity") {
				t.Fatalf("unexpected unrated notice: %q", buf.String())
			}
			if tc.wantNotice != "" && !strings.Contains(buf.String(), tc.wantNotice) {
				t.Fatalf("notices = %q, want %q", buf.String(), tc.wantNotice)
			}
			err := tc.gate.verdict()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("verdict = %v, want nil", err)
				}
				return
			}
			var gf gateFailure
			if !errors.As(err, &gf) || err.Error() != tc.wantErr {
				t.Fatalf("verdict = %v, want gate failure %q", err, tc.wantErr)
			}
		})
	}
}

// TestScanJSONDocumentKeepsTheResultAtTheTopLevel guards the --json shape: the gate and filters objects are
// added and every ScanResult key stays where existing consumers read it.
func TestScanJSONDocumentKeepsTheResultAtTheTopLevel(t *testing.T) {
	res := &scauc.ScanResult{Target: "t", ScanMode: "full", Findings: []finding.Finding{gateFinding("u", shared.SeverityUnknown, "")}}
	gate := evaluateFindingGate(res, shared.SeverityInfo, false, false, nil)
	raw, err := json.Marshal(scanJSONDocument{ScanResult: res, Gate: gate})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"target", "scan_mode", "findings", "engine_coverage", "gate", "filters"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("--json document lacks %q: %s", key, raw)
		}
	}
	var back findingGate
	if err := json.Unmarshal(doc["gate"], &back); err != nil || back != gate || back.UnratedNotJudged != 1 {
		t.Fatalf("gate = %+v (err %v), want %+v", back, err, gate)
	}
	plain, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	var plainDoc map[string]json.RawMessage
	if err := json.Unmarshal(plain, &plainDoc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != len(plainDoc)+2 {
		t.Fatalf("--json document has %d keys, want the %d ScanResult keys plus gate and filters", len(doc), len(plainDoc))
	}
}

// A test-scope finding without a severity stays exempt, and the run says so the way it does for a rated one.
func TestUnratedTestScopeFindingIsDisclosed(t *testing.T) {
	res := &scauc.ScanResult{Findings: []finding.Finding{gateFinding("u", shared.SeverityUnknown, sbom.ScopeTest)}}
	for _, failOnUnknown := range []bool{false, true} {
		gate := evaluateFindingGate(res, shared.SeverityHigh, failOnUnknown, false, nil)
		var buf bytes.Buffer
		gate.writeNotices(&buf)
		if gate.BackgroundExempt != 1 || gate.verdict() != nil || !strings.Contains(buf.String(), "1 background/test-scope finding(s)") {
			t.Errorf("fail-on-unknown %v: gate = %+v, verdict = %v, notices = %q", failOnUnknown, gate, gate.verdict(), buf.String())
		}
	}
}
