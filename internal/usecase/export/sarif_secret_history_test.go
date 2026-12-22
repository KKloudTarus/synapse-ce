package export

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

const (
	syntheticHistoryRevA = "1111111111111111111111111111111111111111"
	syntheticHistoryRevB = "2222222222222222222222222222222222222222"

	// Inert, pre-redacted placeholders: never a real credential pattern.
	syntheticSnippetA = "SYN******01"
	syntheticSnippetB = "SYN******02"
	syntheticAuthorA  = "synthetic-author-a@example.invalid"
)

// syntheticSecretHistoryFindings are two pre-redacted observations of one rule at one path and line in
// two different revisions. Only the redacted placeholder and a synthetic author marker ride along in
// Description, which must never reach the shared rule definition or a result.
func syntheticSecretHistoryFindings() []finding.Finding {
	location := &finding.SourceLocation{File: "config.py", StartLine: 1, EndLine: 1}
	return []finding.Finding{
		{
			ID: "history-a", EngagementID: "e-history",
			Title: "Hardcoded secret (config.py:1)", Description: syntheticSnippetA + " introduced by " + syntheticAuthorA,
			Severity: shared.SeverityCritical, Status: finding.StatusOpen,
			Kind: finding.KindSecret, RuleKey: "synthetic-token-rule",
			DedupKey:       "secret:synthetic-token-rule:config.py:1:history:" + syntheticHistoryRevA,
			SourceLocation: location,
		},
		{
			ID: "history-b", EngagementID: "e-history",
			Title: "Hardcoded secret (config.py:1)", Description: syntheticSnippetB,
			Severity: shared.SeverityCritical, Status: finding.StatusOpen,
			Kind: finding.KindSecret, RuleKey: "synthetic-token-rule",
			DedupKey:       "secret:synthetic-token-rule:config.py:1:history:" + syntheticHistoryRevB,
			SourceLocation: &finding.SourceLocation{File: "config.py", StartLine: 1, EndLine: 1},
		},
	}
}

func assertNoSyntheticSecretMetadata(t *testing.T, data []byte) {
	t.Helper()
	for _, banned := range []string{syntheticAuthorA, syntheticSnippetA, syntheticSnippetB} {
		if strings.Contains(string(data), banned) {
			t.Errorf("SARIF leaked pre-redacted occurrence metadata %q: %s", banned, data)
		}
	}
}

func syntheticCatalogMeta(string) (SARIFRuleMeta, bool) {
	return SARIFRuleMeta{Description: "Synthetic catalog description", Remediation: "Rotate the synthetic token."}, true
}

// TestSARIFSecretHistoryLocationAndRevision keeps two revisions of one redacted observation apart in
// SARIF: both survive with their own location, fingerprint and introducing revision, with and without a
// rule catalog, and replay is byte-identical.
func TestSARIFSecretHistoryLocationAndRevision(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts SARIFOptions
	}{
		{name: "no rule catalog"},
		{name: "with rule catalog", opts: SARIFOptions{RuleMeta: syntheticCatalogMeta}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := buildSARIF(syntheticSecretHistoryFindings(), "v9", tc.opts)
			results := log.Runs[0].Results
			if len(results) != 2 {
				t.Fatalf("got %d results, want 2", len(results))
			}
			seenFingerprints := map[string]bool{}
			seenRevisions := map[string]bool{}
			for i, result := range results {
				if result.RuleID != "synthetic-token-rule" {
					t.Errorf("result %d: ruleId = %q, want synthetic-token-rule", i, result.RuleID)
				}
				if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
					t.Fatalf("result %d: want one physical location, got %+v", i, result.Locations)
				}
				phys := result.Locations[0].PhysicalLocation
				if phys.ArtifactLocation.URI != "config.py" || phys.Region == nil || phys.Region.StartLine != 1 {
					t.Errorf("result %d: location = %+v, want config.py:1", i, phys)
				}
				fingerprint := result.PartialFingerprints[sarifFingerprintKey]
				if fingerprint == "" || seenFingerprints[fingerprint] {
					t.Errorf("result %d: fingerprint %q is missing or shared", i, fingerprint)
				}
				seenFingerprints[fingerprint] = true
				revision, _ := result.Properties["synapse.historyRevision"].(string)
				if revision == "" || seenRevisions[revision] {
					t.Errorf("result %d: synapse.historyRevision %q is missing or shared", i, revision)
				}
				seenRevisions[revision] = true
			}
			if !seenRevisions[syntheticHistoryRevA] || !seenRevisions[syntheticHistoryRevB] {
				t.Errorf("revisions present = %v, want both %s and %s", seenRevisions, syntheticHistoryRevA, syntheticHistoryRevB)
			}

			first, err := MarshalSARIF(syntheticSecretHistoryFindings(), "v9", tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			second, err := MarshalSARIF(syntheticSecretHistoryFindings(), "v9", tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if string(first) != string(second) {
				t.Error("replaying the same history findings produced different SARIF")
			}
			assertNoSyntheticSecretMetadata(t, first)

			// The shared rule definition must not carry one occurrence's private description.
			for _, rule := range log.Runs[0].Tool.Driver.Rules {
				if rule.FullDescription != nil && strings.Contains(rule.FullDescription.Text, "SYN******") {
					t.Errorf("rule %q fullDescription leaked an occurrence description: %q", rule.ID, rule.FullDescription.Text)
				}
			}
		})
	}
}

// TestSARIFSecretHistoryLegacyPre0293 recovers file:line (and the revision when present) from rows stored
// before structured source locations existed, and still fails closed on an unsafe path.
func TestSARIFSecretHistoryLegacyPre0293(t *testing.T) {
	legacy := func(id, description, key string) finding.Finding {
		return finding.Finding{
			ID: shared.ID(id), Title: "Hardcoded secret (config.py:1)", Description: description,
			Severity: shared.SeverityCritical, Status: finding.StatusOpen,
			Kind: finding.KindSecret, RuleKey: "synthetic-token-rule", DedupKey: key,
		}
	}
	findings := []finding.Finding{
		legacy("legacy-a", syntheticSnippetA, "secret:synthetic-token-rule:config.py:1:history:"+syntheticHistoryRevA),
		legacy("legacy-b", syntheticSnippetB, "secret:synthetic-token-rule:config.py:1:history"),
	}
	log := buildSARIF(findings, "v9", SARIFOptions{})
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	for i, result := range results {
		if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
			t.Fatalf("legacy result %d: want one physical location, got %+v", i, result.Locations)
		}
		phys := result.Locations[0].PhysicalLocation
		if phys.ArtifactLocation.URI != "config.py" || phys.Region == nil || phys.Region.StartLine != 1 {
			t.Errorf("legacy result %d: location = %+v, want config.py:1", i, phys)
		}
	}
	if got, _ := results[0].Properties["synapse.historyRevision"].(string); got != syntheticHistoryRevA {
		t.Errorf("legacy revision = %q, want %q", got, syntheticHistoryRevA)
	}
	if _, ok := results[1].Properties["synapse.historyRevision"]; ok {
		t.Error("a history key without a revision must not invent one")
	}

	// A row stored without a rule key falls back to the rule id embedded in the dedup key.
	noRuleKey := legacy("legacy-no-rule-key", syntheticSnippetA, "secret:synthetic-token-rule:config.py:1:history:"+syntheticHistoryRevB)
	noRuleKey.RuleKey = ""
	unkeyed := buildSARIF([]finding.Finding{noRuleKey}, "v9", SARIFOptions{}).Runs[0].Results[0]
	if unkeyed.RuleID != "synthetic-token-rule" || len(unkeyed.Locations) != 1 || unkeyed.Locations[0].PhysicalLocation == nil ||
		unkeyed.Locations[0].PhysicalLocation.ArtifactLocation.URI != "config.py" ||
		unkeyed.Locations[0].PhysicalLocation.Region == nil || unkeyed.Locations[0].PhysicalLocation.Region.StartLine != 1 {
		t.Errorf("legacy row without a rule key: ruleId %q, locations %+v, want synthetic-token-rule at config.py:1", unkeyed.RuleID, unkeyed.Locations)
	}
	if got, _ := unkeyed.Properties["synapse.historyRevision"].(string); got != syntheticHistoryRevB {
		t.Errorf("legacy row without a rule key: revision = %q, want %q", got, syntheticHistoryRevB)
	}

	for _, key := range []string{
		"secret:synthetic-token-rule:../outside.py:1:history:" + syntheticHistoryRevA,
		"secret:synthetic-token-rule:config.py:1:history:" + syntheticHistoryRevA + ":extra",
	} {
		bad := buildSARIF([]finding.Finding{legacy("legacy-bad", syntheticSnippetA, key)}, "v9", SARIFOptions{})
		result := bad.Runs[0].Results[0]
		if len(result.Locations) != 0 {
			t.Errorf("key %q: unsafe history location should be dropped, got %+v", key, result.Locations)
		}
		if _, ok := result.Properties["synapse.historyRevision"]; ok {
			t.Errorf("key %q: unsafe history key must not expose a revision", key)
		}
	}
}

// TestSARIFSecretHistoryMemoryRoundtrip replays the same two redacted observations through the stored
// finding path and exports them: the unique identity count stays 2, stored versions stay 1, and the
// source locations and revisions survive without leaking occurrence metadata.
func TestSARIFSecretHistoryMemoryRoundtrip(t *testing.T) {
	ctx := context.Background()
	repo := memory.NewFindingRepository()
	findings := syntheticSecretHistoryFindings()
	if err := repo.Upsert(ctx, findings); err != nil {
		t.Fatal(err)
	}
	if err := repo.Upsert(ctx, findings); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.ListByEngagement(ctx, "e-history")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored findings = %d, want 2", len(stored))
	}
	for _, item := range stored {
		if item.Version != 1 {
			t.Errorf("finding %s: version = %d after replay, want 1", item.DedupKey, item.Version)
		}
		if item.SourceLocation == nil || item.SourceLocation.File != "config.py" || item.SourceLocation.StartLine != 1 {
			t.Errorf("finding %s: source location = %+v, want config.py:1", item.DedupKey, item.SourceLocation)
		}
	}

	svc := NewService(repo, fixedClock{}, "v1")
	first, err := svc.SARIF(ctx, "e-history")
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.SARIF(ctx, "e-history")
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Runs[0].Results) != 2 {
		t.Fatalf("exported results = %d, want 2", len(first.Runs[0].Results))
	}
	revisions := map[string]bool{}
	for _, result := range first.Runs[0].Results {
		if revision, _ := result.Properties["synapse.historyRevision"].(string); revision != "" {
			revisions[revision] = true
		}
	}
	if !revisions[syntheticHistoryRevA] || !revisions[syntheticHistoryRevB] {
		t.Errorf("exported revisions = %v, want both revisions", revisions)
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstJSON) != string(secondJSON) {
		t.Error("re-exporting the stored history findings produced different SARIF")
	}
	assertNoSyntheticSecretMetadata(t, firstJSON)
}

// TestSARIFSecretHistoryKeyValidation pins which legacy dedup keys may yield a location and a
// synapse.historyRevision: only a secret key anchored on the finding's own rule, whose revision is a git
// object id. Any other text in the revision position is rejected rather than copied into the export.
func TestSARIFSecretHistoryKeyValidation(t *testing.T) {
	const fullSHA256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	tests := []struct {
		name         string
		kind         finding.Kind
		ruleKey      string
		key          string
		wantRevision string
		wantFile     string // "" means the result must carry no location
		wantLine     int
	}{
		{name: "abbreviated uppercase id", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:ABCDEF1", wantRevision: "ABCDEF1", wantFile: "config.py", wantLine: 1},
		{name: "full sha-256 id", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:" + fullSHA256, wantRevision: fullSHA256, wantFile: "config.py", wantLine: 1},
		{name: "rule key containing a colon", ruleKey: "vendor:token",
			key: "secret:vendor:token:config.py:1:history:" + syntheticHistoryRevA, wantRevision: syntheticHistoryRevA, wantFile: "config.py", wantLine: 1},
		{name: "key anchored on another rule", ruleKey: "synthetic-token-rule",
			key: "secret:other-rule:config.py:1:history:" + syntheticHistoryRevA},
		{name: "empty revision", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:"},
		{name: "revision shorter than an abbreviated id", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:abc123"},
		{name: "revision longer than a sha-256 id", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:" + fullSHA256 + "0"},
		{name: "revision with a tab", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:1111111\t1111111"},
		{name: "revision with a NUL", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:1111111\x001111111"},
		{name: "revision with markup", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:<script>"},
		{name: "revision with a bidi override", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:\u202e" + syntheticHistoryRevA},
		{name: "revision with a zero-width space", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:1111111\u200b1111111"},
		{name: "revision with invalid utf-8", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:config.py:1:history:1111111\xff1111111"},
		// A working-tree file literally named "foo:9:history" at line 4 keeps its own location and gains
		// no revision from its line number.
		{name: "working-tree file named like a history key", ruleKey: "synthetic-token-rule",
			key: "secret:synthetic-token-rule:foo:9:history:4", wantFile: "foo:9:history", wantLine: 4},
		{name: "history suffix outside a secret key", kind: finding.KindMisconfig, ruleKey: "synthetic-misconfig-rule",
			key: "misconfig:synthetic-misconfig-rule:Dockerfile:5:history"},
		{name: "revision outside a secret key", kind: finding.KindMisconfig,
			key: "misconfig:synthetic-misconfig-rule:Dockerfile:5:history:abcdef1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind := tt.kind
			if kind == "" {
				kind = finding.KindSecret
			}
			item := finding.Finding{
				ID: "history-key", Title: "Synthetic finding", Severity: shared.SeverityHigh, Status: finding.StatusOpen,
				Kind: kind, RuleKey: tt.ruleKey, DedupKey: tt.key,
			}
			result := buildSARIF([]finding.Finding{item}, "v9", SARIFOptions{}).Runs[0].Results[0]
			revision, hasRevision := result.Properties["synapse.historyRevision"]
			if tt.wantRevision == "" && hasRevision {
				t.Errorf("synapse.historyRevision = %q, want none", revision)
			}
			if tt.wantRevision != "" && revision != tt.wantRevision {
				t.Errorf("synapse.historyRevision = %v, want %q", revision, tt.wantRevision)
			}
			if tt.wantFile == "" {
				if len(result.Locations) != 0 {
					t.Errorf("locations = %+v, want none", result.Locations)
				}
				return
			}
			if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
				t.Fatalf("locations = %+v, want %s:%d", result.Locations, tt.wantFile, tt.wantLine)
			}
			phys := result.Locations[0].PhysicalLocation
			if phys.ArtifactLocation.URI != tt.wantFile || phys.Region == nil || phys.Region.StartLine != tt.wantLine {
				t.Errorf("location = %+v, want %s:%d", phys, tt.wantFile, tt.wantLine)
			}
		})
	}
}
