package sca

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestBuildMisconfigFindings(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	raws := []ports.MisconfigRawFinding{
		{File: "Dockerfile", Line: 1, RuleID: "dockerfile-run-as-root", Title: "Container runs as root", Severity: shared.SeverityHigh, Resource: "Dockerfile USER", Description: "runs as root"},
		{File: "k8s/pod.yaml", Line: 12, RuleID: "kubernetes-privileged", Title: "Privileged container", Severity: shared.SeverityHigh, Resource: "Pod/api container=app", Description: "privileged"},
		{File: "info.yaml", Line: 3, RuleID: "low-note", Title: "low", Severity: shared.SeverityLow, Description: "note"},
	}

	// minSeverity=medium must drop the low finding.
	got := buildMisconfigFindings("eng-1", raws, now, shared.SeverityMedium)
	if len(got) != 2 {
		t.Fatalf("want 2 findings (low dropped by threshold), got %d", len(got))
	}
	for i, f := range got {
		if f.Kind != finding.KindMisconfig {
			t.Errorf("finding %q must be Kind=misconfig, got %q", f.Title, f.Kind)
		}
		if f.RuleKey != raws[i].RuleID {
			t.Errorf("finding %q must have RuleKey = %q, got %q", f.Title, raws[i].RuleID, f.RuleKey)
		}
		if f.Class != finding.ClassFirstParty {
			t.Errorf("misconfig must be first-party, got %q", f.Class)
		}
		if f.ProposedBy != "" || f.RequiresEvidenceGate() {
			t.Errorf("misconfig is deterministic → must be ungated/publishable, finding %q gated", f.Title)
		}
		if f.DedupKey == "" || f.EngagementID != "eng-1" {
			t.Errorf("finding %q missing dedup/engagement wiring", f.Title)
		}
	}

	// Ungated findings survive the publishability gate with a zero evidence score.
	if pub := finding.Publishable(got); len(pub) != 2 {
		t.Errorf("all misconfig findings must be publishable, got %d/2", len(pub))
	}

	// Re-scan idempotency: same raws → same finding IDs (dedup upsert in place).
	again := buildMisconfigFindings("eng-1", raws, now, shared.SeverityMedium)
	if again[0].ID != got[0].ID || again[1].ID != got[1].ID {
		t.Error("re-scan must produce stable finding IDs for in-place upsert")
	}
}

// TestMisconfigDescriptionLabelsRenderedLocation keeps the report honest about what a location means for a
// finding on a rendered kustomization: a field location needs no note, a resource-level, patch-entry or
// generated location says so.
func TestMisconfigDescriptionLabelsRenderedLocation(t *testing.T) {
	base := ports.MisconfigRawFinding{RuleID: "kubernetes-privileged", Resource: "Job/migrate container=migrate", Description: "privileged"}
	cases := []struct {
		location string
		want     string
		absent   string
	}{
		{location: "", absent: "Location:"},
		{location: ports.MisconfigLocationField, absent: "Location:"},
		{location: ports.MisconfigLocationResource, want: "Location: the resource declaration."},
		{location: ports.MisconfigLocationRender, want: "Location: the kustomization that produced the resource."},
		{location: ports.MisconfigLocationPatch, want: "Location: the kustomization entry of the inline patch that set this field."},
	}
	for _, tc := range cases {
		t.Run("location="+tc.location, func(t *testing.T) {
			mr := base
			mr.Location = tc.location
			got := misconfigDescription(mr)
			if !strings.HasPrefix(got, "Job/migrate container=migrate [kubernetes-privileged]. privileged") {
				t.Fatalf("the rule description must lead unchanged, got %q", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q in %q", tc.want, got)
			}
			if tc.absent != "" && strings.Contains(got, tc.absent) {
				t.Errorf("a field or plain-file location carries no note, got %q", got)
			}
		})
	}
}

// A folded inline patch is attributed to its kustomization entry (the misconfig attribution test pins
// kustomization.yaml:7 with MisconfigLocationPatch for that fixture). The built finding must show that file
// and line together with wording that names the patch entry, and must not call the line the resource
// declaration, because the resource is declared in another file.
func TestMisconfigFindingFoldedPatchShowsPatchEntry(t *testing.T) {
	raw := ports.MisconfigRawFinding{
		File: "kustomization.yaml", Line: 7, RuleID: "kubernetes-host-pid", Title: "Pod shares the host PID namespace",
		Severity: shared.SeverityHigh, Resource: "Pod/p", Description: "hostPID: true", Location: ports.MisconfigLocationPatch,
	}
	got := buildMisconfigFindings("eng-1", []ports.MisconfigRawFinding{raw}, time.Unix(1700000000, 0).UTC(), shared.SeverityLow)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got))
	}
	f := got[0]
	if !strings.HasSuffix(f.Title, "(kustomization.yaml:7)") {
		t.Errorf("title must carry the patch entry's file and line, got %q", f.Title)
	}
	if !strings.Contains(f.Description, "Location: the kustomization entry of the inline patch that set this field.") {
		t.Errorf("description must name the patch entry, got %q", f.Description)
	}
	if strings.Contains(f.Description, "resource declaration") {
		t.Errorf("a patch entry must not be described as the resource declaration, got %q", f.Description)
	}
}
