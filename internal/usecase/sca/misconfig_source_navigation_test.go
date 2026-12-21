package sca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestOverlaySourceNavigationSurvivesReopen(t *testing.T) {
	fixture := filepath.Join("..", "..", "infrastructure", "tools", "misconfig", "testdata", "kustomize_attribution")
	rendered, err := os.ReadFile(filepath.Join(fixture, "rendered", "additions.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// YAML resources are independent here. Reverse their document order without
	// changing the overlay, fields, or expected authored locations.
	docs := strings.Split(strings.ReplaceAll(string(rendered), "\r\n", "\n"), "\n---\n")
	if len(docs) != 2 {
		t.Fatalf("expected two recorded resources, got %d", len(docs))
	}
	slices.Reverse(docs)
	want := map[string]struct {
		location finding.SourceLocation
		resource string
		field    string
	}{
		"kubernetes-privileged":              {finding.SourceLocation{File: "overlay/job-patch.yaml", StartLine: 11, EndLine: 11, Origin: ports.MisconfigLocationField}, "Job/migrate container=migrate", "privileged: true"},
		"kubernetes-allow-priv-escalation":   {finding.SourceLocation{File: "overlay/job-patch.yaml", StartLine: 12, EndLine: 12, Origin: ports.MisconfigLocationField}, "Job/migrate container=migrate", "allowPrivilegeEscalation: true"},
		"kubernetes-dangerous-capability":    {finding.SourceLocation{File: "overlay/job-caps.yaml", StartLine: 4, EndLine: 4, Origin: ports.MisconfigLocationField}, "Job/migrate container=migrate", "add:"},
		"kubernetes-host-network":            {finding.SourceLocation{File: "overlay/kustomization.yaml", StartLine: 20, EndLine: 20, Origin: ports.MisconfigLocationField}, "Deployment/web", "hostNetwork: true"},
		"kubernetes-host-pid":                {finding.SourceLocation{File: "base/web.yaml", StartLine: 8, EndLine: 8, Origin: ports.MisconfigLocationField}, "Deployment/web", "hostPID: true"},
		"kubernetes-image-no-digest":         {finding.SourceLocation{File: "base/job.yaml", StartLine: 11, EndLine: 11, Origin: ports.MisconfigLocationField}, "Job/migrate container=migrate", "image: registry.example/migrate:1.0"},
		"kubernetes-default-service-account": {finding.SourceLocation{File: "base/job.yaml", StartLine: 2, EndLine: 2, Origin: ports.MisconfigLocationResource}, "Job/migrate", "kind: Job"},
	}
	type identity struct {
		id      shared.ID
		dedup   string
		version int
	}
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	store := memory.NewFindingRepository()
	var firstIdentities map[string]identity
	for _, output := range [][]byte{rendered, []byte(strings.Join(docs, "\n---\n"))} {
		scanner := misconfig.New().WithKustomizeRunner(overlayRenders{"overlay": output})
		raws, err := scanner.ScanConfigs(ctx, filepath.Join(fixture, "additions"))
		if err != nil {
			t.Fatal(err)
		}
		var selected []ports.MisconfigRawFinding
		for _, raw := range raws {
			if expected, ok := want[raw.RuleID]; ok && raw.Rendered != "" && raw.Resource == expected.resource {
				selected = append(selected, raw)
			}
		}
		if len(selected) != len(want) {
			t.Fatalf("selected %d recorded findings, want %d", len(selected), len(want))
		}
		mapped := buildMisconfigFindings("source-navigation", selected, time.Unix(1700000000, 0).UTC(), shared.SeverityLow)
		if err := store.Upsert(ctx, mapped); err != nil {
			t.Fatal(err)
		}
		for i := range mapped {
			mapped[i].SourceLocation = nil
		}
		if err := store.Upsert(ctx, mapped); err != nil {
			t.Fatal(err)
		}
		reopened, err := store.ListByEngagement(ctx, "source-navigation")
		if err != nil {
			t.Fatal(err)
		}
		if len(reopened) != len(want) {
			t.Fatalf("reopened %d findings, want %d", len(reopened), len(want))
		}
		wire, err := json.Marshal(reopened)
		if err != nil {
			t.Fatal(err)
		}
		var items []finding.Finding
		if err := json.Unmarshal(wire, &items); err != nil {
			t.Fatal(err)
		}
		identities := make(map[string]identity, len(items))
		for _, item := range items {
			expected := want[item.RuleKey]
			if item.SourceLocation == nil || *item.SourceLocation != expected.location || !strings.HasPrefix(item.Description, expected.resource+" [") {
				t.Fatalf("%s reopened location %+v, want %+v", item.RuleKey, item.SourceLocation, expected.location)
			}
			content, err := os.ReadFile(filepath.Join(fixture, "additions", filepath.FromSlash(item.SourceLocation.File)))
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(content), "\n")
			if line := item.SourceLocation.StartLine; line > len(lines) || !strings.Contains(lines[line-1], expected.field) {
				t.Fatalf("%s %s:%d does not show %q", item.RuleKey, item.SourceLocation.File, line, expected.field)
			}
			if item.SourceLocation.Origin == ports.MisconfigLocationResource && !strings.Contains(item.Description, "Location: the resource declaration.") {
				t.Fatalf("fallback lacks qualification: %s", item.Description)
			}
			identities[item.RuleKey] = identity{item.ID, item.DedupKey, item.Version}
		}
		if firstIdentities != nil && !reflect.DeepEqual(firstIdentities, identities) {
			t.Fatalf("resource order changed finding identity: %v, want %v", identities, firstIdentities)
		}
		firstIdentities = identities
		report, err := exportuc.MarshalSARIF(items, "test", exportuc.SARIFOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var log exportuc.SARIFLog
		if err := json.Unmarshal(report, &log); err != nil {
			t.Fatal(err)
		}
		if len(log.Runs) != 1 || len(log.Runs[0].Results) != len(want) {
			t.Fatalf("unexpected SARIF results: %+v", log.Runs)
		}
		for _, result := range log.Runs[0].Results {
			expected := want[result.RuleID].location
			if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation == nil {
				t.Fatalf("%s has no SARIF source link", result.RuleID)
			}
			link := result.Locations[0].PhysicalLocation
			if link.ArtifactLocation.URI != expected.File || link.Region == nil || link.Region.StartLine != expected.StartLine {
				t.Fatalf("%s SARIF link = %s:%+v, want %s:%d", result.RuleID, link.ArtifactLocation.URI, link.Region, expected.File, expected.StartLine)
			}
			message := result.Locations[0].Message
			if expected.Origin == ports.MisconfigLocationResource && (message == nil || message.Text != "Resource declaration") {
				t.Fatalf("%s SARIF fallback lacks qualification: %+v", result.RuleID, message)
			}
		}
	}
}
