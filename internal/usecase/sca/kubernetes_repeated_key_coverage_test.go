package sca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A Kubernetes object (or List item) that repeats kind or apiVersion with a covered kind makes iac coverage
// partial, names the file in source warnings, and marks engine coverage incomplete, while a plain ConfigMap
// leaves iac coverage complete.
func TestIaCKubernetesRepeatedIdentityKeyMakesCoveragePartial(t *testing.T) {
	const repro = "apiVersion: v1\nkind: ConfigMap\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n  - name: c\n    image: x\n    securityContext:\n      privileged: true\n"
	const listRepro = "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    kind: Pod\n    metadata: {name: a}\n    spec:\n      containers:\n      - name: c\n        image: x\n        securityContext:\n          privileged: true\n"
	const plainCM = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  namespace: prod\ndata:\n  key: value\n"

	for _, tc := range []struct {
		name, file, body string
		partial          bool
	}{
		{"plain object repeated kind", "pod.yaml", repro, true},
		{"list item repeated kind", "list.yaml", listRepro, true},
		{"plain object repeated apiVersion", "pod.yml", "apiVersion: x/v1\napiVersion: v1\nkind: Pod\n", true},
		{"list item repeated apiVersion", "list.yml", "kind: List\nitems: [{apiVersion: x/v1, apiVersion: v1, kind: Pod}]\n", true},
		{"plain ConfigMap without repeated key", "cm.yaml", plainCM, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			if err := os.WriteFile(filepath.Join(workspace, tc.file), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: workspace}, &fakeAudit{}, &fakeDetector{})
			svc.SetMisconfigScanner(misconfig.New())
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			outcome, ok := result.engineOutcome("iac")
			if !ok || outcome.Execution != scanrun.EngineCompleted {
				t.Fatalf("iac outcome = %+v, present = %v", outcome, ok)
			}
			if !tc.partial {
				if outcome.Coverage != scanrun.CoverageComplete || outcome.Counts[scanrun.MeasureFilesUnscanned] != 0 {
					t.Fatalf("plain ConfigMap must keep iac complete: %+v", outcome)
				}
				return
			}
			if outcome.Coverage != scanrun.CoveragePartial || outcome.Reason != scanrun.ReasonAnalysisIncomplete {
				t.Fatalf("iac outcome = %+v, want partial / analysis_incomplete", outcome)
			}
			if outcome.Counts[scanrun.MeasureFilesUnscanned] != 1 {
				t.Fatalf("files_unscanned = %d, want 1", outcome.Counts[scanrun.MeasureFilesUnscanned])
			}
			if result.EngineCoverage.Status != scanrun.CoveragePartial || result.EngineCoverage.Complete() {
				t.Fatalf("engine coverage = %+v, want partial and incomplete", result.EngineCoverage)
			}
			if !strings.Contains(strings.Join(result.SourceWarnings, "\n"), tc.file) {
				t.Fatalf("source warnings %q do not name %s", result.SourceWarnings, tc.file)
			}
		})
	}
}
