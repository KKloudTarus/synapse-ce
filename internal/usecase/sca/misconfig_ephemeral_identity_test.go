package sca

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type helmFixtureRunner struct {
	rendered []byte
}

func (r helmFixtureRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	if len(spec.Args) >= 1 && spec.Args[0] == "template" {
		return ports.ToolResult{Stdout: r.rendered}, nil
	}
	return ports.ToolResult{ExitCode: 1}, nil
}

// A Helm chart remaps every finding in a document to the template's kind line. Adding an ephemeral
// container (even sharing the app container's name) must store its own rows alongside the app and
// init container rows without colliding or changing the app, init, and Job control identities.
func TestHelmRenderedEphemeralContainersKeepDistinctRowsAndPreserveControls(t *testing.T) {
	const podBase = `---
# Source: app/templates/pod.yaml
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  serviceAccountName: web
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  initContainers:
    - name: migrate
      image: migrate:1.0@sha256:abc
      securityContext:
        allowPrivilegeEscalation: false
  containers:
    - name: web
      image: web:1.0@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`
	const jobDoc = `---
# Source: app/templates/job.yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: report
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: report
          image: report:1.0@sha256:abc
          securityContext:
            allowPrivilegeEscalation: true
`
	const ephemeralBlock = `  ephemeralContainers:
    - name: web
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
    - name: debug
      image: busybox:1.36@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
`
	scanAndStore := func(rendered string) []finding.Finding {
		t.Helper()
		root := t.TempDir()
		for rel, body := range map[string]string{
			"Chart.yaml":         "apiVersion: v2\nname: app\nversion: 0.1.0\n",
			"templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n",
			"templates/job.yaml": "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: report\n",
		} {
			p := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		raws, err := misconfig.New().WithHelmRunner(helmFixtureRunner{rendered: []byte(rendered)}).ScanConfigs(context.Background(), root)
		if err != nil {
			t.Fatalf("ScanConfigs: %v", err)
		}
		ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
		store := memory.NewFindingRepository()
		now := time.Unix(1700000000, 0).UTC()
		mapped := buildMisconfigFindings("eng-helm", raws, now, shared.SeverityLow)
		if err := store.Upsert(ctx, mapped); err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		stored, err := store.ListByEngagement(ctx, "eng-helm")
		if err != nil {
			t.Fatal(err)
		}
		sort.Slice(stored, func(i, j int) bool { return stored[i].DedupKey < stored[j].DedupKey })
		return stored
	}

	baseline := scanAndStore(podBase + jobDoc)
	withEphemeral := scanAndStore(podBase + ephemeralBlock + jobDoc)

	var nonEphemeral []finding.Finding
	ephemeralRules := map[string]map[string]int{}
	for _, f := range withEphemeral {
		if strings.Contains(f.Description, "ephemeralContainer=") {
			res, _, _ := strings.Cut(f.Description, " [")
			if ephemeralRules[res] == nil {
				ephemeralRules[res] = map[string]int{}
			}
			ephemeralRules[res][f.RuleKey]++
			continue
		}
		nonEphemeral = append(nonEphemeral, f)
	}
	if !reflect.DeepEqual(nonEphemeral, baseline) {
		t.Fatalf("app, init, and Job stored findings changed after adding ephemeral containers:\n got %d rows\nwant %d rows", len(nonEphemeral), len(baseline))
	}
	for _, res := range []string{"Pod/web ephemeralContainer=web", "Pod/web ephemeralContainer=debug"} {
		if ephemeralRules[res]["kubernetes-allow-priv-escalation"] != 1 {
			t.Errorf("%s missing stored kubernetes-allow-priv-escalation: %v", res, ephemeralRules)
		}
		if ephemeralRules[res]["kubernetes-no-read-only-root-fs"] != 1 {
			t.Errorf("%s missing stored kubernetes-no-read-only-root-fs: %v", res, ephemeralRules)
		}
	}
}

// Single-line JSON manifests and YAML aliases put multiple containers on the same File:Line without
// Rendered or ListItem set. Ephemeral containers must keep their own stored rows without changing the
// app container's historical dedup key.
func TestSameLineRawManifestEphemeralContainersKeepDistinctRows(t *testing.T) {
	const jsonBase = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"prod"},"spec":{"containers":[{"name":"web","image":"web:1.0@sha256:abc","securityContext":{"allowPrivilegeEscalation":true}}]}}`
	const jsonWithEph = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web","namespace":"prod"},"spec":{"containers":[{"name":"web","image":"web:1.0@sha256:abc","securityContext":{"allowPrivilegeEscalation":true}}],"ephemeralContainers":[{"name":"debug","image":"busybox:1.36@sha256:abc","securityContext":{"allowPrivilegeEscalation":true}}]}}`

	scanStore := func(body string) []finding.Finding {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "pod.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		raws, err := misconfig.New().ScanConfigs(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
		store := memory.NewFindingRepository()
		mapped := buildMisconfigFindings("eng-json", raws, time.Unix(1700000000, 0).UTC(), shared.SeverityLow)
		if err := store.Upsert(ctx, mapped); err != nil {
			t.Fatal(err)
		}
		stored, err := store.ListByEngagement(ctx, "eng-json")
		if err != nil {
			t.Fatal(err)
		}
		sort.Slice(stored, func(i, j int) bool { return stored[i].DedupKey < stored[j].DedupKey })
		return stored
	}

	base := scanStore(jsonBase)
	both := scanStore(jsonWithEph)

	var appBefore, appAfter *finding.Finding
	var ephAfter *finding.Finding
	for i := range base {
		if base[i].RuleKey == "kubernetes-allow-priv-escalation" {
			appBefore = &base[i]
		}
	}
	for i := range both {
		if both[i].RuleKey != "kubernetes-allow-priv-escalation" {
			continue
		}
		if strings.Contains(both[i].Description, "ephemeralContainer=debug") {
			ephAfter = &both[i]
		} else if strings.Contains(both[i].Description, "container=web") {
			appAfter = &both[i]
		}
	}
	if appBefore == nil || appAfter == nil || ephAfter == nil {
		t.Fatalf("missing allow-priv-escalation rows: before=%v appAfter=%v ephAfter=%v", appBefore != nil, appAfter != nil, ephAfter != nil)
	}
	if appBefore.DedupKey != "misconfig:kubernetes-allow-priv-escalation:pod.json:1" {
		t.Errorf("baseline app DedupKey = %q, want historical key", appBefore.DedupKey)
	}
	if appAfter.ID != appBefore.ID || appAfter.DedupKey != appBefore.DedupKey {
		t.Errorf("app finding identity changed: before=(%s,%s) after=(%s,%s)", appBefore.ID, appBefore.DedupKey, appAfter.ID, appAfter.DedupKey)
	}
	if ephAfter.ID == appAfter.ID || ephAfter.DedupKey == appAfter.DedupKey {
		t.Errorf("ephemeral container collided with app container: %s", ephAfter.DedupKey)
	}

	// Reversing the raw finding slice order must produce identical finding IDs and DedupKeys, and
	// YAML aliases sharing the same container entry line must keep both rows distinct.
	const aliasYAML = `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: prod
spec:
  containers: &ctrs
    - name: only
      image: app:1.0@sha256:abc
      securityContext:
        allowPrivilegeEscalation: true
  ephemeralContainers: *ctrs
`
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "alias.yaml"), []byte(aliasYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	raws, err := misconfig.New().ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	forward := buildMisconfigFindings("eng-alias", raws, now, shared.SeverityLow)
	rev := make([]ports.MisconfigRawFinding, len(raws))
	for i := range raws {
		rev[len(raws)-1-i] = raws[i]
	}
	backward := buildMisconfigFindings("eng-alias", rev, now, shared.SeverityLow)

	idsOf := func(fs []finding.Finding) map[string]shared.ID {
		out := map[string]shared.ID{}
		for _, f := range fs {
			out[f.DedupKey] = f.ID
		}
		return out
	}
	if !reflect.DeepEqual(idsOf(forward), idsOf(backward)) {
		t.Errorf("reversed raw order changed DedupKeys/IDs:\nforward=%v\nbackward=%v", idsOf(forward), idsOf(backward))
	}
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	store := memory.NewFindingRepository()
	if err := store.Upsert(ctx, forward); err != nil {
		t.Fatal(err)
	}
	stored, err := store.ListByEngagement(ctx, "eng-alias")
	if err != nil {
		t.Fatal(err)
	}
	var peApp, peEph int
	for _, f := range stored {
		if f.RuleKey != "kubernetes-allow-priv-escalation" {
			continue
		}
		switch {
		case strings.Contains(f.Description, "ephemeralContainer=only"):
			peEph++
		case strings.Contains(f.Description, "container=only"):
			peApp++
		}
	}
	if peApp != 1 || peEph != 1 {
		t.Errorf("aliased containers lost a stored row: app=%d ephemeral=%d", peApp, peEph)
	}
}
