package sca

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/misconfig"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// overlayRenders answers `kustomize build <dir>` with the committed render for that overlay directory.
type overlayRenders map[string][]byte

func (o overlayRenders) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	if len(spec.Args) >= 2 && spec.Args[0] == "build" {
		if out, ok := o[filepath.Base(spec.Args[1])]; ok {
			return ports.ToolResult{Stdout: out}, nil
		}
	}
	return ports.ToolResult{ExitCode: 1}, nil
}

const sharedBaseDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.25
`

// renderedWeb is what `kustomize build` emits for an overlay that only adds namePrefix to the shared base.
func renderedWeb(name string) []byte {
	return []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: ` + name + `
spec:
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
      - image: nginx:1.25
        name: web
`)
}

// Two overlays with dev- and prod- name prefixes over one base render two distinct resources. An unchanged
// field of both is attributed to the same authored line in the base. Mapping and upsert must keep one stored
// row per rendered resource, while each row still displays the shared authored location.
func TestRenderedResourcesSharingABaseLineKeepTheirOwnRows(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"base/deployment.yaml":    sharedBaseDeployment,
		"base/kustomization.yaml": "resources:\n  - deployment.yaml\n",
		"dev/kustomization.yaml":  "namePrefix: dev-\nresources:\n  - ../base\n",
		"prod/kustomization.yaml": "namePrefix: prod-\nresources:\n  - ../base\n",
	} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scanner := misconfig.New().WithKustomizeRunner(overlayRenders{
		"base": renderedWeb("web"),
		"dev":  renderedWeb("dev-web"),
		"prod": renderedWeb("prod-web"),
	})
	raws, err := scanner.ScanConfigs(context.Background(), root)
	if err != nil {
		t.Fatalf("ScanConfigs: %v", err)
	}

	const rule = "kubernetes-image-no-digest"
	imageLine := 0
	for i, line := range strings.Split(sharedBaseDeployment, "\n") {
		if strings.Contains(line, "image: nginx:1.25") {
			imageLine = i + 1
		}
	}
	var prefixed []ports.MisconfigRawFinding
	for _, raw := range raws {
		if raw.RuleID == rule && (strings.Contains(raw.Resource, "dev-web") || strings.Contains(raw.Resource, "prod-web")) {
			prefixed = append(prefixed, raw)
		}
	}
	if len(prefixed) != 2 {
		t.Fatalf("%s on the two prefixed resources: got %d raw findings, want 2: %+v", rule, len(prefixed), raws)
	}
	for _, raw := range prefixed {
		if raw.File != "base/deployment.yaml" || raw.Line != imageLine || raw.Location != ports.MisconfigLocationField {
			t.Fatalf("%s on %s at %s:%d (%s), want the shared base line base/deployment.yaml:%d", rule, raw.Resource, raw.File, raw.Line, raw.Location, imageLine)
		}
		if raw.Rendered == "" {
			t.Fatalf("%s on %s carries no rendered identity", rule, raw.Resource)
		}
	}

	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	store := memory.NewFindingRepository()
	mapped := buildMisconfigFindings("eng-1", prefixed, time.Unix(1700000000, 0).UTC(), shared.SeverityLow)
	if len(mapped) != 2 || mapped[0].ID == mapped[1].ID || mapped[0].DedupKey == mapped[1].DedupKey {
		t.Fatalf("mapping collapsed the two rendered resources: %+v", mapped)
	}
	if err := store.Upsert(ctx, mapped); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	// A re-scan of the same tree updates both rows in place.
	if err := store.Upsert(ctx, buildMisconfigFindings("eng-1", prefixed, time.Unix(1700000100, 0).UTC(), shared.SeverityLow)); err != nil {
		t.Fatalf("re-scan Upsert: %v", err)
	}
	stored, err := store.ListByEngagement(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored %d rows, want one per rendered resource (2)", len(stored))
	}
	wantTitleSuffix := "(base/deployment.yaml:" + strconv.Itoa(imageLine) + ")"
	resources := map[string]bool{}
	for _, f := range stored {
		if !strings.HasSuffix(f.Title, wantTitleSuffix) {
			t.Errorf("stored title %q should keep the shared authored location %s", f.Title, wantTitleSuffix)
		}
		for _, name := range []string{"dev-web", "prod-web"} {
			if strings.Contains(f.Description, name) {
				resources[name] = true
			}
		}
	}
	if !resources["dev-web"] || !resources["prod-web"] {
		t.Errorf("stored rows cover %v, want both dev-web and prod-web", resources)
	}
}

// Two containers of one rendered resource that both fall back to its declaration share File:Line; their
// Resource labels keep them apart. A file scanned as written keeps the historical rule+file+line key.
func TestMisconfigDedupKeyForRenderedFindings(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	rendered := []ports.MisconfigRawFinding{
		{File: "base/pod.yaml", Line: 2, RuleID: "kubernetes-run-as-non-root", Title: "t", Severity: shared.SeverityMedium, Resource: "Pod/dev-api container=app", Location: ports.MisconfigLocationResource, Rendered: "dev/kustomization.yaml|default"},
		{File: "base/pod.yaml", Line: 2, RuleID: "kubernetes-run-as-non-root", Title: "t", Severity: shared.SeverityMedium, Resource: "Pod/dev-api container=sidecar", Location: ports.MisconfigLocationResource, Rendered: "dev/kustomization.yaml|default"},
		{File: "base/pod.yaml", Line: 2, RuleID: "kubernetes-run-as-non-root", Title: "t", Severity: shared.SeverityMedium, Resource: "Pod/dev-api container=app", Location: ports.MisconfigLocationResource, Rendered: "dev/kustomization.yaml|staging"},
	}
	got := buildMisconfigFindings("eng-1", rendered, now, shared.SeverityLow)
	keys := map[string]bool{}
	for _, f := range got {
		keys[f.DedupKey] = true
	}
	if len(keys) != 3 {
		t.Errorf("rendered findings on distinct resources share dedup keys: %v", keys)
	}
	plain := buildMisconfigFindings("eng-1", []ports.MisconfigRawFinding{
		{File: "k8s/pod.yaml", Line: 12, RuleID: "kubernetes-privileged", Title: "t", Severity: shared.SeverityHigh, Resource: "Pod/api container=app"},
	}, now, shared.SeverityLow)
	if want := "misconfig:kubernetes-privileged:k8s/pod.yaml:12"; plain[0].DedupKey != want {
		t.Errorf("a file scanned as written must keep its key: got %q, want %q", plain[0].DedupKey, want)
	}
}

// Rendered resources that differ only in namespace share File:Line, rule and resource label. Their expanded
// records must still differ, so the description names the render and the namespace. A file scanned as written
// carries no render note.
func TestMisconfigDescriptionNamesRenderAndNamespace(t *testing.T) {
	base := ports.MisconfigRawFinding{
		File: "base/deployment.yaml", Line: 16, RuleID: "kubernetes-image-no-digest", Resource: "Deployment/web container=web",
		Description: "image has no digest", Location: ports.MisconfigLocationField,
	}
	cases := []struct {
		name     string
		rendered string
		want     string
	}{
		{name: "plain file", rendered: "", want: ""},
		{name: "default namespace", rendered: "dev/kustomization.yaml|default", want: "Rendered by dev/kustomization.yaml in namespace default."},
		{name: "staging namespace", rendered: "dev/kustomization.yaml|staging", want: "Rendered by dev/kustomization.yaml in namespace staging."},
		{name: "no namespace part", rendered: "dev/kustomization.yaml", want: "Rendered by dev/kustomization.yaml."},
	}
	seen := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := base
			mr.Rendered = tc.rendered
			got := misconfigDescription(mr)
			if !strings.HasPrefix(got, "Deployment/web container=web [kubernetes-image-no-digest]. image has no digest") {
				t.Fatalf("the rule description must lead unchanged, got %q", got)
			}
			if tc.want == "" && strings.Contains(got, "Rendered") {
				t.Errorf("a file scanned as written carries no render note, got %q", got)
			}
			if tc.want != "" && !strings.HasSuffix(got, " "+tc.want) {
				t.Errorf("want suffix %q in %q", tc.want, got)
			}
			if prev, dup := seen[got]; dup {
				t.Errorf("%s and %s render the same description %q", prev, tc.name, got)
			}
			seen[got] = tc.name
		})
	}
}

// Two objects of one List can share File:Line, rule and resource label. The item keeps their rows and their
// expanded records apart, and an object in its own document keeps the historical key.
func TestMisconfigListItemsKeepTheirOwnRows(t *testing.T) {
	raw := ports.MisconfigRawFinding{File: "all.json", Line: 1, RuleID: "kubernetes-privileged", Title: "t", Severity: shared.SeverityHigh, Resource: "Pod/web container=app"}
	a, b := raw, raw
	a.ListItem, b.ListItem = "a/web", "b/web"
	got := buildMisconfigFindings("eng-1", []ports.MisconfigRawFinding{raw, a, b}, time.Unix(1700000000, 0).UTC(), shared.SeverityLow)
	ids, descriptions := map[shared.ID]bool{}, map[string]bool{}
	for _, f := range got {
		ids[f.ID], descriptions[f.Description] = true, true
	}
	if len(ids) != 3 || len(descriptions) != 3 {
		t.Errorf("List items collapsed: ids %v, descriptions %v", ids, descriptions)
	}
	if want := "misconfig:kubernetes-privileged:all.json:1"; got[0].DedupKey != want {
		t.Errorf("an object in its own document must keep its key: got %q, want %q", got[0].DedupKey, want)
	}
}
