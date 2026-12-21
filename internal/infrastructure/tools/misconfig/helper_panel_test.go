package misconfig

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The helper panel compares the scanner's configured rendering against the same inputs rendered
// independently by the real kustomize and helm binaries. Its files are frozen:
//
//	testdata/helper_panel/inputs     the scan root: six kustomize overlays over one base and one benign Helm chart
//	testdata/helper_panel/rendered   `kustomize build` and `helm template` output for each render input
//	testdata/helper_panel/IDENTITIES SHA-256 of every input and render, so a changed input cannot pass silently
//	testdata/helper_panel/RENDERERS  in rendered/: the binary versions that produced the renders
//
// The positive labels come from what each overlay's patch does, not from what the scanner reports.
const helperPanel = "testdata/helper_panel"

// panelRenders names each render input by its rendered file stem, with the control rule its patch introduces.
// "benign" and "helm-benign" introduce none. A render with two names accepts either one, and exactly one
// must fire: the rootuser patch sets runAsUser: 0 at pod level, which kubernetes-run-as-root reports once the
// rule resolves the pod's user for each container, and which an engine reading only the container context
// reports as the missing-hardening kubernetes-no-run-as-non-root instead.
var panelRenders = []struct {
	stem     string
	controls []string
}{
	{stem: "helm-benign"},
	{stem: "kustomize-benign"},
	{stem: "kustomize-capadd", controls: []string{"kubernetes-dangerous-capability"}},
	{stem: "kustomize-hostnetwork", controls: []string{"kubernetes-host-network"}},
	{stem: "kustomize-hostpath", controls: []string{"kubernetes-host-path"}},
	{stem: "kustomize-privileged", controls: []string{"kubernetes-privileged"}},
	{stem: "kustomize-rootuser", controls: []string{"kubernetes-run-as-root", "kubernetes-no-run-as-non-root"}},
}

// panelUnprocessed is the coverage a failed render must record: every overlay root and the chart, by directory.
var panelUnprocessed = []ports.MisconfigUnprocessedInput{
	{Path: "helm/benign", Kind: ports.MisconfigInputHelmChart},
	{Path: "kustomize/overlays/benign", Kind: ports.MisconfigInputKustomization},
	{Path: "kustomize/overlays/capadd", Kind: ports.MisconfigInputKustomization},
	{Path: "kustomize/overlays/hostnetwork", Kind: ports.MisconfigInputKustomization},
	{Path: "kustomize/overlays/hostpath", Kind: ports.MisconfigInputKustomization},
	{Path: "kustomize/overlays/privileged", Kind: ports.MisconfigInputKustomization},
	{Path: "kustomize/overlays/rootuser", Kind: ports.MisconfigInputKustomization},
}

// panelRunner stands in for a confined helper. It answers each render with the frozen independent render of
// the directory it was asked about and records which inputs it rendered, so the test can prove which inputs
// the scan actually processed rather than only how many findings came back.
type panelRunner struct {
	tool  string // "kustomize" or "helm": the only command this runner answers
	fail  bool   // report every render as failed, like an unavailable or broken helper
	mu    sync.Mutex
	calls []string
}

func (r *panelRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	var stem string
	switch {
	case r.tool == "kustomize" && len(spec.Args) == 2 && spec.Args[0] == "build":
		stem = "kustomize-" + filepath.Base(spec.Args[1])
	case r.tool == "helm" && len(spec.Args) >= 3 && spec.Args[0] == "template":
		stem = "helm-" + filepath.Base(spec.Args[2])
	default:
		return ports.ToolResult{ExitCode: 2}, nil
	}
	r.mu.Lock()
	r.calls = append(r.calls, stem)
	r.mu.Unlock()
	if r.fail {
		return ports.ToolResult{ExitCode: 1, Stderr: []byte("renderer unavailable")}, nil
	}
	body, err := os.ReadFile(filepath.Join(helperPanel, "rendered", stem+".yaml"))
	if err != nil {
		return ports.ToolResult{ExitCode: 1}, nil
	}
	return ports.ToolResult{Stdout: body}, nil
}

func (r *panelRunner) rendered() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := slices.Clone(r.calls)
	slices.Sort(out)
	return out
}

// panelOutcome is one finding reduced to what both paths can state: the render it came from and what it says.
// File, Line and Location differ by design (an attributed render points at the authored line, a plain render
// file at itself), so they are not part of the comparison.
type panelOutcome struct {
	render, rule, resource, title string
}

// configuredRender names the render a finding from the configured path came from.
func configuredRender(f ports.MisconfigRawFinding) string {
	if f.Rendered != "" {
		kustomization, _, _ := strings.Cut(f.Rendered, "|")
		return "kustomize-" + path.Base(path.Dir(kustomization))
	}
	if dir, _, ok := strings.Cut(f.File, "/templates/"); ok && strings.HasPrefix(dir, "helm/") {
		return "helm-" + path.Base(dir)
	}
	return "raw:" + f.File
}

func outcomes(findings []ports.MisconfigRawFinding, render func(ports.MisconfigRawFinding) string) []panelOutcome {
	out := make([]panelOutcome, 0, len(findings))
	for _, f := range findings {
		out = append(out, panelOutcome{render: render(f), rule: f.RuleID, resource: f.Resource, title: f.Title})
	}
	slices.SortFunc(out, func(a, b panelOutcome) int {
		return strings.Compare(a.render+"\x00"+a.rule+"\x00"+a.resource+"\x00"+a.title,
			b.render+"\x00"+b.rule+"\x00"+b.resource+"\x00"+b.title)
	})
	return out
}

func scanPanel(t *testing.T, s *Scanner) ports.MisconfigScanReport {
	t.Helper()
	rep, err := s.ScanConfigsReport(context.Background(), filepath.Join(helperPanel, "inputs"))
	if err != nil {
		t.Fatalf("scan helper panel: %v", err)
	}
	return rep
}

// scanIndependentRenders scans the frozen renders as plain manifests, with no helper configured.
func scanIndependentRenders(t *testing.T) []panelOutcome {
	t.Helper()
	dir := t.TempDir()
	for _, r := range panelRenders {
		body, err := os.ReadFile(filepath.Join(helperPanel, "rendered", r.stem+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, r.stem+".yaml"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := New().ScanConfigsReport(context.Background(), dir)
	if err != nil {
		t.Fatalf("scan independent renders: %v", err)
	}
	if len(rep.UnprocessedInputs) != 0 {
		t.Fatalf("plain render files recorded unprocessed inputs: %+v", rep.UnprocessedInputs)
	}
	return outcomes(rep.Findings, func(f ports.MisconfigRawFinding) string {
		return strings.TrimSuffix(f.File, ".yaml")
	})
}

func panelStems() []string {
	out := make([]string, 0, len(panelRenders))
	for _, r := range panelRenders {
		out = append(out, r.stem)
	}
	return out
}

// TestHelperPanelInputIdentities pins the panel's inputs and renders by digest. A comparison is only
// meaningful while both sides read the same bytes, so an edited, added or removed file fails here first.
func TestHelperPanelInputIdentities(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join(helperPanel, "IDENTITIES"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	for sc.Scan() {
		sum, name, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(sum) != 64 {
			t.Fatalf("malformed IDENTITIES line %q", sc.Text())
		}
		want[name] = sum
	}
	got := map[string]string{}
	for _, sub := range []string{"inputs", "rendered"} {
		err := filepath.WalkDir(filepath.Join(helperPanel, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() == "RENDERERS" {
				return err
			}
			body, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(helperPanel, p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(body)
			got[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(got, want) {
		for name, sum := range got {
			if want[name] != sum {
				t.Errorf("%s: digest %s, IDENTITIES has %q", name, sum, want[name])
			}
		}
		for name := range want {
			if _, ok := got[name]; !ok {
				t.Errorf("%s is listed in IDENTITIES but missing", name)
			}
		}
	}
}

// TestHelperPanelConfiguredRenderMatchesIndependentRender reconciles the configured helpers with the
// independent renders. Three repeats must render the same inputs and report the same outcomes, the helpers
// must be asked about exactly the panel's render inputs, and every outcome must match the one the plain
// render file produces. Each overlay must carry its own control rule and no other overlay's.
func TestHelperPanelConfiguredRenderMatchesIndependentRender(t *testing.T) {
	independent := scanIndependentRenders(t)
	var first []panelOutcome
	for repeat := 1; repeat <= 3; repeat++ {
		kustomize := &panelRunner{tool: "kustomize"}
		helm := &panelRunner{tool: "helm"}
		rep := scanPanel(t, New().WithKustomizeRunner(kustomize).WithHelmRunner(helm))
		if len(rep.UnprocessedInputs) != 0 || rep.UnrenderedCharts != 0 {
			t.Fatalf("repeat %d: a configured render recorded unprocessed inputs: %+v (charts %d)", repeat, rep.UnprocessedInputs, rep.UnrenderedCharts)
		}
		rendered := append(helm.rendered(), kustomize.rendered()...)
		slices.Sort(rendered)
		if want := panelStems(); !slices.Equal(rendered, want) {
			t.Fatalf("repeat %d: helpers rendered %v, want each panel input once: %v", repeat, rendered, want)
		}
		got := outcomes(rep.Findings, configuredRender)
		if repeat == 1 {
			first = got
		} else if !reflect.DeepEqual(got, first) {
			t.Fatalf("repeat %d differs from repeat 1:\n got %+v\nwant %+v", repeat, got, first)
		}
	}
	if !reflect.DeepEqual(first, independent) {
		t.Fatalf("configured rendering and independent renders disagree:\nconfigured  %+v\nindependent %+v", first, independent)
	}
	controls := map[string]bool{}
	for _, r := range panelRenders {
		for _, c := range r.controls {
			controls[c] = true
		}
	}
	for _, r := range panelRenders {
		var fired []string
		for _, o := range first {
			if o.render == r.stem && controls[o.rule] {
				fired = append(fired, o.rule)
			}
		}
		switch {
		case len(r.controls) == 0 && len(fired) != 0:
			t.Errorf("%s: control rules %v, want none", r.stem, fired)
		case len(r.controls) != 0 && (len(fired) != 1 || !slices.Contains(r.controls, fired[0])):
			t.Errorf("%s: control rules %v, want exactly one of %v", r.stem, fired, r.controls)
		}
	}
}

// TestHelperPanelUnavailableRendererNamesEachInput pins the failure side of the same panel. A failed helper
// and a helper that is not configured both record every render input by directory, and the failed set is
// exactly the set the successful control rendered.
func TestHelperPanelUnavailableRendererNamesEachInput(t *testing.T) {
	t.Run("failed helpers", func(t *testing.T) {
		kustomize := &panelRunner{tool: "kustomize", fail: true}
		helm := &panelRunner{tool: "helm", fail: true}
		rep := scanPanel(t, New().WithKustomizeRunner(kustomize).WithHelmRunner(helm))
		got := make([]ports.MisconfigUnprocessedInput, 0, len(rep.UnprocessedInputs))
		for _, in := range rep.UnprocessedInputs {
			if in.Reason == "" {
				t.Errorf("%s has no reason", in.Path)
			}
			in.Reason = ""
			got = append(got, in)
		}
		if !reflect.DeepEqual(got, panelUnprocessed) {
			t.Fatalf("unprocessed = %+v\nwant %+v", got, panelUnprocessed)
		}
		if rep.UnrenderedCharts != 1 {
			t.Fatalf("unrendered charts = %d, want 1", rep.UnrenderedCharts)
		}
		attempted := append(helm.rendered(), kustomize.rendered()...)
		slices.Sort(attempted)
		if want := panelStems(); !slices.Equal(attempted, want) {
			t.Fatalf("failed helpers were asked about %v, want the same inputs the successful control renders: %v", attempted, want)
		}
		// The raw fallback keeps the base scanned once, so the unpatched manifest is still assessed.
		for _, f := range rep.Findings {
			if f.Rendered != "" {
				t.Fatalf("a failed render produced a rendered finding: %+v", f)
			}
		}
	})
	t.Run("helpers not configured", func(t *testing.T) {
		rep := scanPanel(t, New())
		var paths []string
		for _, in := range rep.UnprocessedInputs {
			paths = append(paths, in.Path)
		}
		// With rendering off every kustomization directory is listed, the base included, because none of them
		// was applied.
		want := []string{"helm/benign", "kustomize/base", "kustomize/overlays/benign", "kustomize/overlays/capadd",
			"kustomize/overlays/hostnetwork", "kustomize/overlays/hostpath", "kustomize/overlays/privileged", "kustomize/overlays/rootuser"}
		if !slices.Equal(paths, want) {
			t.Fatalf("unprocessed paths = %v, want %v", paths, want)
		}
	})
}

// TestHelperPanelHelpersAreIndependent proves that configuring or breaking one helper does not change what
// the other one processes or reports. The chart deploys into its own namespace on purpose: a
// namespace-scoped finding is reported once per namespace, so two helpers whose workloads share a namespace
// share that one finding, and which workload carries it depends on what else rendered.
func TestHelperPanelHelpersAreIndependent(t *testing.T) {
	type config struct{ kustomize, helm string } // "ok", "fail" or "off"
	split := func(rep ports.MisconfigScanReport, prefix string) ([]panelOutcome, []ports.MisconfigUnprocessedInput) {
		var o []panelOutcome
		for _, x := range outcomes(rep.Findings, configuredRender) {
			if strings.HasPrefix(x.render, prefix) || strings.HasPrefix(x.render, "raw:"+prefix) {
				o = append(o, x)
			}
		}
		var u []ports.MisconfigUnprocessedInput
		for _, in := range rep.UnprocessedInputs {
			if strings.HasPrefix(in.Path, prefix) {
				u = append(u, in)
			}
		}
		return o, u
	}
	run := func(c config) ports.MisconfigScanReport {
		s := New()
		if c.kustomize != "off" {
			s.WithKustomizeRunner(&panelRunner{tool: "kustomize", fail: c.kustomize == "fail"})
		}
		if c.helm != "off" {
			s.WithHelmRunner(&panelRunner{tool: "helm", fail: c.helm == "fail"})
		}
		return scanPanel(t, s)
	}
	states := []string{"ok", "fail", "off"}
	for _, k := range states {
		var baseOut []panelOutcome
		var baseUn []ports.MisconfigUnprocessedInput
		for i, h := range states {
			out, un := split(run(config{kustomize: k, helm: h}), "kustomize")
			if i == 0 {
				baseOut, baseUn = out, un
				continue
			}
			if !reflect.DeepEqual(out, baseOut) || !reflect.DeepEqual(un, baseUn) {
				t.Errorf("kustomize %s: helm %s changed the overlay results", k, h)
			}
		}
	}
	for _, h := range states {
		var baseOut []panelOutcome
		var baseUn []ports.MisconfigUnprocessedInput
		for i, k := range states {
			out, un := split(run(config{kustomize: k, helm: h}), "helm")
			if i == 0 {
				baseOut, baseUn = out, un
				continue
			}
			if !reflect.DeepEqual(out, baseOut) || !reflect.DeepEqual(un, baseUn) {
				t.Errorf("helm %s: kustomize %s changed the chart results", h, k)
			}
		}
	}
}

// TestHelperPanelRealRenderersReproduceFrozenRenders re-renders the panel with the installed binaries when
// they are the versions recorded in RENDERERS, and requires the frozen renders byte for byte. It is skipped
// when a binary is missing or a different version, because another version may format its output differently.
func TestHelperPanelRealRenderersReproduceFrozenRenders(t *testing.T) {
	recorded, err := os.ReadFile(filepath.Join(helperPanel, "rendered", "RENDERERS"))
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(recorded)), "\n") {
		name, version, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("malformed RENDERERS line %q", line)
		}
		versions[name] = version
	}
	probe := map[string][]string{"kustomize": {"version"}, "helm": {"version", "--short"}}
	for name, args := range probe {
		bin, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s is not installed", name)
		}
		out, err := exec.Command(bin, args...).Output()
		if err != nil || strings.TrimSpace(string(out)) != versions[name] {
			t.Skipf("%s %q differs from the recorded %q", name, strings.TrimSpace(string(out)), versions[name])
		}
	}
	inputs := filepath.Join(helperPanel, "inputs")
	for _, r := range panelRenders {
		kind, name, _ := strings.Cut(r.stem, "-")
		var cmd *exec.Cmd
		if kind == "helm" {
			cmd = exec.Command("helm", "template", "synapse-scan", filepath.Join(inputs, "helm", name), "--skip-tests")
		} else {
			cmd = exec.Command("kustomize", "build", filepath.Join(inputs, "kustomize", "overlays", name))
		}
		got, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", r.stem, err)
		}
		want, err := os.ReadFile(filepath.Join(helperPanel, "rendered", r.stem+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: the installed renderer no longer reproduces the frozen render", r.stem)
		}
	}
}
