package publication

import (
	"archive/tar"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

func TestNeutralNames(t *testing.T) {
	m := withoutLab(fixtureManifest(t, "acme-scan", "beta"))
	n := NeutralNames(m)
	for _, tc := range []struct{ in, want string }{
		{"acme-scan found 3", "engine-1 found 3"},
		{"ACME-SCAN and Beta", "engine-1 and engine-2"},
		{"adapter acme-scan-adapter, component beta-core", "adapter engine-1, component engine-2"},
		{"`beta`: participant beta is missing", "`engine-2`: participant engine-2 is missing"},
		{"alphabetagamma betamax beta_x xbeta 9beta", "alphabetagamma betamax beta_x xbeta 9beta"},
		{"pinned acme-scan release", "pinned engine-1 release"},
		{"", ""},
	} {
		if got := n.Neutralize(tc.in); got != tc.want {
			t.Errorf("Neutralize(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if err := n.Check(n.Neutralize(tc.in)); err != nil {
			t.Errorf("Check after Neutralize(%q): %v", tc.in, err)
		}
	}
	if err := n.Check("the Beta engine"); err == nil {
		t.Error("Check missed an engine name")
	}
	if n.Label("beta") != "engine-2" || n.Label("stranger") != "unenrolled-engine" || IdentityNames().Label("beta") != "beta" {
		t.Error("labels")
	}
	if IdentityNames().Neutralize("beta") != "beta" || IdentityNames().Check("beta") != nil {
		t.Error("identity names must substitute nothing")
	}
}

func buildBundle(t *testing.T, m benchcore.ClosureManifest, a artefactSet, epoch *int64) Bundle {
	t.Helper()
	ev := evaluateOK(t, m, a)
	b, err := BuildBundle(ev, BundleInput{ManifestData: asJSON(t, m), SourceDateEpoch: epoch})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tarBytes(t *testing.T, b Bundle, mod time.Time) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := b.WriteTar(&buf, mod); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestBundleIsByteDeterministic: two builds from the same inputs, with artefacts in another order and
// under other names, give the same archive bytes; the members are sorted, carry the recorded time and no
// owner, and SHA256SUMS covers every other member.
func TestBundleIsByteDeterministic(t *testing.T) {
	m, a, _ := comparable(t)
	epoch := int64(1700000000)
	first := buildBundle(t, m, a, &epoch)
	renamed := artefactSet{}
	for p, d := range a {
		renamed[strings.Replace(p, ".json", "-x.json", 1)] = d
	}
	second := buildBundle(t, m, renamed, &epoch)
	mod := time.Unix(epoch, 0)
	x, y := tarBytes(t, first, mod), tarBytes(t, second, mod)
	if !bytes.Equal(x, y) {
		t.Fatal("bundle bytes depend on artefact order or names")
	}
	other := int64(1)
	if bytes.Equal(x, tarBytes(t, buildBundle(t, m, a, &other), time.Unix(other, 0))) {
		t.Fatal("the recorded source date is not in the bundle")
	}
	tr := tar.NewReader(bytes.NewReader(x))
	var names []string
	contents := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !h.ModTime.Equal(mod) || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || h.Mode != 0o644 || h.Typeflag != tar.TypeReg {
			t.Fatalf("member %s header %+v", h.Name, h)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		contents[h.Name] = data
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("members out of order: %s, %s", names[i-1], names[i])
		}
	}
	sums := string(contents[fileSums])
	for _, name := range names {
		if name == fileSums {
			continue
		}
		line := strings.TrimPrefix(benchmark.SHA256Digest(contents[name]), "sha256:") + "  " + name + "\n"
		if !strings.Contains(sums, line) {
			t.Fatalf("SHA256SUMS lacks %s", name)
		}
	}
	if strings.Count(sums, "\n") != len(names)-1 {
		t.Fatalf("SHA256SUMS has %d lines for %d members", strings.Count(sums, "\n"), len(names)-1)
	}
}

// TestBundleContents: the bundle carries the manifest, the closure report, every validated report with
// its receipt and rendering, the comparison, and the generated documents. It carries no truth set and no
// observation, and its Markdown names engines only by label.
func TestBundleContents(t *testing.T) {
	m, a, c := comparable(t)
	b := buildBundle(t, m, a, nil)
	files := map[string][]byte{}
	for _, f := range b.Files {
		files[f.Path] = f.Data
	}
	for _, want := range []string{fileManifest, fileClosureJSON, fileClosureMD, fileMethodology, fileValidity, fileResults, fileClaims, fileReproduction,
		fileControls, fileReadme, fileSums,
		"artefacts/reports/" + fixtureProfile + "/engine-1.json", "artefacts/reports/" + fixtureProfile + "/engine-2.json",
		"receipts/reports/" + fixtureProfile + "/engine-1.json", "rendered/reports/" + fixtureProfile + "/engine-2.md",
		"artefacts/comparisons/" + fixtureProfile + "/multi-engine-" + shortDigest(c.ID) + ".json",
		"rendered/comparisons/" + fixtureProfile + "/multi-engine-" + shortDigest(c.ID) + ".md"} {
		if _, ok := files[want]; !ok {
			t.Errorf("bundle lacks %s", want)
		}
	}
	names := NeutralNames(m)
	truthUnit := fixtureTruth().Units[0].ID
	for p, data := range files {
		if strings.HasSuffix(p, ".md") {
			if err := names.Check(string(data)); err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
		if strings.Contains(string(data), truthUnit) || strings.Contains(string(data), `"identity"`) {
			t.Errorf("%s carries truth or observation content", p)
		}
		var truth benchcore.TruthSet
		if benchmark.StrictDecode(bytes.NewReader(data), &truth) == nil {
			t.Errorf("%s is a truth set", p)
		}
	}
	for _, doc := range []string{fileValidity} {
		if text := string(files[doc]); strings.Contains(text, "Grade") || strings.Contains(text, benchcore.GradeFail) {
			t.Errorf("%s carries an engine grade:\n%s", doc, text)
		}
	}
	if !strings.Contains(string(files[fileResults]), "| engine-2 | default | valid | fail |") {
		t.Errorf("results lack the failing grade:\n%s", files[fileResults])
	}
	if !strings.Contains(string(files[fileReproduction]), "# report.json is byte-identical to artefacts/reports/"+fixtureProfile+"/engine-2.json") {
		t.Errorf("reproduction lacks a report command:\n%s", files[fileReproduction])
	}
	if !strings.Contains(string(files[fileMethodology]), "| engine-1 | default | file-rule-line | pinned engine-1 release |") {
		t.Errorf("methodology enrollment table:\n%s", files[fileMethodology])
	}
}

// TestRebuildingFromTheBundleReproducesTheClosure: the bundle's own artefact directory, with the truth
// set added, evaluates to the same closure report.
func TestRebuildingFromTheBundleReproducesTheClosure(t *testing.T) {
	m, a, _ := comparable(t)
	ev := evaluateOK(t, m, a)
	b, err := BuildBundle(ev, BundleInput{ManifestData: asJSON(t, m)})
	if err != nil {
		t.Fatal(err)
	}
	again := truthArtefact(t)
	for _, f := range b.Files {
		if rest, ok := strings.CutPrefix(f.Path, dirArtefacts+"/"); ok {
			again[rest] = f.Data
		}
	}
	if got := evaluateOK(t, m, again); got.Report.ID != ev.Report.ID {
		t.Fatalf("rebuilt closure %s, published %s: %v", got.Report.ID, ev.Report.ID, got.Report.Reasons)
	}
}

func TestBundleRefusesAnotherManifest(t *testing.T) {
	m, a := closable(t)
	ev := evaluateOK(t, m, a)
	other := m
	other.Claim = "other"
	if _, err := BuildBundle(ev, BundleInput{ManifestData: asJSON(t, other)}); err == nil {
		t.Fatal("a bundle accepted manifest bytes of another revision")
	}
}

func TestCheckNeutralRefusesANamedEngine(t *testing.T) {
	names := NeutralNames(withoutLab(fixtureManifest(t, "acme-scan", "beta")))
	if err := checkNeutral(map[string][]byte{"a.md": []byte("engine-1 and engine-2"), "a.json": []byte(`{"engine_id":"beta"}`)}, names); err != nil {
		t.Fatalf("neutral Markdown and engine ids in JSON: %v", err)
	}
	if err := checkNeutral(map[string][]byte{"rendered/x.md": []byte("run by Beta")}, names); err == nil || !strings.Contains(err.Error(), "rendered/x.md") {
		t.Fatalf("Markdown naming an engine: %v", err)
	}
}

func TestPathComponent(t *testing.T) {
	for in, want := range map[string]string{"sca.component-advisory.v1": "sca.component-advisory.v1", "../x": ".._x", "..": "_..", "A/B": "a_b", "": "_"} {
		if got := pathComponent(in); got != want || !safePath("d/"+got) {
			t.Errorf("pathComponent(%q) = %q, want %q", in, got, want)
		}
	}
	for _, p := range []string{"/abs", "a/../b", "a//b", "./a", ""} {
		if safePath(p) {
			t.Errorf("safePath(%q) accepted", p)
		}
	}
}
