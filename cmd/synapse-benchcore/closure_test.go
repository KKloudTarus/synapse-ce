package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore/publication"
)

// artefactDir lays out the committed revision 4 with its predecessors, the truth set, and one standalone
// report per enrolled engine, each produced through the documented single-engine commands.
func artefactDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "artefacts")
	for _, sub := range []string{publication.DirManifests, publication.DirTruth, publication.DirReports} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for r, path := range map[string]string{"1": manifestPath, "2": manifestV2Path, "3": "../../docs/benchmarks/closure-manifest-v3.json"} {
		writeFile(t, filepath.Join(root, publication.DirManifests), "v"+r+".json", mustRead(t, path))
	}
	truth := writeFile(t, filepath.Join(root, publication.DirTruth), "truth.json",
		runOK(t, exitOK, "truth-from-scabench", "-oracle", oraclePath, "-catalog", catalogPath, "-profile", profile, "-version", "oracle@same-sbom-linux-20260922"))
	set := legacySet(t, dir)
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV4Path, "-profile", profile, "-run-key", "publish-test", "-commit", "test", "-runner", "go-test"))
	for _, engine := range []string{"owned", "grype", "trivy", "osv-scanner"} {
		obs := writeFile(t, dir, engine+"-obs.json", runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestV4Path, "-profile", profile, "-engine", engine))
		writeFile(t, filepath.Join(root, publication.DirReports), engine+".json",
			runOK(t, exitOK, "scorecard", "-manifest", manifestV4Path, "-receipt", receipt, "-truth", truth, "-observations", obs))
	}
	return root
}

// TestCLIClosureAndPublish runs closure and publish over the committed revision: every engine's evidence
// is valid and descriptive, closure is blocked by the unentered work packages, and the published bundle
// is byte-identical across builds and names no engine in its Markdown.
func TestCLIClosureAndPublish(t *testing.T) {
	root := artefactDir(t)
	var rep publication.ClosureReport
	if err := json.Unmarshal(runOK(t, exitBlocked, "closure", "-manifest", manifestV4Path, "-artefacts", root), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Closure != publication.ClosureBlocked || rep.Succession.Status != publication.SuccessionVerified || len(rep.ArtefactProblems) != 0 {
		t.Fatalf("closure %s succession %+v problems %+v", rep.Closure, rep.Succession, rep.ArtefactProblems)
	}
	if len(rep.Profiles) != 1 || rep.Profiles[0].Status != publication.StatusDescriptive || len(rep.Profiles[0].Engines) != 4 {
		t.Fatalf("profiles %+v", rep.Profiles)
	}
	for _, e := range rep.Profiles[0].Engines {
		if e.Evidence != publication.EvidenceValid || e.Grade != benchcore.GradeDescriptive {
			t.Fatalf("engine %+v", e)
		}
	}
	for _, r := range rep.Reasons {
		if !strings.HasPrefix(r, "required work package ") {
			t.Fatalf("unexpected blocking reason %q", r)
		}
	}
	if md := string(runOK(t, exitBlocked, "closure", "-manifest", manifestV4Path, "-artefacts", root, "-format", "markdown")); !strings.Contains(md, "Closure: **blocked**") {
		t.Fatalf("markdown:\n%s", md)
	}

	out := t.TempDir()
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	first, second := filepath.Join(out, "a.tar"), filepath.Join(out, "b.tar")
	runOK(t, exitBlocked, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-tar", first)
	runOK(t, exitBlocked, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-tar", second)
	if !bytes.Equal(mustRead(t, first), mustRead(t, second)) {
		t.Fatal("two publications of the same artefacts differ")
	}
	runOK(t, exitError, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-tar", first)
	bundle := filepath.Join(out, "bundle")
	runOK(t, exitBlocked, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-out", bundle)
	runOK(t, exitError, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-out", bundle)
	err := filepath.WalkDir(bundle, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		lower := strings.ToLower(string(mustRead(t, p)))
		for _, name := range []string{"owned", "grype", "trivy", "osv-scanner"} {
			if strings.Contains(lower, name) {
				t.Errorf("%s names %s", p, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(bundle, "artefacts", "reports", profile, "engine-1.json")); err != nil {
		t.Fatal(err)
	}
	// The bundle's own artefacts, with the truth set added, reproduce the closure report.
	again := filepath.Join(bundle, "artefacts")
	if err := os.MkdirAll(filepath.Join(again, publication.DirTruth), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(again, publication.DirTruth), "truth.json", mustRead(t, filepath.Join(root, publication.DirTruth, "truth.json")))
	var rebuilt publication.ClosureReport
	if err := json.Unmarshal(runOK(t, exitBlocked, "closure", "-manifest", filepath.Join(bundle, "closure-manifest.json"), "-artefacts", again), &rebuilt); err != nil {
		t.Fatal(err)
	}
	if rebuilt.ID != rep.ID {
		t.Fatalf("rebuilt closure %s, published %s", rebuilt.ID, rep.ID)
	}
}

func TestCLIClosureAndPublishUsage(t *testing.T) {
	root := artefactDir(t)
	out := t.TempDir()
	runOK(t, exitUsage, "publish", "-manifest", manifestV4Path, "-artefacts", root)
	runOK(t, exitUsage, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-out", filepath.Join(out, "d"), "-tar", filepath.Join(out, "t.tar"))
	runOK(t, exitUsage, "closure", "-manifest", manifestV4Path)
	runOK(t, exitUsage, "closure", "-manifest", manifestV4Path, "-artefacts", root, "-format", "html")
	runOK(t, exitUsage, "closure", "-manifest", manifestV4Path, "-artefacts", root, "-engine", "owned")
	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")
	runOK(t, exitUsage, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-tar", filepath.Join(out, "t.tar"))
	t.Setenv("SOURCE_DATE_EPOCH", "9000000000")
	runOK(t, exitUsage, "publish", "-manifest", manifestV4Path, "-artefacts", root, "-tar", filepath.Join(out, "t.tar"))
	if _, err := os.Stat(filepath.Join(out, "t.tar")); !os.IsNotExist(err) {
		t.Fatalf("a refused publication left a file: %v", err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "")
	if err := os.Symlink(filepath.Join(root, publication.DirTruth, "truth.json"), filepath.Join(root, publication.DirTruth, "link.json")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	runOK(t, exitError, "closure", "-manifest", manifestV4Path, "-artefacts", root)
}

func TestCLIDigestKinds(t *testing.T) {
	dir := t.TempDir()
	set := legacySet(t, dir)
	obs := writeFile(t, dir, "obs.json", runOK(t, exitOK, "observe-scabench", "-observations", set, "-manifest", manifestV4Path, "-profile", profile, "-engine", "owned"))
	receipt := writeFile(t, dir, "receipt.json", runOK(t, exitOK, "receipt", "-manifest", manifestV4Path, "-profile", profile, "-run-key", "k", "-commit", "c", "-runner", "r"))
	o, err := benchcore.DecodeObservations(bytes.NewReader(mustRead(t, obs)))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := benchcore.DigestObservations(o)
	if got := strings.TrimSpace(string(runOK(t, exitOK, "digest", "-kind", "observations", "-file", obs))); got != want {
		t.Fatalf("observations digest %s, want %s", got, want)
	}
	r, err := benchcore.DecodeReceipt(bytes.NewReader(mustRead(t, receipt)))
	if err != nil {
		t.Fatal(err)
	}
	want, _ = benchcore.DigestReceipt(r)
	if got := strings.TrimSpace(string(runOK(t, exitOK, "digest", "-kind", "receipt", "-file", receipt))); got != want {
		t.Fatalf("receipt digest %s, want %s", got, want)
	}
	runOK(t, exitUsage, "digest", "-kind", "scorecard", "-file", receipt)
}
