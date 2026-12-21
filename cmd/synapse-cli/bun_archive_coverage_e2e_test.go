package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The archive fixture's locator. It is synthetic end to end: userinfo, host,
// port, path, filename, query and fragment are canaries that must never leave
// the process, so the assertions search every captured stream for each one and
// this file never prints them on failure.
const archiveLocator = "https://archive-user:archive-secret@archive-host.example:8443/path/to/xlsx-part1.tgz?ticket=archive-query#archive-frag-canary"

// archiveIntegrity is the SHA-512 the fixture's archive package row declares.
const archiveIntegrity = "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="

// The two pinned registry siblings the lock retains, with the digest each row declares: the base64 the
// lockfile records and the hex a CycloneDX export renders, decoded with an independent reader.
const (
	archiveDebugPURL   = "pkg:npm/debug@4.3.4"
	archiveDebugB64    = "PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="
	archiveDebugSHA512 = "3d15851ee494dde0ed4093ef9cd63b25c91eb758f4b793ae3ac1733cfcec7a40f9d9997ca947c520f122b305ea22f1d61951ce817fbb1bfbc234d85e870c5f91"
	archiveMsPURL      = "pkg:npm/ms@2.1.2"
	archiveMsB64       = "sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="
	archiveMsSHA512    = "b0690fc7e56332d980e8c5f6ee80381411442c50996784b85ea7863970afebcb53fa36f7be4fd1c9a2963f43d32b25ad98b48cd1bf9a7544c4bdbb353c4687db"
)

// archiveLock is a reduced Bun 1.2 workspace lock: the root pins debug@4.3.4
// from the registry (whose transitive ms@2.1.2 stays a second pinned sibling)
// and one member requires an xlsx archive over HTTPS. The lock gives the
// archive a packages row with a declared SHA-512, exactly as the Sim workspace
// does, yet no package version: an archive row establishes no registry
// identity. All strings are synthetic.
const archiveLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "xlsx": "` + archiveLocator + `",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],

    "packages/app/xlsx": ["` + archiveLocator + `", "", {}, "` + archiveIntegrity + `"],
  }
}
`

// optionalLock swaps the member's runtime request for an optionalDependencies
// entry, so the archive is never required.
const optionalLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "optionalDependencies": {
        "xlsx": "` + archiveLocator + `",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],

    "packages/app/xlsx": ["` + archiveLocator + `", "", {}, "` + archiveIntegrity + `"],
  }
}
`

// localLock replaces the archive request with a workspace link, which resolves
// to the member itself and needs no remote coverage.
const localLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "@repo/lib": "workspace:*",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "@repo/lib": ["@repo/lib@workspace:packages/lib"],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],
  }
}
`

// registryOnlyLock has no external request at all.
const registryOnlyLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "ms": "2.1.2",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],

    "packages/app/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],
  }
}
`

// writeArchiveProject pairs each lock with matching root and member manifests, so
// the fixture on disk describes the same workspace the lock does.
func writeArchiveProject(t *testing.T, dir, lock string) {
	t.Helper()
	files := map[string]string{
		"package.json":              `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4"}}`,
		"bun.lock":                  lock,
		"packages/app/package.json": `{"name":"@repo/app","version":"1.0.0","dependencies":{"xlsx":"` + archiveLocator + `"}}`,
	}
	switch lock {
	case optionalLock:
		files["packages/app/package.json"] = `{"name":"@repo/app","version":"1.0.0","optionalDependencies":{"xlsx":"` + archiveLocator + `"}}`
	case localLock:
		files["packages/app/package.json"] = `{"name":"@repo/app","version":"1.0.0","dependencies":{"@repo/lib":"workspace:*"}}`
		files["packages/lib/package.json"] = `{"name":"@repo/lib","version":"1.0.0"}`
	case registryOnlyLock:
		files["packages/app/package.json"] = `{"name":"@repo/app","version":"1.0.0","dependencies":{"ms":"2.1.2"}}`
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// archiveWarning is the fixed disclosure line the scan must emit. It names the
// lock section and a count and nothing else.
const archiveWarning = "bun.lock workspaces omitted required remote archive declarations (count 1)"

// archiveCanaries are the fixture strings that identify the archive: any of
// them appearing in output or logs would leak the locator or its digest.
var archiveCanaries = []string{
	"archive-user", "archive-secret", "archive-host.example", "archive-host.example:8443",
	"xlsx-part1.tgz", "archive-query", "archive-frag-canary", archiveLocator, archiveIntegrity,
}

// assertNoArchiveLeak checks every captured stream for the fixture's canaries.
// It reports only which stream and canary index failed, never the value.
func assertNoArchiveLeak(t *testing.T, streams map[string]string) {
	t.Helper()
	for name, text := range streams {
		for i, canary := range archiveCanaries {
			if strings.Contains(text, canary) {
				t.Errorf("%s leaked archive canary #%d (%d chars into the stream)", name, i, strings.Index(text, canary))
			}
		}
	}
}

type archiveEngineOutcome struct {
	Engine    string `json:"engine"`
	Required  bool   `json:"required"`
	Execution string `json:"execution"`
	Coverage  string `json:"coverage"`
	Reason    string `json:"reason"`
}

// archiveReport is the shape the assertions read out of the whole --json
// stdout document, decoded with json.Unmarshal.
type archiveReport struct {
	ScanMode       string                 `json:"scan_mode"`
	EngineOutcomes []archiveEngineOutcome `json:"engine_outcomes"`
	EngineCoverage struct {
		Status    string `json:"status"`
		Required  int    `json:"required"`
		Completed int    `json:"completed"`
	} `json:"engine_coverage"`
	SourceWarnings []string `json:"source_warnings"`
	Completeness   struct {
		Confident          bool `json:"confident"`
		ComponentsTotal    int  `json:"components_total"`
		ComponentsResolved int  `json:"components_resolved"`
	} `json:"completeness"`
	ComponentLicenses []struct {
		PURL       string `json:"purl"`
		License    string `json:"license"`
		Confidence string `json:"confidence"`
	} `json:"component_licenses"`
	SBOM *struct {
		Components []struct {
			PURL          string `json:"purl"`
			Name          string `json:"name"`
			Version       string `json:"version"`
			Scope         string `json:"scope"`
			DependencyRef string `json:"DependencyRef"`
			Checksums     []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"checksums"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"Ref"`
			DependsOn []string `json:"DependsOn"`
		} `json:"dependencies"`
	} `json:"sbom"`
}

type archiveBOM struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component struct {
			BOMRef string `json:"bom-ref"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		BOMRef  string `json:"bom-ref"`
		PURL    string `json:"purl"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Hashes  []struct {
			Alg     string `json:"alg"`
			Content string `json:"content"`
		} `json:"hashes"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

func archiveOutcome(report archiveReport, engine string) (archiveEngineOutcome, bool) {
	for _, o := range report.EngineOutcomes {
		if o.Engine == engine {
			return o, true
		}
	}
	return archiveEngineOutcome{}, false
}

func archiveLicensePairs(report archiveReport) []string {
	pairs := make([]string, 0, len(report.ComponentLicenses))
	for _, c := range report.ComponentLicenses {
		pairs = append(pairs, c.PURL+"="+c.License)
	}
	slices.Sort(pairs)
	return pairs
}

func countArchiveWarnings(warnings []string) int {
	n := 0
	for _, w := range warnings {
		if w == archiveWarning {
			n++
		}
	}
	return n
}

// assertPinnedSiblings checks the retained registry tree is exactly the two
// pinned packages with their declared digests and the one real edge between
// them, and that no archive identity or dangling link was invented.
func assertPinnedSiblings(t *testing.T, report archiveReport) {
	t.Helper()
	if report.Completeness.ComponentsTotal != 2 || report.Completeness.ComponentsResolved != 2 {
		t.Errorf("completeness = %d total / %d resolved, want 2/2 pinned", report.Completeness.ComponentsTotal, report.Completeness.ComponentsResolved)
	}
	if report.SBOM == nil {
		t.Fatal("the --json report carries no SBOM")
	}
	found := false
	wantHashes := map[string]string{archiveDebugPURL: archiveDebugB64, archiveMsPURL: archiveMsB64}
	purls := make([]string, 0, len(report.SBOM.Components))
	refs := make(map[string]string, len(report.SBOM.Components))
	known := make(map[string]bool, len(report.SBOM.Components))
	for _, c := range report.SBOM.Components {
		purls = append(purls, c.PURL)
		ref := c.DependencyRef
		if ref == "" {
			ref = c.PURL
		}
		if ref == "" {
			t.Errorf("a retained component declares no graph identity")
			continue
		}
		refs[c.PURL] = ref
		known[ref] = true
		if want := wantHashes[c.PURL]; want != "" {
			for _, ck := range c.Checksums {
				if strings.EqualFold(ck.Algorithm, "sha512") && ck.Value == want {
					found = true
				}
			}
			if !found {
				t.Errorf("a retained component is missing the declared SHA-512 checksum")
			}
			found = false
		}
	}
	slices.Sort(purls)
	if want := []string{archiveDebugPURL, archiveMsPURL}; !slices.Equal(purls, want) {
		t.Errorf("retained component count = %d, want %d: the archive must not become one", len(purls), len(want))
	}
	unknownRefs, unknownTargets := 0, 0
	var edges [][2]string
	for _, d := range report.SBOM.Dependencies {
		if !known[d.Ref] {
			unknownRefs++
		}
		for _, to := range d.DependsOn {
			if !known[to] {
				unknownTargets++
			}
			edges = append(edges, [2]string{d.Ref, to})
		}
	}
	if unknownRefs > 0 || unknownTargets > 0 {
		t.Errorf("dependency rows name %d unknown parent(s) and %d unknown target(s), want none", unknownRefs, unknownTargets)
	}
	slices.SortFunc(edges, func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) })
	debugRef, msRef := refs[archiveDebugPURL], refs[archiveMsPURL]
	if debugRef == "" || msRef == "" {
		t.Fatalf("the declared pinned components have no graph identity")
	}
	if want := [][2]string{{debugRef, msRef}}; !slices.Equal(edges, want) {
		t.Errorf("edge count = %d, want %d (the declared pinned sibling link only): the archive must add none", len(edges), len(want))
	}
	if len(report.ComponentLicenses) != 2 {
		t.Errorf("component license row count = %d, want %d", len(report.ComponentLicenses), 2)
	}
}

// assertArchiveBOM checks the CycloneDX document names the same pinned siblings,
// carries their hashes, and has no dangling or archive edge.
func assertArchiveBOM(t *testing.T, bom archiveBOM) {
	t.Helper()
	if bom.BOMFormat != "CycloneDX" {
		t.Errorf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	wantHashes := map[string]string{archiveDebugPURL: archiveDebugSHA512, archiveMsPURL: archiveMsSHA512}
	if bom.Metadata.Component.BOMRef == "" {
		t.Error("CycloneDX metadata.component has no bom-ref")
	}
	known := map[string]bool{bom.Metadata.Component.BOMRef: true}
	refs := make(map[string]string, len(bom.Components))
	var purls []string
	missingHash, missingRef := 0, 0
	for _, c := range bom.Components {
		purls = append(purls, c.PURL)
		if c.BOMRef == "" {
			missingRef++
		} else {
			known[c.BOMRef] = true
			refs[c.PURL] = c.BOMRef
		}
		if want := wantHashes[c.PURL]; want != "" {
			found := false
			for _, h := range c.Hashes {
				if h.Alg == "SHA-512" && h.Content == want {
					found = true
				}
			}
			if !found {
				missingHash++
			}
		}
	}
	if missingHash > 0 {
		t.Errorf("%d CycloneDX component(s) lack the declared SHA-512 hash", missingHash)
	}
	if missingRef > 0 {
		t.Errorf("%d CycloneDX component(s) lack a bom-ref", missingRef)
	}
	slices.Sort(purls)
	if want := []string{archiveDebugPURL, archiveMsPURL}; !slices.Equal(purls, want) {
		t.Errorf("CycloneDX component count = %d, want %d", len(purls), len(want))
	}
	unknownRefs, unknownTargets := 0, 0
	var edges [][2]string
	for _, d := range bom.Dependencies {
		if !known[d.Ref] {
			unknownRefs++
		}
		for _, to := range d.DependsOn {
			if !known[to] {
				unknownTargets++
			}
			edges = append(edges, [2]string{d.Ref, to})
		}
	}
	if unknownRefs > 0 || unknownTargets > 0 {
		t.Errorf("CycloneDX dependencies dangle: %d parent(s), %d target(s)", unknownRefs, unknownTargets)
	}
	slices.SortFunc(edges, func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) })
	debugRef, msRef := refs[archiveDebugPURL], refs[archiveMsPURL]
	if debugRef == "" || msRef == "" {
		t.Fatalf("the declared pinned components have no bom-ref")
	}
	if want := [][2]string{{debugRef, msRef}}; !slices.Equal(edges, want) {
		t.Errorf("CycloneDX edge count = %d, want %d", len(edges), len(want))
	}
}

func TestBunArchiveOmissionDisclosedOffline(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()

	type run struct {
		out    []byte
		stderr string
		code   int
	}
	scan := func(name, lock string, args ...string) run {
		t.Helper()
		project := filepath.Join(work, name)
		writeArchiveProject(t, project, lock)
		out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", args...)
		return run{out, stderr, code}
	}
	requireNoLeak := func(name string, r run) {
		t.Helper()
		assertNoArchiveLeak(t, map[string]string{name + " stdout": string(r.out), name + " stderr": r.stderr})
	}
	decodeReport := func(t *testing.T, r run) archiveReport {
		t.Helper()
		var report archiveReport
		if err := json.Unmarshal(r.out, &report); err != nil {
			t.Fatalf("decode --json report (%d stdout bytes): %v", len(r.out), err)
		}
		return report
	}
	decodeBOM := func(t *testing.T, r run) archiveBOM {
		t.Helper()
		var bom archiveBOM
		if err := json.Unmarshal(r.out, &bom); err != nil {
			t.Fatalf("decode --sbom output (%d stdout bytes): %v", len(r.out), err)
		}
		return bom
	}

	t.Run("required archive is partial with a count and stays usable", func(t *testing.T) {
		// text, default: exit 0, the count line once in the report, inventory usable.
		r := scan("required", archiveLock)
		if r.code != 0 || len(r.out) == 0 {
			t.Fatalf("text default: exit %d, %d stdout bytes, want exit 0 with a report\nstderr has %d bytes", r.code, len(r.out), len(r.stderr))
		}
		if n := strings.Count(string(r.out), archiveWarning); n != 1 {
			t.Errorf("text default: the count line appears %d times in stdout, want exactly once", n)
		}
		if strings.Contains(r.stderr, archiveWarning) {
			t.Errorf("text default: the count line must not also appear on stderr")
		}
		requireNoLeak("text", r)

		// text, strict: exitGate, the same usable report, and the gate names 2/3 complete.
		r = scan("required-strict", archiveLock, "--require-complete")
		if r.code != exitGate {
			t.Errorf("text strict: exit %d, want %d (stderr %d bytes)", r.code, exitGate, len(r.stderr))
		}
		if n := strings.Count(string(r.out), archiveWarning); n != 1 {
			t.Errorf("text strict: the count line appears %d times in stdout, want exactly once", n)
		}
		if strings.Contains(r.stderr, archiveWarning) {
			t.Errorf("text strict: the count line must not also appear on stderr")
		}
		if !strings.Contains(r.stderr, "required scan coverage is partial (2/3 required engine(s) completed)") {
			t.Errorf("text strict stderr (%d bytes) lacks the 2/3 partial coverage gate verdict", len(r.stderr))
		}
		requireNoLeak("text-strict", r)

		// json, default: partial dependency_resolution with dependency_unresolved,
		// inventory and licenses complete, the count in source_warnings and on stderr,
		// and the pinned sibling tree intact.
		r = scan("required-json", archiveLock, "--json")
		if r.code != 0 || len(r.out) == 0 {
			t.Fatalf("json default: exit %d, %d stdout bytes, want exit 0 with a report (stderr %d bytes)", r.code, len(r.out), len(r.stderr))
		}
		report := decodeReport(t, r)
		if report.ScanMode != "licenses" {
			t.Errorf("scan_mode = %q, want licenses", report.ScanMode)
		}
		if report.EngineCoverage.Status != "partial" || report.EngineCoverage.Required != 3 || report.EngineCoverage.Completed != 2 {
			t.Errorf("engine coverage = %+v, want partial 2/3 required engines", report.EngineCoverage)
		}
		if !report.Completeness.Confident {
			t.Errorf("completeness = total %d resolved %d confident %v: the retained pinned inventory keeps its confidence", report.Completeness.ComponentsTotal, report.Completeness.ComponentsResolved, report.Completeness.Confident)
		}
		dep, ok := archiveOutcome(report, "dependency_resolution")
		if !ok {
			t.Fatal("no dependency_resolution outcome in the --json report")
		}
		if dep.Execution != "completed" || dep.Coverage != "partial" || dep.Reason != "dependency_unresolved" {
			t.Errorf("dependency_resolution outcome = %s/%s/%s, want completed/partial/dependency_unresolved", dep.Execution, dep.Coverage, dep.Reason)
		}
		for _, engine := range []string{"inventory", "licenses"} {
			o, ok := archiveOutcome(report, engine)
			if !ok || !o.Required {
				t.Errorf("%s outcome missing or optional: %+v", engine, o)
				continue
			}
			if o.Execution != "completed" || o.Coverage != "complete" {
				t.Errorf("%s outcome = %s/%s, want completed/complete", engine, o.Execution, o.Coverage)
			}
		}
		if n := countArchiveWarnings(report.SourceWarnings); n != 1 {
			t.Errorf("source_warnings contains the archive count line %d times, want exactly once", n)
		}
		if n := strings.Count(r.stderr, archiveWarning); n != 1 {
			t.Errorf("json default: the count line appears %d times on stderr, want exactly once (stderr %d bytes)", n, len(r.stderr))
		}
		assertPinnedSiblings(t, report)
		pairs := archiveLicensePairs(report)
		requireNoLeak("json", r)

		// json, strict: exitGate with the same partial outcome and license pairs.
		r = scan("required-json-strict", archiveLock, "--json", "--require-complete")
		if r.code != exitGate {
			t.Errorf("json strict: exit %d, want %d", r.code, exitGate)
		}
		strict := decodeReport(t, r)
		if strict.EngineCoverage.Status != "partial" || strict.EngineCoverage.Required != 3 || strict.EngineCoverage.Completed != 2 {
			t.Errorf("json strict engine coverage = %+v, want partial 2/3", strict.EngineCoverage)
		}
		if d, ok := archiveOutcome(strict, "dependency_resolution"); !ok || d.Coverage != "partial" || d.Reason != "dependency_unresolved" {
			t.Errorf("json strict dependency_resolution outcome %+v, want completed/partial/dependency_unresolved", d)
		}
		if n := countArchiveWarnings(strict.SourceWarnings); n != 1 {
			t.Errorf("json strict source_warnings contains the archive count line %d times, want exactly once", n)
		}
		if n := strings.Count(r.stderr, archiveWarning); n != 1 {
			t.Errorf("json strict: the count line appears %d times on stderr, want exactly once", n)
		}
		if got := archiveLicensePairs(strict); !slices.Equal(got, pairs) {
			t.Errorf("license pairs changed across the strict gate (%d vs %d rows)", len(got), len(pairs))
		}
		assertPinnedSiblings(t, strict)
		requireNoLeak("json-strict", r)

		// sbom, default: pure CycloneDX on stdout, the count line only on stderr.
		r = scan("required-sbom", archiveLock, "--sbom")
		if r.code != 0 || len(r.out) == 0 {
			t.Fatalf("sbom default: exit %d, %d stdout bytes, want exit 0 with a BOM (stderr %d bytes)", r.code, len(r.out), len(r.stderr))
		}
		assertArchiveBOM(t, decodeBOM(t, r))
		if n := strings.Count(r.stderr, archiveWarning); n != 1 {
			t.Errorf("sbom default: the count line appears %d times on stderr, want exactly once (stderr %d bytes)", n, len(r.stderr))
		}
		requireNoLeak("sbom", r)

		// sbom, strict: exitGate, and the strict stdout is still a complete BOM.
		r = scan("required-sbom-strict", archiveLock, "--sbom", "--require-complete")
		if r.code != exitGate {
			t.Errorf("sbom strict: exit %d, want %d", r.code, exitGate)
		}
		assertArchiveBOM(t, decodeBOM(t, r))
		if n := strings.Count(r.stderr, archiveWarning); n != 1 {
			t.Errorf("sbom strict: the count line appears %d times on stderr, want exactly once", n)
		}
		requireNoLeak("sbom-strict", r)
	})

	t.Run("controls stay complete in every format", func(t *testing.T) {
		for _, tc := range []struct{ name, lock string }{
			{"optional", optionalLock},
			{"local", localLock},
			{"registry", registryOnlyLock},
		} {
			for _, format := range []string{"text", "json", "sbom"} {
				for _, strict := range []bool{false, true} {
					var args []string
					label := tc.name + " " + format + " default"
					switch format {
					case "json":
						args = append(args, "--json")
					case "sbom":
						args = append(args, "--sbom")
					}
					if strict {
						args = append(args, "--require-complete")
						label = tc.name + " " + format + " strict"
					}
					r := scan(tc.name, tc.lock, args...)
					if r.code != 0 {
						t.Errorf("%s: exit %d, want 0 (stderr %d bytes)", label, r.code, len(r.stderr))
					}
					if strings.Contains(string(r.out), archiveWarning) || strings.Contains(r.stderr, archiveWarning) {
						t.Errorf("%s: an archive omission line must not appear", label)
					}
					switch format {
					case "json":
						report := decodeReport(t, r)
						if report.EngineCoverage.Status != "complete" || report.EngineCoverage.Required != 3 || report.EngineCoverage.Completed != 3 {
							t.Errorf("%s: engine coverage = %+v, want complete 3/3", label, report.EngineCoverage)
						}
						if dep, ok := archiveOutcome(report, "dependency_resolution"); !ok || dep.Coverage != "complete" {
							t.Errorf("%s: dependency_resolution outcome %+v, want complete", label, dep)
						}
						assertPinnedSiblings(t, report)
					case "sbom":
						assertArchiveBOM(t, decodeBOM(t, r))
					}
					requireNoLeak(label, r)
				}
			}
		}
	})
}
