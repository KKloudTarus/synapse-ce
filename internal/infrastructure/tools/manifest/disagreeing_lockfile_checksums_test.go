package manifest

import (
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// digestLockfile is one package manager whose lockfile pins one package version, with or without a digest.
type digestLockfile struct {
	manager string
	name    string // the package the lockfile pins
	purl    string
	digests [2]string // two different digests, as the lockfile writes them
	// files returns the files of one service. An empty digest records none.
	files func(digest string) map[string]string
	// checksum is what a component carries for a digest of this lockfile.
	checksum func(digest string) sbom.Checksum
	// enriched says whether the enricher reads this lockfile's digests.
	enriched bool
}

// sriDigest is a Subresource Integrity value of the right length, as npm, pnpm, Yarn and Bun write it.
func sriDigest(seed string) string {
	sum := sha512.Sum512([]byte(seed))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

func sriChecksum(digest string) sbom.Checksum {
	return sbom.Checksum{Algorithm: "SHA512", Value: strings.TrimPrefix(digest, "sha512-")}
}

func hexChecksum(algorithm string) func(string) sbom.Checksum {
	return func(digest string) sbom.Checksum { return sbom.Checksum{Algorithm: algorithm, Value: digest} }
}

// when returns text when digest is set, so a fixture can leave the digest out.
func when(digest, text string) string {
	if digest == "" {
		return ""
	}
	return text
}

const npmManifest = `{"name":"svc","version":"1.0.0","dependencies":{"minimist":"1.2.5"}}`

func digestLockfiles() []digestLockfile {
	sri := [2]string{sriDigest("first"), sriDigest("second")}
	hex64 := [2]string{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	hex40 := [2]string{strings.Repeat("a", 40), strings.Repeat("b", 40)}
	pythonHash := func(digest string) string { return "sha256:" + digest }
	return []digestLockfile{
		{manager: "npm", name: "minimist", purl: "pkg:npm/minimist@1.2.5", digests: sri, checksum: sriChecksum, enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"package.json": npmManifest, "package-lock.json": `{"name":"svc","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
					`"":{"name":"svc","version":"1.0.0","dependencies":{"minimist":"1.2.5"}},` +
					`"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz"` +
					when(digest, `,"integrity":"`+digest+`"`) + `}}}`}
			}},
		{manager: "pnpm", name: "minimist", purl: "pkg:npm/minimist@1.2.5", digests: sri, checksum: sriChecksum, enriched: true,
			files: func(digest string) map[string]string {
				row := " {}"
				if digest != "" {
					row = "\n    resolution: {integrity: " + digest + "}"
				}
				return map[string]string{"package.json": npmManifest, "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n" +
					"      minimist:\n        specifier: 1.2.5\n        version: 1.2.5\n\npackages:\n  minimist@1.2.5:" + row +
					"\n\nsnapshots:\n  minimist@1.2.5: {}\n"}
			}},
		{manager: "yarn", name: "minimist", purl: "pkg:npm/minimist@1.2.5", digests: sri, checksum: sriChecksum, enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"package.json": npmManifest, "yarn.lock": "# yarn lockfile v1\n\n\nminimist@1.2.5:\n  version \"1.2.5\"\n" +
					"  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz\"\n" + when(digest, "  integrity "+digest+"\n")}
			}},
		{manager: "bun", name: "minimist", purl: "pkg:npm/minimist@1.2.5", digests: sri, checksum: sriChecksum, enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"package.json": npmManifest, "bun.lock": `{"lockfileVersion": 1, "workspaces": {"": {"name": "svc", "dependencies": {"minimist": "1.2.5"}}},` +
					` "packages": {"minimist": ["minimist@1.2.5", "", {}` + when(digest, `, "`+digest+`"`) + `]}}`}
			}},
		{manager: "cargo", name: "serde", purl: "pkg:cargo/serde@1.0.197", digests: hex64, checksum: hexChecksum("SHA256"), enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"Cargo.lock": "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.197\"\n" +
					"source = \"registry+https://github.com/rust-lang/crates.io-index\"\n" + when(digest, "checksum = \""+digest+"\"\n")}
			}},
		{manager: "composer", name: "symfony/console", purl: "pkg:composer/symfony/console@v6.3.0", digests: hex40, checksum: hexChecksum("SHA1"), enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"composer.lock": `{"packages":[{"name":"symfony/console","version":"v6.3.0"` +
					when(digest, `,"dist":{"type":"zip","shasum":"`+digest+`"}`) + `}],"packages-dev":[]}`}
			}},
		{manager: "uv", name: "idna", purl: "pkg:pypi/idna@3.7", digests: hex64, checksum: hexChecksum("SHA256"), enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"uv.lock": `[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://example.org/idna.tar.gz"` + when(digest, `, hash = "`+pythonHash(digest)+`"`) + ` }
`}
			}},
		{manager: "poetry", name: "idna", purl: "pkg:pypi/idna@3.7", digests: hex64, checksum: hexChecksum("SHA256"), enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"poetry.lock": "[[package]]\nname = \"idna\"\nversion = \"3.7\"\n" +
					when(digest, "files = [\n    {file = \"idna-3.7-py3-none-any.whl\", hash = \""+pythonHash(digest)+"\"},\n]\n")}
			}},
		{manager: "pipfile", name: "idna", purl: "pkg:pypi/idna@3.7", digests: hex64, checksum: hexChecksum("SHA256"), enriched: true,
			files: func(digest string) map[string]string {
				hashes := ""
				if digest != "" {
					hashes = `"` + pythonHash(digest) + `"`
				}
				return map[string]string{"Pipfile.lock": `{"_meta":{},"default":{"idna":{"version":"==3.7","hashes":[` + hashes + `]}},"develop":{}}`}
			}},
		{manager: "mix", name: "jason", purl: "pkg:hex/jason@1.4.4", digests: hex64, checksum: hexChecksum("SHA256"), enriched: true,
			files: func(digest string) map[string]string {
				return map[string]string{"mix.lock": "%{\n  \"jason\": {:hex, :jason, \"1.4.4\", \"" + strings.Repeat("c", 64) +
					"\", [:mix], [], \"hexpm\"" + when(digest, ", \""+digest+"\"") + "},\n}\n"}
			}},
		// Bundler and pub are read by the owned producer only; the enricher reads no digest from them.
		{manager: "bundler", name: "racc", purl: "pkg:gem/racc@1.7.3", digests: hex64, checksum: hexChecksum("SHA256"),
			files: func(digest string) map[string]string {
				return map[string]string{"Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.7.3)\n\nPLATFORMS\n  ruby\n\n" +
					"DEPENDENCIES\n  racc\n" + when(digest, "\nCHECKSUMS\n  racc (1.7.3) sha256="+digest+"\n") + "\nBUNDLED WITH\n  2.5.0\n"}
			}},
		{manager: "pub", name: "http", purl: "pkg:pub/http@1.2.0", digests: hex64, checksum: hexChecksum("SHA256"),
			files: func(digest string) map[string]string {
				return map[string]string{"pubspec.lock": "packages:\n  http:\n    dependency: transitive\n    description:\n      name: http\n" +
					when(digest, "      sha256: \""+digest+"\"\n") + "      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.2.0\"\n"}
			}},
	}
}

// digestCase lists the digest each service's lockfile records, one service per entry in walk order, and the
// checksums the component must end up with.
type digestCase struct {
	name    string
	digests []string
	want    []sbom.Checksum
}

func digestCases(lock digestLockfile) []digestCase {
	a, b := lock.digests[0], lock.digests[1]
	kept := []sbom.Checksum{lock.checksum(a)}
	return []digestCase{
		{"different digests", []string{a, b}, nil},
		{"different digests, swapped folders", []string{b, a}, nil},
		{"a third lockfile repeats the first digest", []string{a, b, a}, nil},
		{"a third lockfile repeats the second digest", []string{a, b, b}, nil},
		{"the first of three disagrees", []string{b, a, a}, nil},
		{"same digest", []string{a, a}, kept},
		{"only the first folder records one", []string{a, ""}, kept},
		{"only the second folder records one", []string{"", a}, kept},
		{"neither records one", []string{"", ""}, nil},
	}
}

// writeDigestServices writes one service per digest, svc-1, svc-2, ..., which the walk reads in that order.
func writeDigestServices(t *testing.T, lock digestLockfile, digests []string) string {
	t.Helper()
	services := make([]map[string]string, len(digests))
	for i, digest := range digests {
		services[i] = lock.files(digest)
	}
	return writeServiceFiles(t, services...)
}

// writeServiceFiles writes one service per file set, svc-1, svc-2, ..., which the walk reads in that order.
func writeServiceFiles(t *testing.T, services ...map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for i, files := range services {
		for name, content := range files {
			path := filepath.Join(root, fmt.Sprintf("svc-%d", i+1), name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

func componentByName(t *testing.T, doc *sbom.SBOM, name string) sbom.Component {
	t.Helper()
	var found []sbom.Component
	for _, c := range doc.Components {
		if c.Name == name {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s components = %d, want 1: %+v", name, len(found), found)
	}
	return found[0]
}

// A scan runs the owned producer and then the enricher. When the lockfiles of two services record different
// digests for one package version, the producer drops the digest, and the enricher must not bring back the one
// it parsed first. Equal digests, and a digest that only one lockfile records, are kept. A third lockfile that
// repeats either digest does not settle the conflict.
func TestEnrichLeavesOutAChecksumThatLockfilesDisagreeOn(t *testing.T) {
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, lock := range digestLockfiles() {
		for _, tc := range digestCases(lock) {
			t.Run(lock.manager+"/"+tc.name, func(t *testing.T) {
				root := writeDigestServices(t, lock, tc.digests)
				doc, err := reg.Generate(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				New().Enrich(t.Context(), root, doc)
				if got := componentByName(t, doc, lock.name).Checksums; !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("checksums = %+v, want %+v", got, tc.want)
				}
			})
		}
	}
}

// An inventory from another producer, such as Syft, has no lockfile digests. The enricher fills them from the
// lockfiles under the same rule: a digest the lockfiles disagree on is left out in any folder order, and
// equal or single-source digests are attached.
func TestEnrichFillsAnotherProducersChecksumsOnlyWhereLockfilesAgree(t *testing.T) {
	for _, lock := range digestLockfiles() {
		if !lock.enriched {
			continue
		}
		for _, tc := range digestCases(lock) {
			t.Run(lock.manager+"/"+tc.name, func(t *testing.T) {
				root := writeDigestServices(t, lock, tc.digests)
				doc := &sbom.SBOM{Source: "syft", Components: []sbom.Component{{Name: lock.name, Version: versionOf(lock.purl), PURL: lock.purl}}}
				res := New().Enrich(t.Context(), root, doc)
				if got := doc.Components[0].Checksums; !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("checksums = %+v, want %+v", got, tc.want)
				}
				wantAttached := 0
				if tc.want != nil {
					wantAttached = 1
				}
				if res.ChecksumsAttached != wantAttached {
					t.Fatalf("checksums attached = %d, want %d", res.ChecksumsAttached, wantAttached)
				}
				if len(res.Warnings) != 0 {
					t.Fatalf("warnings = %q: a digest left out does not make the inventory partial", res.Warnings)
				}
			})
		}
	}
}

func versionOf(purl string) string { return purl[strings.LastIndexByte(purl, '@')+1:] }

func sha1SRI(seed string) string {
	sum := sha1.Sum([]byte(seed))
	return "sha1-" + base64.StdEncoding.EncodeToString(sum[:])
}

// The enricher compares digests per package and per algorithm, under both producers. The lockfiles of two
// package managers that pin one npm version are compared with each other. A PyPI package with the same name
// and version is another package. An algorithm the lockfiles agree on stays when another one differs. A
// digest that the other producer supplied is left alone.
func TestEnrichComparesLockfileDigestsPerPackageAndAlgorithm(t *testing.T) {
	locks := map[string]digestLockfile{}
	for _, lock := range digestLockfiles() {
		locks[lock.manager] = lock
	}
	npm, yarn, pnpm := locks["npm"], locks["yarn"], locks["pnpm"]
	x, y := npm.digests[0], npm.digests[1]
	weak := sha1SRI("shared")
	const pythonDigest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	pypiMinimist := map[string]string{"poetry.lock": "[[package]]\nname = \"minimist\"\nversion = \"1.2.5\"\nfiles = [\n" +
		"    {file = \"minimist-1.2.5.tar.gz\", hash = \"sha256:" + pythonDigest + "\"},\n]\n"}
	pipfile := func(hashes ...string) map[string]string {
		return map[string]string{"Pipfile.lock": `{"_meta":{},"default":{"minimist":{"version":"==1.2.5","hashes":["sha256:` + strings.Join(hashes, `","sha256:`) + `"]}},"develop":{}}`}
	}
	wheel, otherWheel := strings.Repeat("a", 64), strings.Repeat("d", 64)
	uv := func(registry string, hashes ...string) string {
		return `[[package]]
name = "minimist"
version = "1.2.5"
source = { registry = "https://` + registry + `.example.org" }
wheels = [{ hash = "sha256:` + strings.Join(hashes, `" }, { hash = "sha256:`) + `" }]
`
	}
	const npmPURL, pypiPURL = "pkg:npm/minimist@1.2.5", "pkg:pypi/minimist@1.2.5"
	syftNPM := sbom.Component{Name: "minimist", Version: "1.2.5", PURL: npmPURL}
	for _, tc := range []struct {
		name     string
		services []map[string]string
		syft     []sbom.Component // the other producer's components; the owned producer reads the lockfiles itself
		owned    bool             // also run the owned producer and the enricher, as a scan does
		want     map[string][]sbom.Checksum
	}{
		{"npm and Yarn disagree", []map[string]string{npm.files(x), yarn.files(y)}, []sbom.Component{syftNPM}, true,
			map[string][]sbom.Checksum{npmPURL: nil}},
		{"Yarn and npm disagree", []map[string]string{yarn.files(y), npm.files(x)}, []sbom.Component{syftNPM}, true,
			map[string][]sbom.Checksum{npmPURL: nil}},
		{"npm and pnpm agree", []map[string]string{npm.files(x), pnpm.files(x)}, []sbom.Component{syftNPM}, true,
			map[string][]sbom.Checksum{npmPURL: {sriChecksum(x)}}},
		{"an npm and a PyPI package of one name and version", []map[string]string{npm.files(x), pypiMinimist},
			[]sbom.Component{syftNPM, {Name: "minimist", Version: "1.2.5", PURL: pypiPURL}}, true,
			map[string][]sbom.Checksum{npmPURL: {sriChecksum(x)}, pypiPURL: {{Algorithm: "SHA256", Value: pythonDigest}}}},
		{"SHA-1 agrees and SHA-512 differs", []map[string]string{npm.files(x + " " + weak), npm.files(y + " " + weak)}, []sbom.Component{syftNPM}, true,
			map[string][]sbom.Checksum{npmPURL: {{Algorithm: "SHA1", Value: strings.TrimPrefix(weak, "sha1-")}}}},
		{"uv registries and Pipfile share only their largest digest", []map[string]string{
			{"uv.lock": uv("a", wheel, pythonDigest, otherWheel) + uv("b", pythonDigest, otherWheel)}, pipfile(otherWheel)},
			[]sbom.Component{{Name: "minimist", Version: "1.2.5", PURL: pypiPURL}}, true,
			map[string][]sbom.Checksum{pypiPURL: {{Algorithm: "SHA256", Value: otherWheel}}}},
		{"Pipfile cannot settle a conflict between uv registries", []map[string]string{
			{"uv.lock": uv("a", wheel) + uv("b", otherWheel)}, pipfile(wheel)},
			[]sbom.Component{{Name: "minimist", Version: "1.2.5", PURL: pypiPURL}}, true,
			map[string][]sbom.Checksum{pypiPURL: nil}},
		{"Python lockfiles list different files of one release", []map[string]string{pipfile(wheel, pythonDigest), pypiMinimist},
			[]sbom.Component{{Name: "minimist", Version: "1.2.5", PURL: pypiPURL}}, true,
			map[string][]sbom.Checksum{pypiPURL: {{Algorithm: "SHA256", Value: pythonDigest}}}},
		{"Python lockfiles share no file", []map[string]string{pipfile(wheel, otherWheel), pypiMinimist},
			[]sbom.Component{{Name: "minimist", Version: "1.2.5", PURL: pypiPURL}}, true,
			map[string][]sbom.Checksum{pypiPURL: nil}},
		{"the other producer supplied a digest", []map[string]string{npm.files(x), npm.files(y)},
			[]sbom.Component{{Name: "minimist", Version: "1.2.5", PURL: npmPURL, Checksums: []sbom.Checksum{sriChecksum(y)}}}, false,
			map[string][]sbom.Checksum{npmPURL: {sriChecksum(y)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := writeServiceFiles(t, tc.services...)
			check := func(producer string, doc *sbom.SBOM) {
				t.Helper()
				got := map[string][]sbom.Checksum{}
				for _, c := range doc.Components {
					if _, wanted := tc.want[c.PURL]; wanted {
						got[c.PURL] = c.Checksums
					}
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Fatalf("%s: checksums = %+v, want %+v", producer, got, tc.want)
				}
			}
			syft := &sbom.SBOM{Source: "syft", Components: tc.syft}
			New().Enrich(t.Context(), root, syft)
			check("syft", syft)
			if !tc.owned {
				return
			}
			reg, err := ownsbom.DefaultRegistry()
			if err != nil {
				t.Fatal(err)
			}
			owned, err := reg.Generate(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			New().Enrich(t.Context(), root, owned)
			check("ownsbom", owned)
		})
	}
}

// One lock has two slots that disagree. A second lock repeating one digest
// must not turn that conflict into an reported checksum.
func TestIntraLockConflictSurvivesOtherLockfiles(t *testing.T) {
	reg, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, lock := range digestLockfiles() {
		if lock.manager != "mix" && lock.manager != "bun" {
			continue
		}
		a, b := lock.digests[0], lock.digests[1]
		var want []sbom.Checksum
		conflict := lock.files(a)
		switch lock.manager {
		case "mix":
			row := strings.Split(lock.files(b)["mix.lock"], "\n")[1]
			row = strings.Replace(row, `"jason":`, `"alias":`, 1)
			conflict["mix.lock"] = strings.Replace(conflict["mix.lock"], "\n}", "\n"+row+"\n}", 1)
		case "bun":
			// Disagreement on SHA-512 does not invalidate SHA-1.
			weak := sha1SRI("shared")
			want = []sbom.Checksum{{Algorithm: "SHA1", Value: strings.TrimPrefix(weak, "sha1-")}}
			a += " " + weak
			conflict["bun.lock"] = strings.Replace(conflict["bun.lock"], `"packages": {`, `"packages": {"alias": ["minimist@1.2.5", "", {}, "`+b+`"], `, 1)
		}
		for _, order := range []string{"first", "last"} {
			t.Run(lock.manager+"/"+order, func(t *testing.T) {
				one, two := conflict, lock.files(a)
				if order == "last" {
					one, two = two, one
				}
				root := writeServiceFiles(t, one, two)
				owned, err := reg.Generate(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				if got := componentByName(t, owned, lock.name).Checksums; !reflect.DeepEqual(got, want) {
					t.Errorf("registry got %v, want %v", got, want)
				}
				other := &sbom.SBOM{Source: "syft", Components: []sbom.Component{{Name: lock.name, Version: versionOf(lock.purl), PURL: lock.purl}}}
				for _, doc := range []*sbom.SBOM{owned, other} {
					New().Enrich(t.Context(), root, doc)
					if got := componentByName(t, doc, lock.name).Checksums; !reflect.DeepEqual(got, want) {
						t.Errorf("%s after enrichment got %v, want %v", doc.Source, got, want)
					}
				}
			})
		}
	}
}
