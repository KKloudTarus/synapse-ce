package ownsbom

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const minimistIntegrity = "sha512-FM9nNUYrRBAELZQT3xeZQ7fmMOBg6nWNmJKTcgsJeaLstP/UbvMxqb39pjHt9Jw6l6XLpIpt9Tke0i/xUxMiGq0=="

// lockfilePins returns the files that make one service pin minimist 1.2.5 with the given package manager.
func lockfilePins(manager, service string) map[string]string {
	manifest := `{"name":"` + service + `","version":"1.0.0","dependencies":{"minimist":"1.2.5"}}`
	switch manager {
	case "npm":
		return map[string]string{
			"package.json": manifest,
			"package-lock.json": `{"name":"` + service + `","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
				`"":{"name":"` + service + `","version":"1.0.0","dependencies":{"minimist":"1.2.5"}},` +
				`"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz","integrity":"` + minimistIntegrity + `"}}}`,
		}
	case "pnpm":
		return map[string]string{
			"package.json": manifest,
			"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      minimist:\n        specifier: 1.2.5\n        version: 1.2.5\n\n" +
				"packages:\n  minimist@1.2.5:\n    resolution: {integrity: " + minimistIntegrity + "}\n\nsnapshots:\n  minimist@1.2.5: {}\n",
		}
	case "yarn":
		return map[string]string{
			"package.json": manifest,
			"yarn.lock":    "# yarn lockfile v1\n\n\nminimist@1.2.5:\n  version \"1.2.5\"\n  resolved \"https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz\"\n  integrity " + minimistIntegrity + "\n",
		}
	case "bun":
		return map[string]string{
			"package.json": manifest,
			"bun.lock": `{"lockfileVersion": 1, "workspaces": {"": {"name": "` + service + `", "dependencies": {"minimist": "1.2.5"}}},` +
				` "packages": {"minimist": ["minimist@1.2.5", "", {}, "` + minimistIntegrity + `"]}}`,
		}
	}
	return nil
}

func componentsNamed(doc *sbom.SBOM, name string) []sbom.Component {
	var out []sbom.Component
	for _, c := range doc.Components {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Two services that lock the same package version are both owners of it: the component lists both
// lockfiles, sorted, and is still one component. The directory names are swapped in the second run so the
// list cannot depend on which lockfile the walk reaches first.
func TestRegistryListsEveryLockfileThatPinsAVersion(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, manager := range []string{"npm", "pnpm", "yarn", "bun"} {
		for _, dirs := range [][2]string{{"svc-a", "svc-b"}, {"zeta", "alpha"}} {
			t.Run(manager+"/"+dirs[0]+"+"+dirs[1], func(t *testing.T) {
				root := t.TempDir()
				files := map[string]string{}
				lockName := ""
				for _, dir := range dirs {
					for name, content := range lockfilePins(manager, dir) {
						files[dir+"/"+name] = content
						if name != "package.json" {
							lockName = name
						}
					}
				}
				writeTree(t, root, files)
				doc, err := reg.Generate(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				got := componentsNamed(doc, "minimist")
				if len(got) != 1 {
					t.Fatalf("minimist components = %d, want 1: %+v", len(got), got)
				}
				want := []string{filepath.Join(root, dirs[0], lockName), filepath.Join(root, dirs[1], lockName)}
				if want[0] > want[1] {
					want[0], want[1] = want[1], want[0]
				}
				if !reflect.DeepEqual(got[0].Locations, want) {
					t.Fatalf("locations = %v, want %v", got[0].Locations, want)
				}
				if got[0].Location != want[0] && got[0].Location != want[1] {
					t.Fatalf("primary location %q is not one of the lockfiles %v", got[0].Location, want)
				}
			})
		}
	}
}

// A package one lockfile pins keeps the single location it always had.
func TestRegistryKeepsOneLocationForASingleLockfile(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	files := map[string]string{}
	for name, content := range lockfilePins("npm", "svc-a") {
		files["svc-a/"+name] = content
	}
	writeTree(t, root, files)
	doc, err := reg.Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	got := componentsNamed(doc, "minimist")
	if len(got) != 1 || len(got[0].Locations) != 0 || got[0].Location != filepath.Join(root, "svc-a", "package-lock.json") {
		t.Fatalf("single lockfile component = %+v", got)
	}
}

// Two Gemfile.lock files pin racc 1.7.3 and only one records its SHA-256. The digest is kept whichever lock
// the walk reads first, and dropped when the locks record different digests.
func TestRegistryMergesGemChecksumsIndependentlyOfWalkOrder(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	lock := func(sum string) string {
		out := "GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.7.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  racc\n"
		if sum != "" {
			out += "\nCHECKSUMS\n  racc (1.7.3) sha256=" + sum + "\n"
		}
		return out + "\nBUNDLED WITH\n  2.5.0\n"
	}
	cases := []struct {
		name   string
		first  string
		second string
		want   []sbom.Checksum
	}{
		{"recorded lock walked second", "", a, []sbom.Checksum{{Algorithm: "SHA256", Value: a}}},
		{"recorded lock walked first", a, "", []sbom.Checksum{{Algorithm: "SHA256", Value: a}}},
		{"both record the same digest", a, a, []sbom.Checksum{{Algorithm: "SHA256", Value: a}}},
		{"locks disagree", a, b, nil},
		{"neither records one", "", "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, map[string]string{"a-svc/Gemfile.lock": lock(tc.first), "b-svc/Gemfile.lock": lock(tc.second)})
			doc, err := reg.Generate(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			got := componentsNamed(doc, "racc")
			if len(got) != 1 {
				t.Fatalf("racc components = %d, want 1", len(got))
			}
			if !reflect.DeepEqual(got[0].Checksums, tc.want) {
				t.Fatalf("checksums = %+v, want %+v", got[0].Checksums, tc.want)
			}
			if len(got[0].Locations) != 2 {
				t.Fatalf("locations = %v, want both lockfiles", got[0].Locations)
			}
		})
	}
}

func TestLockPinsMergeChecksums(t *testing.T) {
	sha := func(alg, v string) sbom.Checksum { return sbom.Checksum{Algorithm: alg, Value: v} }
	cases := []struct {
		name     string
		dst, src []sbom.Checksum
		want     []sbom.Checksum
	}{
		{"empty both", nil, nil, nil},
		{"only first", []sbom.Checksum{sha("SHA256", "a")}, nil, []sbom.Checksum{sha("SHA256", "a")}},
		{"only second", nil, []sbom.Checksum{sha("SHA256", "a")}, []sbom.Checksum{sha("SHA256", "a")}},
		{"same value", []sbom.Checksum{sha("SHA256", "a")}, []sbom.Checksum{sha("SHA256", "a")}, []sbom.Checksum{sha("SHA256", "a")}},
		{"conflict dropped", []sbom.Checksum{sha("SHA256", "a")}, []sbom.Checksum{sha("SHA256", "b")}, nil},
		{"different algorithms joined", []sbom.Checksum{sha("SHA512", "x")}, []sbom.Checksum{sha("SHA256", "a")}, []sbom.Checksum{sha("SHA256", "a"), sha("SHA512", "x")}},
		{"conflict keeps the agreed algorithm", []sbom.Checksum{sha("SHA256", "a"), sha("SHA512", "x")}, []sbom.Checksum{sha("SHA256", "b"), sha("SHA512", "x")}, []sbom.Checksum{sha("SHA512", "x")}},
	}
	merge := func(first, second []sbom.Checksum) []sbom.Checksum {
		c := sbom.Component{Checksums: first}
		pins := lockPins{checksums: map[string]sbom.Checksum{}}
		pins.add(c)
		pins.add(sbom.Component{Checksums: second})
		pins.apply(&c)
		return c.Checksums
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := merge(tc.dst, tc.src); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("checksums = %+v, want %+v", got, tc.want)
			}
			if got := merge(tc.src, tc.dst); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("checksums reversed = %+v, want %+v", got, tc.want)
			}
		})
	}
}
