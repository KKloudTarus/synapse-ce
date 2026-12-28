package ownsbom

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
)

// renamedMixLock has the shape Hex writes for packages whose OTP application has another name: the key is the
// application, and the atom after :hex and the `hex:` option of a dependency are the package. `uuid` is also
// the name of an unrelated package on Hex. parent reaches both renamed packages, one of them optionally, and
// each renamed package has an edge of its own.
const renamedMixLock = `%{
  "ldclient": {:hex, :launchdarkly_server_sdk, "3.13.1", "aa", [:rebar3], [{:jsx, "3.1.0", [hex: :jsx, repo: "hexpm", optional: false]}, {:uuid, ">= 2.0.7", [hex: :uuid_erl, repo: "hexpm", optional: false]}], "hexpm", "bb"},
  "jsx": {:hex, :jsx, "3.1.0", "aa", [:rebar3], [], "hexpm", "bb"},
  "parent": {:hex, :parent, "1.0.0", "aa", [:mix], [{:ldclient, "~> 3.0", [hex: :launchdarkly_server_sdk, repo: "hexpm", optional: false]}, {:uuid, "~> 2.0", [hex: :uuid_erl, repo: "hexpm", optional: true]}], "hexpm", "bb"},
  "quickrand": {:hex, :quickrand, "2.0.7", "aa", [:rebar3], [], "hexpm", "bb"},
  "uuid": {:hex, :uuid_erl, "2.0.7", "aa", [:rebar3], [{:quickrand, ">= 2.0.7", [hex: :quickrand, repo: "hexpm", optional: false]}], "hexpm", "bb"},
}
`

func parseMixLock(t *testing.T, lock string) ([]sbom.Component, []sbom.Dependency) {
	t.Helper()
	comps, deps, err := Elixir{}.Parse(context.Background(), ParseInput{Path: "mix.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return comps, deps
}

// mixEdges lists every edge as "ref -> target [range]", with " optional" after an optional one, in sorted order.
// It is a list and not a set, so an edge that is emitted twice shows up twice.
func mixEdges(deps []sbom.Dependency) []string {
	edges := []string{}
	for _, d := range deps {
		for _, on := range d.DependsOn {
			edge := fmt.Sprintf("%s -> %s [%s]", d.Ref, on, d.RequestedRanges[on])
			if d.Optional {
				edge += " optional"
			}
			edges = append(edges, edge)
		}
	}
	sort.Strings(edges)
	return edges
}

func TestElixirNamesAComponentAfterItsHexPackage(t *testing.T) {
	comps, deps := parseMixLock(t, renamedMixLock)
	got := map[string]string{}
	for _, c := range comps {
		got[c.PURL] = c.Name
		if id := sbom.IdentityFromComponent(c); id.Ecosystem != "Hex" || id.Package != c.Name {
			t.Errorf("%s is matched against advisories for %s %q, want Hex %q", c.PURL, id.Ecosystem, id.Package, c.Name)
		}
	}
	want := map[string]string{
		"pkg:hex/launchdarkly_server_sdk@3.13.1": "launchdarkly_server_sdk",
		"pkg:hex/uuid_erl@2.0.7":                 "uuid_erl",
		"pkg:hex/jsx@3.1.0":                      "jsx",
		"pkg:hex/parent@1.0.0":                   "parent",
		"pkg:hex/quickrand@2.0.7":                "quickrand",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("components = %v, want %v", got, want)
	}
	wantEdges := []string{
		"pkg:hex/launchdarkly_server_sdk@3.13.1 -> pkg:hex/jsx@3.1.0 [3.1.0]",
		"pkg:hex/launchdarkly_server_sdk@3.13.1 -> pkg:hex/uuid_erl@2.0.7 [>= 2.0.7]",
		"pkg:hex/parent@1.0.0 -> pkg:hex/launchdarkly_server_sdk@3.13.1 [~> 3.0]",
		"pkg:hex/parent@1.0.0 -> pkg:hex/uuid_erl@2.0.7 [~> 2.0] optional",
		"pkg:hex/uuid_erl@2.0.7 -> pkg:hex/quickrand@2.0.7 [>= 2.0.7]",
	}
	if edges := mixEdges(deps); !reflect.DeepEqual(edges, wantEdges) {
		t.Errorf("edges = %v, want %v", edges, wantEdges)
	}
}

// TestElixirRenamedPackageGetsItsOwnAdvisories scans the inventory against one advisory for the locked package
// and one for the unrelated package that has the application's name. Both ranges cover 2.0.7.
func TestElixirRenamedPackageGetsItsOwnAdvisories(t *testing.T) {
	store := memory.NewAdvisoryStore()
	for id, pkg := range map[string]string{"TEST-LOCKED": "uuid_erl", "TEST-UNRELATED": "uuid"} {
		if err := store.Upsert(context.Background(), advisory.Advisory{ID: id, Affected: []advisory.AffectedPackage{{
			Ecosystem: "Hex", Package: pkg,
			Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "3.0.0"}}}},
		}}}); err != nil {
			t.Fatal(err)
		}
	}
	comps, _ := parseMixLock(t, renamedMixLock)
	findings, err := ownadvisory.New(store).Scan(context.Background(), &sbom.SBOM{Components: comps})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].AdvisoryID != "TEST-LOCKED" {
		t.Errorf("findings = %+v, want only TEST-LOCKED", findings)
	}
}

// TestElixirApplicationNameDoesNotChangeTheResult parses the same packages with every key rewritten to the
// package name. The application name is not part of the inventory, so the result is the same.
func TestElixirApplicationNameDoesNotChangeTheResult(t *testing.T) {
	plain := strings.NewReplacer(
		`"ldclient": {:hex,`, `"launchdarkly_server_sdk": {:hex,`,
		`"uuid": {:hex,`, `"uuid_erl": {:hex,`,
	).Replace(renamedMixLock)
	if plain == renamedMixLock {
		t.Fatal("the rewrite changed nothing")
	}
	comps, deps := parseMixLock(t, renamedMixLock)
	plainComps, plainDeps := parseMixLock(t, plain)
	if !reflect.DeepEqual(comps, plainComps) || !reflect.DeepEqual(deps, plainDeps) {
		t.Errorf("components %v and edges %v differ from %v and %v", comps, deps, plainComps, plainDeps)
	}
}

// TestElixirEdgesFollowThePackageNotTheApplication covers a package name that is also the application of
// another package. An edge has to go to the package the `hex:` option names, and nowhere when the lock does not
// have that package.
func TestElixirEdgesFollowThePackageNotTheApplication(t *testing.T) {
	for name, tc := range map[string]struct {
		lock string
		want []string
	}{
		"two packages with each other's application name": {
			`%{
  "one": {:hex, :two, "2.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "two": {:hex, :one, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:two, "~> 1.0", [hex: :one, repo: "hexpm", optional: false]}], "hexpm", "bb"},
}`,
			[]string{"pkg:hex/top@9.0.0 -> pkg:hex/one@1.0.0 [~> 1.0]"},
		},
		"a package that only shares the application name": {
			`%{
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:uuid, "~> 1.1", [hex: :uuid, repo: "hexpm", optional: false]}], "hexpm", "bb"},
  "uuid": {:hex, :uuid_erl, "2.0.7", "aa", [:rebar3], [], "hexpm", "bb"},
}`,
			[]string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, deps := parseMixLock(t, tc.lock); !reflect.DeepEqual(mixEdges(deps), tc.want) {
				t.Errorf("edges = %v, want %v", mixEdges(deps), tc.want)
			}
		})
	}
}

// TestElixirOnePackageAtTwoVersions locks the package `shared` twice, under two applications. Both versions stay
// in the inventory with the edges they declare. The dependency of `top` goes to the version that its application
// and repository name, with its range and optional flag, and to neither when they do not settle it.
func TestElixirOnePackageAtTwoVersions(t *testing.T) {
	const (
		public   = `, "hexpm", "bb"}`
		acme     = `, "hexpm:acme", "bb"}`
		noRepo   = `}` // an entry written before Hex recorded the repository
		toFirst  = "pkg:hex/top@9.0.0 -> pkg:hex/shared@1.0.0 [~> 1.0]"
		toSecond = "pkg:hex/top@9.0.0 -> pkg:hex/shared@2.0.0 [~> 1.0]"
	)
	for name, tc := range map[string]struct {
		firstRepo, secondRepo string
		dep                   string
		want                  string // the edge of top, "" for none
	}{
		"application and repository name the first":   {public, acme, `{:first, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}`, toFirst},
		"application and repository name the second":  {public, acme, `{:second, "~> 1.0", [hex: :shared, repo: "hexpm:acme", optional: false]}`, toSecond},
		"the optional flag is kept":                   {public, acme, `{:second, "~> 1.0", [hex: :shared, repo: "hexpm:acme", optional: true]}`, toSecond + " optional"},
		"one repository, the application decides":     {public, public, `{:second, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}`, toSecond},
		"unknown application, the repository decides": {public, acme, `{:other, "~> 1.0", [hex: :shared, repo: "hexpm:acme", optional: false]}`, toSecond},
		// A matching application cannot substitute a package from a different repository.
		"explicit unknown repository":             {public, acme, `{:first, "~> 1.0", [hex: :shared, repo: "hexpm:other", optional: false]}`, ""},
		"a dependency without repo means hexpm":   {acme, public, `{:other, "~> 1.0", [hex: :shared, optional: false]}`, toSecond},
		"an entry without repository means hexpm": {acme, noRepo, `{:other, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}`, toSecond},
		"application and repository disagree":     {public, acme, `{:first, "~> 1.0", [hex: :shared, repo: "hexpm:acme", optional: false]}`, ""},
		"one repository, unknown application":     {public, public, `{:other, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}`, ""},
		"application and repository both unknown": {public, acme, `{:other, "~> 1.0", [hex: :shared, repo: "hexpm:other", optional: false]}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			comps, deps := parseMixLock(t, `%{
  "first": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf, repo: "hexpm", optional: false]}]`+tc.firstRepo+`,
  "leaf": {:hex, :leaf, "1.2.0", "aa", [:mix], [], "hexpm", "bb"},
  "second": {:hex, :shared, "2.0.0", "aa", [:mix], [{:leaf, "~> 1.1", [hex: :leaf, repo: "hexpm", optional: false]}]`+tc.secondRepo+`,
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [`+tc.dep+`], "hexpm", "bb"},
}`)
			var purls []string
			for _, c := range comps {
				purls = append(purls, c.PURL)
			}
			if want := []string{"pkg:hex/leaf@1.2.0", "pkg:hex/shared@1.0.0", "pkg:hex/shared@2.0.0", "pkg:hex/top@9.0.0"}; !reflect.DeepEqual(purls, want) {
				t.Errorf("components = %v, want %v", purls, want)
			}
			want := []string{
				"pkg:hex/shared@1.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.0]",
				"pkg:hex/shared@2.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.1]",
			}
			if tc.want != "" {
				want = append(want, tc.want)
			}
			if edges := mixEdges(deps); !reflect.DeepEqual(edges, want) {
				t.Errorf("edges = %q, want %q", edges, want)
			}
		})
	}
}

// TestElixirPackageNamesSkipThePreviousCacheEntry pins the producer bump that goes with the names. An SBOM
// cached under the previous identity for this tree names the application.
func TestElixirPackageNamesSkipThePreviousCacheEntry(t *testing.T) {
	const previousProducer = "ownsbom/0.41.0"
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "mix.lock"), renamedMixLock)
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if producer := identityProducer(id); producer == previousProducer || producer != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable, and not %q", id, cacheable, ownsbomVersion, previousProducer)
	}
}

func TestElixirSinglePackageRepoMismatch(t *testing.T) {
	const lock = `%{
  "only": {:hex, :only, "3.0.0", "aa", [:mix], [], "hexpm:acme", "bb"},
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:only, ">= 0", [hex: :only, repo: "hexpm:other"]}], "hexpm", "bb"},
  "implicit": {:hex, :implicit, "1.0.0", "aa", [:mix], [{:only, ">= 0", [hex: :only]}], "hexpm", "bb"},
}`
	_, deps := parseMixLock(t, lock)
	if len(deps) != 0 {
		t.Errorf("wrong repository: %v", deps)
	}
}

func TestElixirAliasesEmitOneDependency(t *testing.T) {
	const lock = `%{
  "first": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf]}], "hexpm", "bb"},
  "second": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf]}], "hexpm", "bb"},
  "leaf": {:hex, :leaf, "1.2.0", "aa", [:mix], [], "hexpm", "bb"},
}`
	comps, deps := parseMixLock(t, lock)
	if len(comps) != 2 || len(deps) != 1 || len(deps[0].DependsOn) != 1 ||
		!reflect.DeepEqual(mixEdges(deps), []string{"pkg:hex/shared@1.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.0]"}) {
		t.Fatalf("got components %v and dependencies %v", comps, deps)
	}
}

func TestElixirAliasEdgeOrder(t *testing.T) {
	const row = "  \"%s\": {:hex, :shared, \"1.0.0\", \"aa\", [:mix], [{:leaf, \"%s\", [hex: :leaf, optional: %t]}], \"hexpm\", \"bb\"},\n"
	const leaf = "  \"leaf\": {:hex, :leaf, \"1.2.0\", \"aa\", [:mix], [], \"hexpm\", \"bb\"},\n"
	for _, tc := range []struct {
		name, first, second, want     string
		firstOptional, secondOptional bool
	}{
		{"required wins", ">= 0", "~> 1.0", "~> 1.0", true, false},
		{"required with no range", ">= 0", "", "", true, false},
		{"both required", "~> 1.0", ">= 1.0", ">= 1.0", false, false},
		{"both optional", "", "~> 1.0", "~> 1.0", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fmt.Sprintf(row, "first", tc.first, tc.firstOptional)
			b := fmt.Sprintf(row, "second", tc.second, tc.secondOptional)
			for _, rows := range []string{a + b, b + a} {
				_, deps := parseMixLock(t, "%{\n"+rows+leaf+"}\n")
				const target = "pkg:hex/leaf@1.2.0"
				if len(deps) != 1 || deps[0].Ref != "pkg:hex/shared@1.0.0" || len(deps[0].DependsOn) != 1 || deps[0].DependsOn[0] != target ||
					deps[0].Optional != (tc.firstOptional && tc.secondOptional) || deps[0].RequestedRanges[target] != tc.want {
					t.Errorf("got %+v for %s", deps, rows)
				}
			}
		})
	}
}
