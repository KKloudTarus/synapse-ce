package ownsbom

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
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

// mixEdges lists every edge as "ref -> target [range]", with " optional" after an optional one.
func mixEdges(deps []sbom.Dependency) map[string]bool {
	edges := map[string]bool{}
	for _, d := range deps {
		for _, on := range d.DependsOn {
			edge := fmt.Sprintf("%s -> %s [%s]", d.Ref, on, d.RequestedRanges[on])
			if d.Optional {
				edge += " optional"
			}
			edges[edge] = true
		}
	}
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
	wantEdges := map[string]bool{
		"pkg:hex/launchdarkly_server_sdk@3.13.1 -> pkg:hex/jsx@3.1.0 [3.1.0]":         true,
		"pkg:hex/launchdarkly_server_sdk@3.13.1 -> pkg:hex/uuid_erl@2.0.7 [>= 2.0.7]": true,
		"pkg:hex/parent@1.0.0 -> pkg:hex/launchdarkly_server_sdk@3.13.1 [~> 3.0]":     true,
		"pkg:hex/parent@1.0.0 -> pkg:hex/uuid_erl@2.0.7 [~> 2.0] optional":            true,
		"pkg:hex/uuid_erl@2.0.7 -> pkg:hex/quickrand@2.0.7 [>= 2.0.7]":                true,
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
		want map[string]bool
	}{
		"two packages with each other's application name": {
			`%{
  "one": {:hex, :two, "2.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "two": {:hex, :one, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:two, "~> 1.0", [hex: :one, repo: "hexpm", optional: false]}], "hexpm", "bb"},
}`,
			map[string]bool{"pkg:hex/top@9.0.0 -> pkg:hex/one@1.0.0 [~> 1.0]": true},
		},
		"a package that only shares the application name": {
			`%{
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:uuid, "~> 1.1", [hex: :uuid, repo: "hexpm", optional: false]}], "hexpm", "bb"},
  "uuid": {:hex, :uuid_erl, "2.0.7", "aa", [:rebar3], [], "hexpm", "bb"},
}`,
			map[string]bool{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, deps := parseMixLock(t, tc.lock); !reflect.DeepEqual(mixEdges(deps), tc.want) {
				t.Errorf("edges = %v, want %v", mixEdges(deps), tc.want)
			}
		})
	}
}

// The dependency's application and repository identify one of two versions of the same package.
func TestElixirOnePackageAtTwoVersions(t *testing.T) {
	const lock = `%{
  "first": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf, repo: "hexpm", optional: false]}], "hexpm", "bb"},
  "leaf": {:hex, :leaf, "1.2.0", "aa", [:mix], [], "hexpm", "bb"},
  "second": {:hex, :shared, "2.0.0", "aa", [:mix], [{:leaf, "~> 1.1", [hex: :leaf, repo: "hexpm", optional: false]}], "hexpm:acme", "bb"},
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:first, "~> 1.0", [hex: :shared, repo: "hexpm", optional: false]}], "hexpm", "bb"},
}`
	comps, deps := parseMixLock(t, lock)
	var purls []string
	for _, c := range comps {
		purls = append(purls, c.PURL)
	}
	if want := []string{"pkg:hex/leaf@1.2.0", "pkg:hex/shared@1.0.0", "pkg:hex/shared@2.0.0", "pkg:hex/top@9.0.0"}; !reflect.DeepEqual(purls, want) {
		t.Errorf("components = %v, want %v", purls, want)
	}
	want := map[string]bool{
		"pkg:hex/top@9.0.0 -> pkg:hex/shared@1.0.0 [~> 1.0]":  true,
		"pkg:hex/shared@1.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.0]": true,
		"pkg:hex/shared@2.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.1]": true,
	}
	if edges := mixEdges(deps); !reflect.DeepEqual(edges, want) {
		t.Errorf("edges = %v, want %v", edges, want)
	}
}

func TestElixirTargetSelection(t *testing.T) {
	const lock = `%{
  "first": {:hex, :shared, "1.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "second": {:hex, :shared, "2.0.0", "aa", [:mix], [], "hexpm:acme", "bb"},
  "only": {:hex, :only, "3.0.0", "aa", [:mix], [], "hexpm", "bb"},
  "top": {:hex, :top, "9.0.0", "aa", [:mix], [{:second, ">= 0", [hex: :shared, optional: true]}, {:only, ">= 0", [hex: :only, repo: "hexpm:other"]}], "hexpm", "bb"},
  "alias": {:hex, :alias, "1.0.0", "aa", [:mix], [{:other, "~> 2.0", [hex: :shared, repo: "hexpm:acme"]}], "hexpm", "bb"},
  "ambiguous": {:hex, :ambiguous, "1.0.0", "aa", [:mix], [{:other, ">= 0", [hex: :shared]}], "hexpm", "bb"},
  "conflict": {:hex, :conflict, "1.0.0", "aa", [:mix], [{:first, ">= 0", [hex: :shared, repo: "hexpm:acme"]}], "hexpm", "bb"},
}`
	_, deps := parseMixLock(t, lock)
	want := map[string]bool{
		"pkg:hex/top@9.0.0 -> pkg:hex/shared@2.0.0 [>= 0] optional": true,
		"pkg:hex/alias@1.0.0 -> pkg:hex/shared@2.0.0 [~> 2.0]":      true,
	}
	if got := mixEdges(deps); !reflect.DeepEqual(got, want) {
		t.Errorf("edges = %v, want %v", got, want)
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

func TestElixirAliasesEmitOneDependency(t *testing.T) {
	const lock = `%{
  "first": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf]}], "hexpm", "bb"},
  "second": {:hex, :shared, "1.0.0", "aa", [:mix], [{:leaf, "~> 1.0", [hex: :leaf]}], "hexpm", "bb"},
  "leaf": {:hex, :leaf, "1.2.0", "aa", [:mix], [], "hexpm", "bb"},
}`
	comps, deps := parseMixLock(t, lock)
	if len(comps) != 2 || len(deps) != 1 || len(deps[0].DependsOn) != 1 ||
		!mixEdges(deps)["pkg:hex/shared@1.0.0 -> pkg:hex/leaf@1.2.0 [~> 1.0]"] {
		t.Fatalf("got components %v and dependencies %v", comps, deps)
	}
}
