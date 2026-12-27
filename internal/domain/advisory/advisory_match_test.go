package advisory

import "testing"

func TestAdvisoryMatch(t *testing.T) {
	adv := Advisory{
		ID:      "GHSA-xxxx",
		Aliases: []string{"CVE-2024-1"},
		Affected: []AffectedPackage{
			{
				Ecosystem: "Go", Package: "github.com/foo/bar",
				Ranges:       semverRange(Event{Introduced: "0"}, Event{Fixed: "1.2.0"}),
				FixedVersion: "1.2.0",
			},
		},
	}
	// affected within the range -> matched, with the block's fixed version
	if ok, fixed := adv.Match("Go", "github.com/foo/bar", "1.1.0", ""); !ok || fixed != "1.2.0" {
		t.Errorf("want matched with fixed 1.2.0, got ok=%v fixed=%q", ok, fixed)
	}
	// at the fixed version -> not affected
	if ok, _ := adv.Match("Go", "github.com/foo/bar", "1.2.0", ""); ok {
		t.Error("1.2.0 (== fixed) must not match")
	}
	// right package, WRONG ecosystem -> no match (no cross-ecosystem false hit)
	if ok, _ := adv.Match("npm", "github.com/foo/bar", "1.1.0", ""); ok {
		t.Error("a different ecosystem must not match")
	}
	// wrong package -> no match
	if ok, _ := adv.Match("Go", "github.com/other/pkg", "1.1.0", ""); ok {
		t.Error("a different package must not match")
	}
}

// TestCentOS7RHELApproximationMatch proves the #1037 CentOS-Linux-7-to-RHEL-7 approximation end to end at the
// domain layer: a CentOS 7 base package is keyed to the "Red Hat:7" ecosystem (see sbom.DistroEcosystem), so a
// RHEL 7 advisory range matches it exactly like a native RHEL 7 package, and the native rpmvercmp ordering of
// CentOS's ".el7.centos" dist tag against RHEL's ".el7_N" erratum drives the affected/fixed decision.
func TestCentOS7RHELApproximationMatch(t *testing.T) {
	adv := Advisory{
		ID: "CVE-2022-0778",
		Affected: []AffectedPackage{{
			Ecosystem:    "Red Hat:7",
			Package:      "openssl",
			Ranges:       []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.0.2k-19.el7_9"}}}},
			FixedVersion: "1.0.2k-19.el7_9",
		}},
	}
	// A CentOS 7 base package below the RHEL erratum fix (.el7.centos is older than .el7_9) is affected.
	if ok, fixed := adv.Match("Red Hat:7", "openssl", "1.0.2k-16.el7.centos", ""); !ok || fixed != "1.0.2k-19.el7_9" {
		t.Errorf("below-fix CentOS 7 package must match with fixed 1.0.2k-19.el7_9; got ok=%v fixed=%q", ok, fixed)
	}
	// A CentOS 7 rebuild of the erratum (extra .centos segment, so NEWER than the RHEL fix) is not affected.
	if ok, _ := adv.Match("Red Hat:7", "openssl", "1.0.2k-19.el7_9.centos", ""); ok {
		t.Error("a CentOS 7 rebuild at/after the RHEL erratum fix must not match")
	}
	// A package absent from the RHEL advisory (an EPEL-only name) produces no match, so EPEL packages on a
	// CentOS 7 host are not falsely flagged (RHEL and EPEL keep disjoint namespaces).
	if ok, _ := adv.Match("Red Hat:7", "htop", "3.0.5-1.el7", ""); ok {
		t.Error("an EPEL-only package name absent from the RHEL advisory must not match")
	}
}

// TestMatchDetailsSymbolsAreVersionScoped guards the P0 soundness fix: OSV allows the same package in several
// affected[] blocks with different version ranges, each carrying its own symbols. MatchDetails must attach a
// finding ONLY the symbols of the block(s) that actually match the version, so a version-1.x finding never
// inherits a version-2.x symbol (which would seed a false "reachable vulnerable symbol"). AffectedSymbolsFor
// stays version-agnostic by contract, and this test pins the difference.
func TestMatchDetailsSymbolsAreVersionScoped(t *testing.T) {
	adv := Advisory{
		ID: "GO-multi",
		Affected: []AffectedPackage{
			{
				Ecosystem: "Go", Package: "example.com/mod",
				Ranges:          semverRange(Event{Introduced: "0"}, Event{Fixed: "1.2.0"}),
				FixedVersion:    "1.2.0",
				AffectedSymbols: []string{"example.com/mod.OldVuln"},
			},
			{
				Ecosystem: "Go", Package: "example.com/mod",
				Ranges:          semverRange(Event{Introduced: "2.0.0"}, Event{Fixed: "2.3.0"}),
				FixedVersion:    "2.3.0",
				AffectedSymbols: []string{"example.com/mod.NewVuln"},
			},
		},
	}

	// A 1.x component matches only block 1, so it must carry ONLY that block's symbol.
	matched, fixed, syms := adv.MatchDetails("Go", "example.com/mod", "1.1.0", "")
	if !matched || fixed != "1.2.0" {
		t.Fatalf("1.1.0: want matched fixed=1.2.0, got matched=%v fixed=%q", matched, fixed)
	}
	if len(syms) != 1 || syms[0] != "example.com/mod.OldVuln" {
		t.Errorf("1.1.0 symbols = %v; want only [example.com/mod.OldVuln] (NOT the 2.x symbol)", syms)
	}

	// A 2.x component matches only block 2.
	matched, fixed, syms = adv.MatchDetails("Go", "example.com/mod", "2.1.0", "")
	if !matched || fixed != "2.3.0" {
		t.Fatalf("2.1.0: want matched fixed=2.3.0, got matched=%v fixed=%q", matched, fixed)
	}
	if len(syms) != 1 || syms[0] != "example.com/mod.NewVuln" {
		t.Errorf("2.1.0 symbols = %v; want only [example.com/mod.NewVuln]", syms)
	}

	// A version in neither range does not match and yields no symbols.
	if matched, _, syms := adv.MatchDetails("Go", "example.com/mod", "1.5.0", ""); matched || len(syms) != 0 {
		t.Errorf("1.5.0 (gap between ranges): want no match/no symbols, got matched=%v syms=%v", matched, syms)
	}

	// AffectedSymbolsFor is version-agnostic by contract: it returns BOTH symbols. This is the exact behavior
	// MatchDetails must NOT be replaced by on the finding path.
	if all := adv.AffectedSymbolsFor("Go", "example.com/mod"); len(all) != 2 {
		t.Errorf("AffectedSymbolsFor should return both version-agnostic symbols, got %v", all)
	}
}

// TestAffectedRespectsLimit: an OSV "limit" event caps a range (exclusive upper bound), so a version at or
// beyond the limit is NOT affected even when no "fixed" closes the range.
func TestAffectedRespectsLimit(t *testing.T) {
	ranges := []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Limit: "2.0.0"}}}}
	if !Affected("Go", "1.5.0", ranges, nil) {
		t.Error("1.5.0 is below the limit 2.0.0, must be affected")
	}
	if Affected("Go", "2.0.0", ranges, nil) {
		t.Error("2.0.0 (== limit) must NOT be affected (limit is exclusive)")
	}
	if Affected("Go", "2.1.0", ranges, nil) {
		t.Error("2.1.0 (beyond the limit) must NOT be affected")
	}
}

func TestMatchDetailsJoinedFix(t *testing.T) {
	const eco, pkg = "Red Hat:9.4", "kernel"
	const installed, lower, upper = "5.14.0-399.el9_4", "5.14.0-400.el9_4", "5.14.0-427.el9_4"
	document := func(id, fix string) Advisory {
		return Advisory{ID: "CVE-2099-0001", Document: id, Affected: []AffectedPackage{{
			Ecosystem: eco, Package: pkg, FixedVersion: fix,
			Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: fix}}}},
		}}}
	}
	one, two := document("D-1", lower), document("D-2", upper)
	for _, parts := range [][]Advisory{{one, two}, {two, one}} {
		joined := JoinAll(parts)
		if len(joined.Affected) != 2 {
			t.Fatalf("lost affected blocks: %+v", joined.Affected)
		}
		for _, v := range []string{installed, lower} {
			if ok, fix, _ := joined.MatchDetails(eco, pkg, v, "x86_64"); !ok || fix != upper {
				t.Errorf("at %s got matched=%v fix=%q, want %s", v, ok, fix, upper)
			}
		}
		if ok, _ := joined.Match(eco, pkg, upper, "x86_64"); ok {
			t.Error("upper fix still matched")
		}
		// An explicit listing can rule out a fix even if it does not match the installed version.
		joined.Affected = append(joined.Affected, AffectedPackage{Ecosystem: eco, Package: pkg, Versions: []string{upper}, Architectures: []string{"aarch64"}})
		for arch, want := range map[string]string{"x86_64": upper, "aarch64": ""} {
			if ok, fix := joined.Match(eco, pkg, installed, arch); !ok || fix != want {
				t.Errorf("%s got matched=%v fix=%q, want %q", arch, ok, fix, want)
			}
		}
	}
}

func TestMatchDetailsWithholdsFixForUnreadableBound(t *testing.T) {
	a := Advisory{Affected: []AffectedPackage{
		{Ecosystem: "npm", Package: "example", FixedVersion: "2.0.0", AffectedSymbols: []string{"parse"},
			Ranges: semverRange(Event{Introduced: "0"}, Event{Fixed: "2.0.0"})},
		{Ecosystem: "npm", Package: "example", Architectures: []string{"aarch64"},
			Ranges: semverRange(Event{Introduced: "bogus"}, Event{Fixed: "3.0.0"})},
	}}
	for arch, want := range map[string]string{"aarch64": "", "x86_64": "2.0.0"} {
		ok, fix, symbols := a.MatchDetails("npm", "example", "1.0.0", arch)
		if !ok || fix != want || len(symbols) != 1 || symbols[0] != "parse" {
			t.Errorf("%s: matched=%v fix=%q symbols=%v, want matched with fix=%q and symbol parse", arch, ok, fix, symbols, want)
		}
	}
}

// An OSV entry often names the same releases by commit too. That does not hide the fixed version.
func TestMatchDetailsFixBesideCommits(t *testing.T) {
	commits := Range{Type: "GIT", Events: []Event{{Introduced: "0"}, {Fixed: "3ab5b1a3ad0c5d0d4c3a4e3c5b7d9e0f12345678"}}}
	versions := Range{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "2.0.0"}}}
	block := AffectedPackage{Ecosystem: "PyPI", Package: "example", FixedVersion: "2.0.0", Ranges: []Range{commits, versions}}
	other := AffectedPackage{Ecosystem: "PyPI", Package: "example", Ranges: []Range{commits}}
	for want, a := range map[string]Advisory{"2.0.0": {Affected: []AffectedPackage{block}}, "": {Affected: []AffectedPackage{block, other}}} {
		if ok, fix := a.Match("PyPI", "example", "1.0.0", ""); !ok || fix != want {
			t.Errorf("%d blocks: matched=%v fix=%q, want %q", len(a.Affected), ok, fix, want)
		}
	}
}
