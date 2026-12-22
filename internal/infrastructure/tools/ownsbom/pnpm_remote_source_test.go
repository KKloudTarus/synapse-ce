package ownsbom

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const (
	pnpmRemoteCommit      = "1d7e288222b53a0cab90a331f1865220ec29560c" // opens with a digit, like a version
	pnpmRemoteAlphaCommit = "ee3994657fa7a427238e6ba92a84d0b529bbcde0"
	pnpmRemoteTarball     = "https://lock-user:lock-secret@files.example.com/arch-kit-1.2.3.tgz?ticket=lock-query"
	pnpmRemoteCodeload    = "https://codeload.github.com/example/arch-kit/tar.gz/" + pnpmRemoteCommit
)

func pnpmRemoteNote(name string) string {
	return "pnpm-lock.yaml requires " + name + " from a remote tarball or git source, which the inventory does not list"
}

// pnpmRemoteV9 is a v9 lock whose project declares left-kit and one selection in the given group.
func pnpmRemoteV9(group, name, version, key string) string {
	header := "    " + group + ":\n"
	if group == "dependencies" {
		header = "" // left-kit already opened the group
	}
	return `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-kit: {specifier: 1.0.0, version: 1.0.0}
` + header + `      '` + name + `': {specifier: x, version: '` + version + `'}
packages:
  '` + strings.SplitN(key, "(", 2)[0] + `': {version: 1.2.3}
  left-kit@1.0.0: {}
snapshots:
  '` + key + `': {}
  left-kit@1.0.0: {}
`
}

func pnpmRemoteV6(version string) string {
	return `lockfileVersion: '6.0'
dependencies:
  arch-kit: {specifier: x, version: '` + version + `'}
  left-kit: {specifier: 1.0.0, version: 1.0.0}
packages:
  /left-kit@1.0.0: {}
  '` + version + `': {name: arch-kit, version: 1.2.3}
`
}

func pnpmRemoteV5(version string) string {
	return `lockfileVersion: 5.4
specifiers: {arch-kit: x, left-kit: 1.0.0}
dependencies:
  arch-kit: '` + version + `'
  left-kit: 1.0.0
packages:
  /left-kit/1.0.0: {}
  '` + version + `': {name: arch-kit, version: 1.2.3}
`
}

func generatePnpmLock(t *testing.T, lock string) *sbom.SBOM {
	t.Helper()
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "pnpm-lock.yaml"), lock)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"app","version":"1.0.0"}`)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// assertPnpmRemote checks the disclosed names, the structured flag and the listed packages, and that no
// part of a locator reaches the document or its warnings.
func assertPnpmRemote(t *testing.T, doc *sbom.SBOM, disclosed, components []string) {
	t.Helper()
	var got, want []string
	for _, warning := range doc.Warnings {
		if strings.HasPrefix(warning, "pnpm-lock.yaml requires ") {
			got = append(got, warning)
		}
	}
	for _, name := range disclosed {
		want = append(want, pnpmRemoteNote(name))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("disclosures = %q, want %q", got, want)
	}
	if doc.UnresolvedRequiredSelection != (len(disclosed) > 0) {
		t.Errorf("UnresolvedRequiredSelection = %v with %d disclosures", doc.UnresolvedRequiredSelection, len(disclosed))
	}
	var listed []string
	for _, c := range doc.Components {
		listed = append(listed, c.Name+"@"+c.Version)
	}
	slices.Sort(listed)
	if !slices.Equal(listed, components) {
		t.Errorf("components = %q, want %q", listed, components)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out) + strings.Join(doc.Warnings, "\n")
	for _, secret := range []string{"://", "lock-user", "lock-secret", "lock-query", "example.com", "github.com", "10.0.0.5", pnpmRemoteCommit, pnpmRemoteAlphaCommit} {
		if strings.Contains(text, secret) {
			t.Errorf("the document or its warnings contain %q", secret)
		}
	}
}

func TestPnpmRemoteSourceKeyShapes(t *testing.T) {
	v9 := func(name, version, key string) string { return pnpmRemoteV9("dependencies", name, version, key) }
	for _, tc := range []struct{ name, lock, disclosed string }{
		{"v9 tarball", v9("arch-kit", pnpmRemoteTarball, "arch-kit@"+pnpmRemoteTarball), "arch-kit"},
		{"v9 hosted git", v9("arch-kit", pnpmRemoteCodeload, "arch-kit@"+pnpmRemoteCodeload), "arch-kit"},
		{"v9 git over ssh", v9("arch-kit", "git+ssh://git@github.com/example/arch-kit.git#"+pnpmRemoteCommit, "arch-kit@git+ssh://git@github.com/example/arch-kit.git#"+pnpmRemoteCommit), "arch-kit"},
		{"v9 shorthand", v9("arch-kit", "github:example/arch-kit#v1.2.3", "arch-kit@github:example/arch-kit#v1.2.3"), "arch-kit"},
		{"v9 scoped", v9("@example/arch-kit", pnpmRemoteTarball, "@example/arch-kit@"+pnpmRemoteTarball), "@example/arch-kit"},
		{"v9 alias", v9("kit-alias", "arch-kit@"+pnpmRemoteCodeload, "arch-kit@"+pnpmRemoteCodeload), "kit-alias"},
		{"v9 peer suffix", v9("arch-kit", pnpmRemoteCodeload+"(left-kit@1.0.0)", "arch-kit@"+pnpmRemoteCodeload+"(left-kit@1.0.0)"), "arch-kit"},
		{"v9 userinfo before a numeric host", v9("arch-kit", "https://lock-user:lock-secret@10.0.0.5/a.tgz", "arch-kit@https://lock-user:lock-secret@10.0.0.5/a.tgz"), "arch-kit"},
		{"v9 version at the end of the URL", v9("arch-kit", "https://files.example.com/arch-kit@1.2.3", "arch-kit@https://files.example.com/arch-kit@1.2.3"), "arch-kit"},
		{"v9 development", pnpmRemoteV9("devDependencies", "arch-kit", pnpmRemoteTarball, "arch-kit@"+pnpmRemoteTarball), "arch-kit"},
		{"v9 name that is a URL", v9(pnpmRemoteTarball, pnpmRemoteTarball, "arch-kit@"+pnpmRemoteTarball), "a package"},
		{"v6 tarball", pnpmRemoteV6("@files.example.com/arch-kit-1.2.3.tgz"), "arch-kit"},
		{"v6 tarball with a version tail", pnpmRemoteV6("@files.example.com/arch-kit@1.2.3"), "arch-kit"},
		{"v6 tarball with userinfo and port", pnpmRemoteV6("@lock-user+lock-secret@files.example.com:8443/arch-kit.tgz"), "arch-kit"},
		{"v9 tarball as pnpm writes a query", strings.Replace(v9("arch-kit", pnpmRemoteTarball, "arch-kit@"+pnpmRemoteTarball), "{version: 1.2.3}", "\n    resolution: {integrity: sha512-aaaa, tarball: "+pnpmRemoteTarball+"}", 1), "arch-kit"},
		{"v9 git as pnpm writes a query", strings.Replace(v9("arch-kit", "git+"+pnpmRemoteTarball, "arch-kit@git+"+pnpmRemoteTarball), "{version: 1.2.3}", "\n    resolution: {commit: "+pnpmRemoteCommit+", repo: "+pnpmRemoteTarball+", type: git}", 1), "arch-kit"},
		{"v6 tarball on a host named like a scheme", pnpmRemoteV6("@lock-user+lock-secret@npm:8443/arch-kit@1.2.3"), "arch-kit"},
		{"v6 git from a local path", pnpmRemoteV6("/srv/github.com/arch-kit/" + pnpmRemoteCommit), "arch-kit"},
		{"v6 git", pnpmRemoteV6("github.com/example/arch-kit/" + pnpmRemoteCommit), "arch-kit"},
		{"v6 git with peers", pnpmRemoteV6("github.com/example/arch-kit/" + pnpmRemoteAlphaCommit + "(left-kit@1.0.0)"), "arch-kit"},
		{"v5 tarball", pnpmRemoteV5("@files.example.com/arch-kit/1.2.3"), "arch-kit"},
		{"v5 git", pnpmRemoteV5("github.com/example/arch-kit/" + pnpmRemoteAlphaCommit), "arch-kit"},
		{"v5 git with a short numeric commit", pnpmRemoteV5("github.com/example/arch-kit/1234567"), "arch-kit"},
		{"v5 git over ssh", pnpmRemoteV5("git@github.com+example/arch-kit/" + pnpmRemoteCommit), "arch-kit"},
		{"v5 git with peers", pnpmRemoteV5("github.com/example/arch-kit/" + pnpmRemoteCommit + "_left-kit@1.0.0"), "arch-kit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPnpmRemote(t, generatePnpmLock(t, tc.lock), []string{tc.disclosed}, []string{"left-kit@1.0.0"})
		})
	}
}

func TestPnpmRemoteSourceControls(t *testing.T) {
	left := []string{"left-kit@1.0.0"}
	for _, tc := range []struct {
		name, lock string
		components []string
	}{
		{"v9 optional", pnpmRemoteV9("optionalDependencies", "arch-kit", pnpmRemoteTarball, "arch-kit@"+pnpmRemoteTarball), left},
		{"v9 link", pnpmRemoteV9("devDependencies", "arch-kit", "link:../arch-kit", "unused@1.0.0"), []string{"left-kit@1.0.0", "unused@1.0.0"}},
		{"v9 file", pnpmRemoteV9("devDependencies", "arch-kit", "file:../arch-kit.tgz", "arch-kit@file:../arch-kit.tgz"), left},
		{"v9 scoped registry alias", pnpmRemoteV9("devDependencies", "kit", "@example/arch-kit@1.2.3", "@example/arch-kit@1.2.3"), []string{"@example/arch-kit@1.2.3", "left-kit@1.0.0"}},
		{"v9 npm alias", pnpmRemoteV9("devDependencies", "kit", "npm:arch-kit@1.2.3", "arch-kit@1.2.3"), []string{"arch-kit@1.2.3", "left-kit@1.0.0"}},
		{"v9 name like a commit", pnpmRemoteV9("devDependencies", "kit", "@example/deadbeef_kit@1.2.3", "@example/deadbeef_kit@1.2.3"), []string{"@example/deadbeef_kit@1.2.3", "left-kit@1.0.0"}},
		{"v6 name like a commit", pnpmRemoteV6("/@example/deadbeef_kit@1.2.3"), []string{"@example/deadbeef_kit@1.2.3", "left-kit@1.0.0"}},
		{"v6 host-prefixed name like a commit", pnpmRemoteV6("registry.example.org/deadbeef_kit@1.2.3"), []string{"left-kit@1.0.0", "registry.example.org/deadbeef_kit@1.2.3"}},
		{"v6 host-prefixed scoped name like a commit", pnpmRemoteV6("registry.example.org/@example/deadbeef_kit@1.2.3"), []string{"left-kit@1.0.0", "registry.example.org/@example/deadbeef_kit@1.2.3"}},
		{"v9 workspace", pnpmRemoteV9("devDependencies", "arch-kit", "workspace:../arch-kit", "arch-kit@workspace:../arch-kit"), left},
		{"v9 runtime", pnpmRemoteV9("devDependencies", "node", "runtime:22.0.0", "node@runtime:22.0.0"), left},
		{"v9 row nothing requires", pnpmRemoteV9("devDependencies", "left-kit", "1.0.0", "arch-kit@"+pnpmRemoteTarball), left},
		{"v6 optional", strings.Replace(pnpmRemoteV6("github.com/example/arch-kit/"+pnpmRemoteCommit), "dependencies:\n  arch-kit", "optionalDependencies:\n  arch-kit", 1), left},
		{"v6 file", pnpmRemoteV6("file:../arch-kit.tgz"), left},
		{"v6 registry alias", pnpmRemoteV6("/@example/arch-kit@1.2.3"), []string{"@example/arch-kit@1.2.3", "left-kit@1.0.0"}},
		{"v5 link", strings.Replace(pnpmRemoteV5("link:../arch-kit"), "  'link:../arch-kit': {name: arch-kit, version: 1.2.3}\n", "", 1), left},
		{"v5 registry peers", pnpmRemoteV5("/@example/arch-kit/1.2.3_left-kit@1.0.0"), []string{"@example/arch-kit@1.2.3", "left-kit@1.0.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPnpmRemote(t, generatePnpmLock(t, tc.lock), nil, tc.components)
		})
	}
	t.Run("v5 package from a second registry stays listed", func(t *testing.T) {
		doc := generatePnpmLock(t, pnpmRemoteV5("registry.example.org/arch-kit/1.2.3"))
		if doc.UnresolvedRequiredSelection || len(doc.Components) != 2 {
			t.Errorf("flag=%v components=%d, want an unflagged lock with both packages", doc.UnresolvedRequiredSelection, len(doc.Components))
		}
	})
}

// The query rewrite touches pnpm's resolution line only, never a URL quoted in package metadata.
func TestPnpmQueryURLLeavesQuotedTextAlone(t *testing.T) {
	doc := generatePnpmLock(t, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-kit: {specifier: 1.0.0, version: 1.0.0}
packages:
  left-kit@1.0.0:
    resolution: {integrity: sha512-aaaa}
    deprecated: 'Moved. Install tarball: https://files.example.com/kit.tgz?v=2, or upgrade'
snapshots:
  left-kit@1.0.0: {}
`)
	assertPnpmRemote(t, doc, nil, []string{"left-kit@1.0.0"})
}

// A v5 value from a second registry has no graph key, but the packages behind it still count when it is required.
func TestPnpmRemoteSourceBehindSecondRegistry(t *testing.T) {
	const git = "github.com/example/arch-kit/" + pnpmRemoteCommit
	lock := `lockfileVersion: 5.4
dependencies:
  left-kit: registry.example.org/left-kit/1.0.0
packages:
  registry.example.org/left-kit/1.0.0: {dependencies: {arch-kit: ` + git + `}}
  ` + git + `: {name: arch-kit, version: 1.2.3}
`
	listed := []string{"registry.example.org/left-kit@1.0.0"}
	assertPnpmRemote(t, generatePnpmLock(t, lock), []string{"arch-kit"}, listed)
	optional := strings.Replace(lock, "  left-kit: registry.example.org/left-kit/1.0.0\npackages:\n",
		"  right-kit: 1.0.0\npackages:\n  /right-kit/1.0.0: {optionalDependencies: {left-kit: registry.example.org/left-kit/1.0.0}}\n", 1)
	assertPnpmRemote(t, generatePnpmLock(t, optional), nil, append(listed, "right-kit@1.0.0"))
}

// A transitive package counts only when every step from an importer is required, and a package that is
// optional on one path and required on another counts.
func TestPnpmRemoteSourceRequiredPaths(t *testing.T) {
	const url = "https://files.example.com/arch-kit.tgz"
	lock := func(importers, snapshots string) string {
		return "lockfileVersion: '9.0'\nimporters:\n" + importers + "packages:\n  left-kit@1.0.0: {}\n  right-kit@1.0.0: {}\n  arch-kit@" + url + ": {}\nsnapshots:\n" + snapshots
	}
	const (
		requires = "  left-kit@1.0.0: {dependencies: {arch-kit: '" + url + "'}}\n"
		optional = "  left-kit@1.0.0: {optionalDependencies: {arch-kit: '" + url + "'}}\n"
		plain    = "  right-kit@1.0.0: {}\n  arch-kit@" + url + ": {}\n"
	)
	for _, tc := range []struct {
		name, lock string
		disclosed  []string
	}{
		{"required through a registry package", lock("  .: {dependencies: {left-kit: {version: 1.0.0}}}\n", requires+plain), []string{"arch-kit"}},
		{"required through a development package", lock("  .: {devDependencies: {left-kit: {version: 1.0.0}}}\n", requires+plain), []string{"arch-kit"}},
		{"optional for its parent", lock("  .: {dependencies: {left-kit: {version: 1.0.0}}}\n", optional+plain), nil},
		{"behind an optional parent", lock("  .: {optionalDependencies: {left-kit: {version: 1.0.0}}}\n", requires+plain), nil},
		{"optional in one member and required in another", lock("  .: {optionalDependencies: {arch-kit: {version: '"+url+"'}}}\n  apps/web: {dependencies: {arch-kit: {version: '"+url+"'}}}\n", "  left-kit@1.0.0: {}\n"+plain), []string{"arch-kit"}},
		{"required by two members", lock("  apps/api: {dependencies: {arch-kit: {version: '"+url+"'}}}\n  apps/web: {devDependencies: {arch-kit: {version: '"+url+"'}}}\n", "  left-kit@1.0.0: {}\n"+plain), []string{"arch-kit"}},
		{"through a local archive", lock("  .: {dependencies: {local-kit: {version: 'file:local.tgz'}}}\n", "  left-kit@1.0.0: {}\n  local-kit@file:local.tgz: {dependencies: {arch-kit: '"+url+"'}}\n"+plain), []string{"arch-kit"}},
		{"through another remote package", lock("  .: {dependencies: {arch-kit: {version: '"+url+"'}}}\n", "  left-kit@1.0.0: {}\n  right-kit@1.0.0: {}\n  arch-kit@"+url+": {dependencies: {deep-kit: '"+url+"', arch-kit: '"+url+"'}}\n"), []string{"arch-kit", "deep-kit"}},
		{"through an aliased remote package", lock("  .: {dependencies: {kit-alias: {version: 'arch-kit@"+url+"'}}}\n", "  left-kit@1.0.0: {}\n  right-kit@1.0.0: {}\n  arch-kit@"+url+": {dependencies: {deep-kit: '"+url+"'}}\n"), []string{"deep-kit", "kit-alias"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertPnpmRemote(t, generatePnpmLock(t, tc.lock), tc.disclosed, []string{"left-kit@1.0.0", "right-kit@1.0.0"})
		})
	}
}

// A v9 peer group can name a remote package, so the missing-snapshot note must not repeat it.
func TestPnpmMissingSnapshotNoteOmitsRemotePeer(t *testing.T) {
	doc := generatePnpmLock(t, `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-kit: {specifier: 1.0.0, version: '1.0.0(arch-kit@`+pnpmRemoteTarball+`)'}
packages:
  left-kit@1.0.0: {}
snapshots: {}
`)
	if want := "pnpm dependency left-kit@1.0.0 has no matching snapshot, scope unknown"; !slices.Contains(doc.Warnings, want) {
		t.Errorf("warnings = %d entries, want one reading %q", len(doc.Warnings), want)
	}
	if strings.Contains(strings.Join(doc.Warnings, "\n"), "lock-secret") {
		t.Error("a warning repeats the peer's URL")
	}
}

// A document cached before the disclosure existed can read as fully resolved, so its identity must not match.
func TestPnpmRemoteSourceProducerIdentityMoves(t *testing.T) {
	if ownsbomVersion == "ownsbom/0.33.0" {
		t.Fatal("ownsbomVersion did not change with the parser")
	}
}
