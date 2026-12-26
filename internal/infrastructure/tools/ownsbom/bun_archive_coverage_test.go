package ownsbom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// bunArchiveLocator is a synthetic HTTPS archive spec. Its userinfo, host, port,
// path, filename, query and fragment are canaries: the parser must count the
// request without ever echoing the locator, deriving a version from it or
// emitting a component or edge for it.
const bunArchiveLocator = "https://bun-user:bun-secret@bun-archive.example:9443/pkg/xlsx-part1.tgz?ticket=bun-query#bun-frag-canary"

// bunArchiveWorkspaceLock is a reduced Bun 1.2 workspace lock: the root pins
// debug@4.3.4 (whose transitive ms@2.1.2 stays a second pinned sibling) and one
// member requires an xlsx archive over HTTPS. The lock gives the archive a
// bare-locator packages row with a declared SHA-512 and no package version: an
// archive row establishes no registry identity.
const bunArchiveWorkspaceLock = `{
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
        "xlsx": "` + bunArchiveLocator + `",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],

    "packages/app/xlsx": ["` + bunArchiveLocator + `", "", {}, "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="],
  }
}
`

// bunArchiveOptionalLock moves the member's archive request into
// optionalDependencies, so the archive is never required.
var bunArchiveOptionalLock = strings.Replace(bunArchiveWorkspaceLock,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`,
	`"optionalDependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`, 1)

// bunArchiveLocalLock swaps the archive request for a workspace link, which
// resolves to the member itself and needs no remote coverage.
var bunArchiveLocalLock = strings.Replace(bunArchiveWorkspaceLock,
	`"xlsx": "`+bunArchiveLocator+`"`, `"@repo/lib": "workspace:*"`, 1)

// bunArchiveRegistryLock swaps the archive request for a registry range: nothing
// external is required, so nothing is omitted.
var bunArchiveRegistryLock = strings.Replace(bunArchiveWorkspaceLock,
	`"xlsx": "`+bunArchiveLocator+`"`, `"ms": "2.1.2"`, 1)

// bunArchiveSameNameLock keeps the archive request but replaces the archive
// package row with an unrelated xlsx registry pin: a same-name registry
// version must not establish the archive's version or cancel the omission.
var bunArchiveSameNameLock = strings.Replace(bunArchiveWorkspaceLock,
	`"packages/app/xlsx": ["`+bunArchiveLocator+`", "", {}, "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="],`,
	`"packages/app/xlsx": ["xlsx@0.18.5", "", {}, "sha512-2K5/SUnCUpDBwsxh6nL0HwsegysEfG+Caz/DWrEdOlb2DmnMOAxiXqnpb626pqXpFSOWQoy000lGST5RAl8bBw=="],`, 1)

// bunArchiveRawRowURL is a raw HTTP(S) archive whose filename ends in pkg@1.2.3.tgz:
// a name splitter that splits on @ would read pkg as the name and 1.2.3.tgz as a
// version and invent a registry component from the locator.
const bunArchiveRawRowURL = "https://raw-archive.example/pkg@1.2.3.tgz"

// bunArchiveRawRowLock puts that raw URL both in the workspace request and in the
// packages row's first slot.
var bunArchiveRawRowLock = strings.ReplaceAll(bunArchiveWorkspaceLock, bunArchiveLocator, bunArchiveRawRowURL)

// bunArchiveRawRowOptionalLock is the same raw URL declared only as optional.
var bunArchiveRawRowOptionalLock = strings.ReplaceAll(bunArchiveOptionalLock, bunArchiveLocator, bunArchiveRawRowURL)

// bunArchivePortOnlySpec has an authority with a port but no hostname: it is not a
// valid archive request.
const bunArchivePortOnlySpec = "https://:443/pkg.tgz"

var bunArchivePortOnlyLock = strings.ReplaceAll(bunArchiveWorkspaceLock, bunArchiveLocator, bunArchivePortOnlySpec)

// bunArchiveMissingRowLock drops the archive's packages row entirely, as a
// hand-edited lock can.
var bunArchiveMissingRowLock = strings.Replace(bunArchiveWorkspaceLock,
	`    "packages/app/xlsx": ["`+bunArchiveLocator+`", "", {}, "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="],
`, "", 1)

// bunArchiveGitLock uses a git+ spec, which is external but not an HTTP archive.
var bunArchiveGitLock = strings.Replace(bunArchiveWorkspaceLock,
	`"xlsx": "`+bunArchiveLocator+`"`, `"xlsx": "git+https://bun-git.example/xlsx.git#abc"`, 1)

// bunArchiveMemberNoiseLock keeps the root's request and adds optional peer
// noise, an alias to the archive and a duplicate request in the root, so the
// count reflects each effective required request once.
var bunArchiveMemberNoiseLock = strings.Replace(bunArchiveWorkspaceLock,
	`"debug": "4.3.4",`,
	`"debug": "4.3.4",
        "xlsx": "`+bunArchiveLocator+`",`, 1)

// bunArchiveRootDevLock puts the archive in the root workspace's devDependencies
// instead of a member's dependencies.
var bunArchiveRootDevLock = strings.Replace(
	strings.Replace(bunArchiveWorkspaceLock,
		`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`,
		`"dependencies": {
        "@repo/lib": "workspace:*",
      },`, 1),
	`"name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },`,
	`"name": "mono",
      "dependencies": {
        "debug": "4.3.4",
      },
      "devDependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`, 1)

// bunArchiveDuplicateLock declares the same required archive in both the member's
// dependencies and devDependencies: runtime wins and the member counts once.
var bunArchiveDuplicateLock = strings.Replace(bunArchiveWorkspaceLock,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },
      "devDependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`, 1)

// bunArchiveOptionalOverridesLock keeps the archive in both dependencies and
// optionalDependencies: the optional entry wins, so it is not required.
var bunArchiveOptionalOverridesLock = strings.Replace(bunArchiveWorkspaceLock,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },
      "optionalDependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`, 1)

// bunArchivePeerLock keeps the archive only as a peerDependency beside a local
// workspace link, which counting must ignore.
var bunArchivePeerLock = strings.Replace(bunArchiveWorkspaceLock,
	`"dependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`,
	`"dependencies": {
        "@repo/lib": "workspace:*",
      },
      "peerDependencies": {
        "xlsx": "`+bunArchiveLocator+`",
      },`, 1)

// bunArchiveOrphanRowLock has no workspace request but keeps an archive package
// row: an orphan row establishes no request and counts nothing.
var bunArchiveOrphanRowLock = strings.Replace(
	strings.Replace(bunArchiveWorkspaceLock,
		`"xlsx": "`+bunArchiveLocator+`"`, `"ms": "2.1.2"`, 1),
	`    "packages/app/xlsx":`, `    "packages/orphan/xlsx":`, 1)

// withBunOverrides adds a root overrides section, the place Bun writes both
// package.json overrides and resolutions.
func withBunOverrides(lock, section string) string {
	return strings.Replace(lock, "  \"packages\": {", "  \"overrides\": "+section+",\n  \"packages\": {", 1)
}

// bunArchiveOverriddenLock is what Bun writes when a root override pins the
// archive's name to a registry version: the member still declares the archive,
// but the packages row is the registry pin Bun installed instead.
var bunArchiveOverriddenLock = withBunOverrides(bunArchiveSameNameLock, `{ "xlsx": "0.18.5" }`)

// bunArchiveOverriddenDevLock overrides an archive the root requests in
// devDependencies.
var bunArchiveOverriddenDevLock = withBunOverrides(bunArchiveRootDevLock, `{ "xlsx": "0.18.5" }`)

// bunArchiveOverrideToArchiveLock requests a registry version that a root
// override replaces with an archive: the archive is what Bun installs.
var bunArchiveOverrideToArchiveLock = withBunOverrides(
	strings.Replace(bunArchiveWorkspaceLock, `"xlsx": "`+bunArchiveLocator+`"`, `"xlsx": "0.18.5"`, 1),
	`{ "xlsx": "`+bunArchiveLocator+`" }`)

// bunArchiveMalformedOverrideLock carries an override value that is not a
// string, which leaves the member's archive request in force.
var bunArchiveMalformedOverrideLock = withBunOverrides(bunArchiveWorkspaceLock, `{ "xlsx": { "nested": "0.18.5" } }`)

// bunArchiveMalformedOverridesSectionLock carries an overrides section that is
// not an object: the lock still parses and overrides nothing.
var bunArchiveMalformedOverridesSectionLock = withBunOverrides(bunArchiveWorkspaceLock, `["xlsx"]`)

// writeBunArchiveProject pairs a lock with the root manifest. The member needs
// no manifest on disk: the lock's own workspaces section declares its requests.
func writeBunArchiveProject(t *testing.T, dir, lock string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4"}}`)
	mustWrite(t, filepath.Join(dir, "bun.lock"), lock)
}

// bunArchiveCanaries are the fixture strings that identify the archive. None may
// reach a generated document's text.
var bunArchiveCanaries = []string{
	"bun-user", "bun-secret", "bun-archive.example", "bun-archive.example:9443",
	"xlsx-part1.tgz", "bun-query", "bun-frag-canary", bunArchiveLocator,
}

// generateBunArchive runs a full generation over a one-lock workspace.
func generateBunArchive(t *testing.T, lock string) (*sbom.SBOM, []string) {
	t.Helper()
	dir := t.TempDir()
	writeBunArchiveProject(t, dir, lock)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return doc, doc.Warnings
}

// bunArchiveWarning is the fixed disclosure line generationWarnings must emit.
const bunArchiveWarning = "bun.lock workspaces omitted required remote archive declarations (count 1)"

// assertBunArchivePinnedSiblings checks the retained registry tree is exactly the
// two pinned packages with their declared digests and the one edge between them,
// and that the archive added no component or edge.
func assertBunArchivePinnedSiblings(t *testing.T, doc *sbom.SBOM) {
	t.Helper()
	wantChecksums := map[string]string{
		"pkg:npm/debug@4.3.4": "PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ==",
		"pkg:npm/ms@2.1.2":    "sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w==",
	}
	var purls []string
	for _, c := range doc.Components {
		purls = append(purls, c.PURL)
		want, ok := wantChecksums[c.PURL]
		if !ok {
			continue
		}
		found := false
		for _, ck := range c.Checksums {
			if strings.EqualFold(ck.Algorithm, "sha512") && ck.Value == want {
				found = true
			}
		}
		if !found {
			t.Errorf("retained component %s is missing its declared SHA-512 checksum", c.PURL)
		}
	}
	slices.Sort(purls)
	if want := []string{"pkg:npm/debug@4.3.4", "pkg:npm/ms@2.1.2"}; !slices.Equal(purls, want) {
		t.Errorf("component count = %d, want %d: the archive must not become one", len(purls), len(want))
	}
	var edges [][2]string
	for _, d := range doc.Dependencies {
		for _, to := range d.DependsOn {
			edges = append(edges, [2]string{d.Ref, to})
		}
	}
	slices.SortFunc(edges, func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) })
	if want := [][2]string{{"pkg:npm/debug@4.3.4", "pkg:npm/ms@2.1.2"}}; !slices.Equal(edges, want) {
		t.Errorf("edge count = %d, want %d: the archive must add none", len(edges), len(want))
	}
}

// TestBunRequiredArchiveOmissionIsCounted pins the core disclosure: a member
// that requires an HTTPS archive keeps the pinned siblings and their edges, and
// the generation warns with a count, naming no locator text.
func TestBunRequiredArchiveOmissionIsCounted(t *testing.T) {
	doc, warnings := generateBunArchive(t, bunArchiveWorkspaceLock)
	assertBunArchivePinnedSiblings(t, doc)
	if !slices.Contains(warnings, bunArchiveWarning) {
		t.Errorf("the archive count line is missing from %d warning(s)", len(warnings))
	}
	for _, w := range warnings {
		for i, canary := range bunArchiveCanaries {
			if strings.Contains(w, canary) {
				t.Errorf("warning %d leaks locator canary #%d", i, i)
			}
		}
	}
}

// TestBunArchiveRawURLRowIsNotAPackage pins the row filter: a raw HTTP(S)
// packages row whose filename ends in pkg@1.2.3.tgz must not become a registry
// component or edge, whether the workspace requests it as required or optional.
func TestBunArchiveRawURLRowIsNotAPackage(t *testing.T) {
	for _, tc := range []struct {
		name, lock string
		wantCount  bool
	}{
		{"required", bunArchiveRawRowLock, true},
		{"optional", bunArchiveRawRowOptionalLock, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, warnings := generateBunArchive(t, tc.lock)
			assertBunArchivePinnedSiblings(t, doc)
			if got := slices.Contains(warnings, bunArchiveWarning); got != tc.wantCount {
				t.Errorf("archive warning present = %v, want %v", got, tc.wantCount)
			}
			out, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, stream := range []string{string(out), strings.Join(warnings, "\n")} {
				for _, canary := range []string{bunArchiveRawRowURL, "raw-archive.example", "pkg@1.2.3.tgz"} {
					if strings.Contains(stream, canary) {
						t.Errorf("output leaked raw archive locator text")
					}
				}
			}
		})
	}
}

// TestBunArchiveOmissionRequiresARealRequest separates what a lock can declare.
// Only an effective nonoptional dependencies/devDependencies HTTP(S) request
// counts; optional, peer, local, git and registry requests do not, and an
// unrelated same-name pin cannot fill the archive's slot.
func TestBunArchiveOmissionRequiresARealRequest(t *testing.T) {
	for _, tc := range []struct {
		name, lock string
		want       bool
	}{
		{"required", bunArchiveWorkspaceLock, true},
		{"root dev", bunArchiveRootDevLock, true},
		{"duplicate runtime and dev", bunArchiveDuplicateLock, true},
		{"optional overrides", bunArchiveOptionalOverridesLock, false},
		{"optional", bunArchiveOptionalLock, false},
		{"local workspace", bunArchiveLocalLock, false},
		{"registry only", bunArchiveRegistryLock, false},
		{"same name pin", bunArchiveSameNameLock, true},
		{"missing row", bunArchiveMissingRowLock, true},
		{"orphan archive row", bunArchiveOrphanRowLock, false},
		{"git spec", bunArchiveGitLock, false},
		{"peer only", bunArchivePeerLock, false},
		{"port only authority", bunArchivePortOnlyLock, false},
		{"overridden to registry", bunArchiveOverriddenLock, false},
		{"dev overridden to registry", bunArchiveOverriddenDevLock, false},
		{"overridden to archive", bunArchiveOverrideToArchiveLock, true},
		{"malformed override value", bunArchiveMalformedOverrideLock, true},
		{"malformed overrides section", bunArchiveMalformedOverridesSectionLock, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, warnings := generateBunArchive(t, tc.lock)
			if got := slices.Contains(warnings, bunArchiveWarning); got != tc.want {
				t.Errorf("archive warning present = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestBunArchiveOmissionCountsEachMemberOnce checks the count text: each
// effective request of every member counts once, so the root and the member
// declaring the same archive give count 2.
func TestBunArchiveOmissionCountsEachMemberOnce(t *testing.T) {
	_, warnings := generateBunArchive(t, bunArchiveMemberNoiseLock)
	if !slices.Contains(warnings, "bun.lock workspaces omitted required remote archive declarations (count 2)") {
		t.Fatalf("the count-2 line is missing from %d warning(s): the request is declared by two members", len(warnings))
	}
}

// TestBunArchiveOmissionsSumAcrossLocks pins the per-generation sum: two
// independent bun.lock files under one target each contribute their required
// archive request.
func TestBunArchiveOmissionsSumAcrossLocks(t *testing.T) {
	dir := t.TempDir()
	writeBunArchiveProject(t, dir, bunArchiveWorkspaceLock)
	writeBunArchiveProject(t, filepath.Join(dir, "nested"), bunArchiveWorkspaceLock)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if doc.BunArchiveOmissions != 2 {
		t.Fatalf("BunArchiveOmissions = %d, want 2 across both locks", doc.BunArchiveOmissions)
	}
	if !slices.Contains(doc.Warnings, "bun.lock workspaces omitted required remote archive declarations (count 2)") {
		t.Errorf("the summed count-2 line is missing from %d warning(s)", len(doc.Warnings))
	}
}

// TestBunArchiveOmissionResetsNextGeneration pins the per-generation counter: a
// clean generation after an omitted one reports nothing.
func TestBunArchiveOmissionResetsNextGeneration(t *testing.T) {
	dir := t.TempDir()
	writeBunArchiveProject(t, dir, bunArchiveWorkspaceLock)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := registry.Generate(ctx, dir); err != nil {
		t.Fatal(err)
	}
	writeBunArchiveProject(t, dir, bunArchiveRegistryLock)
	doc, err := registry.Generate(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(doc.Warnings, bunArchiveWarning) {
		t.Errorf("the next generation's warnings still carry an archive line")
	}
}

// TestBunArchiveOmissionMalformedMemberKeepsPackages pins fault isolation: a
// member whose value is null or whose dependency map is malformed must not
// reject the whole lock. The pinned siblings stay in the inventory, and a
// second valid member's required archive still counts.
func TestBunArchiveOmissionMalformedMemberKeepsPackages(t *testing.T) {
	const originalMember = `"packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "xlsx": "` + bunArchiveLocator + `",
      },
    },`
	const validMember = `"packages/app2": {
      "name": "@repo/app2",
      "version": "1.0.0",
      "dependencies": {
        "xlsx": "` + bunArchiveLocator + `",
      },
    },`
	if !strings.Contains(bunArchiveWorkspaceLock, originalMember) {
		t.Fatal("fixture block not found")
	}
	for _, tc := range []struct {
		name, replacement string
	}{
		{
			"null member",
			`"packages/app": null,
    ` + validMember,
		},
		{
			"array dependencies",
			`"packages/app": {
      "name": "@repo/app",
      "dependencies": ["x"],
    },
    ` + validMember,
		},
		{
			"numeric dependency version",
			`"packages/app": {
      "name": "@repo/app",
      "dependencies": {
        "broken": 42,
      },
    },
    ` + validMember,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lock := strings.Replace(bunArchiveWorkspaceLock, originalMember, tc.replacement, 1)
			lock = strings.Replace(lock, `"@repo/app": ["@repo/app@workspace:packages/app"],`,
				`"@repo/app": ["@repo/app@workspace:packages/app"],
    "@repo/app2": ["@repo/app2@workspace:packages/app2"],`, 1)
			doc, err := func() (*sbom.SBOM, error) {
				dir := t.TempDir()
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4"}}`)
				mustWrite(t, filepath.Join(dir, "bun.lock"), lock)
				registry, err := DefaultRegistry()
				if err != nil {
					t.Fatal(err)
				}
				return registry.Generate(context.Background(), dir)
			}()
			if err != nil {
				t.Fatalf("a malformed workspace section must not fail the lock: %v", err)
			}
			if doc.BunArchiveOmissions != 1 {
				t.Errorf("BunArchiveOmissions = %d, want 1 from the valid member", doc.BunArchiveOmissions)
			}
			if !slices.Contains(doc.Warnings, bunArchiveWarning) {
				t.Errorf("the archive count line is missing from %d warning(s)", len(doc.Warnings))
			}
			assertBunArchivePinnedSiblings(t, doc)
		})
	}
}

// TestBunWorkspaceManifestFallbackIgnoresMalformedDependencies pins the other
// reader of bunWorkspace: a member's package.json supplies its version for peer
// coverage even when an unrelated typed field is malformed.
func TestBunWorkspaceManifestFallbackIgnoresMalformedDependencies(t *testing.T) {
	const lock = `{
		"workspaces": {"packages/helper":{"name":"helper"}},
		"packages": {
			"consumer": ["consumer@1.0.0","",{"peerDependencies":{"helper":"^1.0.0"}}],
			"consumer/helper": ["helper@workspace:packages/helper"],
			"helper": ["helper@1.0.0"]
		}
	}`
	dir := t.TempDir()
	member := filepath.Join(dir, "packages", "helper")
	if err := os.MkdirAll(member, 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(member, "package.json"), `{"name":"helper","version":"1.0.0","dependencies":{"broken":42}}`)
	notes := &producerNotes{}
	if _, _, err := (Bun{}).Parse(withProducerNotes(context.Background(), notes), ParseInput{Dir: dir, Path: filepath.Join(dir, "bun.lock"), Content: []byte(lock)}); err != nil {
		t.Fatalf("a malformed dependency field in a member manifest must not fail the lock: %v", err)
	}
	if notes.bunPeers.Workspace != 1 {
		t.Errorf("peer workspace coverage = %d, want 1 from the manifest version", notes.bunPeers.Workspace)
	}
}

// TestBunArchiveOmissionSaturatesPastTheNoteCap pins the bound: many omissions
// saturate the counter and the line still names a count.
func TestBunArchiveOmissionSaturatesPastTheNoteCap(t *testing.T) {
	notes := &producerNotes{}
	addBunArchiveOmissions(notes, maxBunArchiveOmissions+500)
	addBunArchiveOmissions(notes, 42)
	if n := bunArchiveOmissionsOf(notes); n != maxBunArchiveOmissions {
		t.Errorf("omission counter = %d, want it saturated at %d", n, maxBunArchiveOmissions)
	}
	got := generationWarnings(notes, nil, nil)
	if !slices.Contains(got, "bun.lock workspaces omitted required remote archive declarations (count 1000+)") {
		t.Errorf("the saturated count line is missing from %d warning(s)", len(got))
	}
}

// bunArchiveNote is the producer-note key generationWarnings reads the count
// from. It must not travel through add's dedup, so a saturated sum is never
// lost to the 200-note bound.
func TestBunArchiveOmissionNoteCarriesTheCount(t *testing.T) {
	notes := &producerNotes{}
	for i := range maxProducerNotes {
		notes.add(fmt.Sprintf("filler %d that occupies the whole bound so add would drop a new one", i))
	}
	addBunArchiveOmissions(notes, 3)
	got := generationWarnings(notes, nil, nil)
	found := 0
	for _, w := range got {
		if strings.Contains(w, "bun.lock workspaces omitted required remote archive declarations") {
			found++
		}
	}
	if found != 1 {
		t.Errorf("%d archive lines in %d warning(s), want exactly one that add's bound cannot suppress", found, len(got))
	}
}

// previousBunArchiveProducer is the identity that cached Bun documents immediately before the
// archive-omission count. A document stored under it has no count, so a tree
// whose lock requires an archive could still read as fully resolved.
const previousBunArchiveProducer = "ownsbom/0.29.0"

// TestBunArchiveProducerIdentityMoves pins the cache bump: an identity that
// served archive-free inventories must not serve the new field, and the fresh
// generation must agree with the identity the cache keys on.
func TestBunArchiveProducerIdentityMoves(t *testing.T) {
	if ownsbomVersion == previousBunArchiveProducer {
		t.Fatalf("ownsbomVersion is still %q, so a document cached before the archive field would be reused", previousBunArchiveProducer)
	}
	dir := t.TempDir()
	writeBunArchiveProject(t, dir, bunArchiveWorkspaceLock)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, ownsbomVersion+"\x00") || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want it to start with %q and be cacheable", id, cacheable, ownsbomVersion)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, doc.GeneratorVersion+"\x00") {
		t.Fatalf("generated under %q, cache key %q", doc.GeneratorVersion, id)
	}
}

// TestBunArchiveOmissionSurvivesJSONRoundTrip checks the field is copied to the
// generated document and kept out of its JSON, so no stored or exported form
// can carry locator text either.
func TestBunArchiveOmissionSurvivesJSONRoundTrip(t *testing.T) {
	doc, _ := generateBunArchive(t, bunArchiveWorkspaceLock)
	if doc.BunArchiveOmissions != 1 {
		t.Fatalf("BunArchiveOmissions = %d, want 1", doc.BunArchiveOmissions)
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "BunArchiveOmissions") {
		t.Error("the field must not serialize into the document")
	}
}
