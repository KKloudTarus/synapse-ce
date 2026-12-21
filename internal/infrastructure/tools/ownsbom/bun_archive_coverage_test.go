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
// packages row with a declared SHA-512, as the Sim workspace does, yet no
// package version: an archive row establishes no registry identity.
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

// bunArchiveSameNameLock keeps the archive request but renames the archive
// package row to ms@2.1.2: an unrelated same-name registry pin must not
// establish the archive's version or cancel the omission.
var bunArchiveSameNameLock = strings.Replace(bunArchiveWorkspaceLock,
	`"packages/app/xlsx": ["`+bunArchiveLocator+`", "", {}, "sha512-HXq9FvbNJuVIlTXKU8SnWBAQcHlnL2zNjNneHhERt9nHdGUEdvJpVJcWGjEhwUxjibVqFVlJWQpWBgWlWlWlWg=="],`,
	`"packages/app/xlsx": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],`, 1)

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

// TestBunRequiredArchiveOmissionIsCounted pins the core disclosure: a member
// that requires an HTTPS archive keeps the pinned siblings and their edges, and
// the generation warns with a count, naming no locator text.
func TestBunRequiredArchiveOmissionIsCounted(t *testing.T) {
	doc, warnings := generateBunArchive(t, bunArchiveWorkspaceLock)
	var purls []string
	for _, c := range doc.Components {
		purls = append(purls, c.PURL)
	}
	slices.Sort(purls)
	if want := []string{"pkg:npm/debug@4.3.4", "pkg:npm/ms@2.1.2"}; !slices.Equal(purls, want) {
		t.Errorf("component count = %d, want %d: the archive must not become one", len(purls), len(want))
	}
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

// TestBunArchiveOmissionMalformedMemberKeepsPackages pins fault isolation at
// the merged decode: a member whose metadata is null (as a hand-edited lock can
// leave it) decodes as nothing and must not reject the whole lock; the other
// workspaces still count.
func TestBunArchiveOmissionMalformedMemberKeepsPackages(t *testing.T) {
	lock := strings.Replace(bunArchiveWorkspaceLock,
		`"packages/app": {
      "name": "@repo/app",`,
		`"packages/app": null,
    "packages/app2": {
      "name": "@repo/app2",`, 1)
	lock = strings.Replace(lock, `"@repo/app": ["@repo/app@workspace:packages/app"],`,
		`"@repo/app": ["@repo/app@workspace:packages/app"],
    "@repo/app2": ["@repo/app2@workspace:packages/app2"],`, 1)
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4"}}`)
	mustWrite(t, filepath.Join(dir, "bun.lock"), lock)
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatalf("a malformed workspace section must not fail the lock: %v", err)
	}
	if !slices.Contains(doc.Warnings, bunArchiveWarning) {
		t.Errorf("the archive count line is missing from %d warning(s)", len(doc.Warnings))
	}
}

// TestBunArchiveOmissionSaturatesPastTheNoteCap pins the bound: many omissions
// saturate the counter and the line still names a count.
func TestBunArchiveOmissionSaturatesPastTheNoteCap(t *testing.T) {
	notes := &producerNotes{}
	addBunArchiveOmissions(notes, maxBunArchiveOmissions+500)
	addBunArchiveOmissions(notes, 42)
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
	if ownsbomVersion != "ownsbom/0.30.0" {
		t.Fatalf("ownsbomVersion = %q, want ownsbom/0.30.0 after the archive field landed", ownsbomVersion)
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
	if id != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable", id, cacheable, ownsbomVersion)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if doc.GeneratorVersion != id {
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
