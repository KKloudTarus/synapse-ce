package ownsbom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestBunLockedSlots(t *testing.T) {
	lock := readLockedFixture(t, "bun")
	var data map[string]any
	if err := json.Unmarshal(lock, &data); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(data) // sort both scoped and unscoped slot keys
	if err != nil {
		t.Fatal(err)
	}
	checkLockedPairs(t, Bun{}, "bun", lock, reordered, []string{
		"%40lib/core@1.0.0 -> leaf@1.0.0 production false ^1",
		"%40lib/core@1.1.0 -> leaf@2.0.0 production false ^2",
		"%40site/app@1.0.0 -> %40lib/core@1.0.0 production false npm:@lib/core@1.0.0",
		"%40site/app@1.0.0 -> %40lib/core@1.1.0 production false ^1",
		// The two wrapper copies see different core peers, so each is its own node and neither parent
		// reaches the other copy's peer.
		"%40site/app@1.0.0 -> synapse:bun:bun.lock:@site/app/wrapper production false ^1",
		"other@2.0.0 -> %40lib/core@1.0.0 production false ^1",
		"other@2.0.0 -> debug@4.0.0 production true ^4",
		"other@2.0.0 -> synapse:bun:bun.lock:wrapper production false ^1",
		"synapse:bun:bun.lock:@site/app/wrapper -> %40lib/core@1.1.0 peer true ^1",
		"synapse:bun:bun.lock:wrapper -> %40lib/core@1.0.0 peer false ^1",
	})
}

func TestYarnLockedLocators(t *testing.T) {
	lock := readLockedFixture(t, "yarn")
	blocks := strings.Split(strings.TrimSpace(string(lock)), "\n\n")
	slices.Reverse(blocks[1:])
	reordered := strings.Replace(strings.Join(blocks, "\n\n"), "legacy@npm:@lib/core@1.0.0, @lib/core@npm:~1.0", "@lib/core@npm:~1.0, legacy@npm:@lib/core@1.0.0", 1)
	checkLockedPairs(t, Yarn{}, "yarn", lock, []byte(reordered), []string{
		"%40lib/core@1.0.0 -> leaf@1.0.0 production false npm:^1",
		"%40lib/core@1.1.0 -> leaf@2.0.0 production false npm:^2",
		"app@1.0.0 -> %40lib/core@1.0.0 production false npm:@lib/core@1.0.0",
		"app@1.0.0 -> %40lib/core@1.1.0 production false npm:^1",
		"other@2.0.0 -> %40lib/core@1.0.0 production false npm:^1",
		"other@2.0.0 -> debug@4.0.0 production true npm:^4",
		"other@2.0.0 -> pinned@2.1.0 production false npm:^2",
	})
}

func readLockedFixture(t *testing.T, manager string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", manager, manager+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(b), "\r\n", "\n"))
}

func checkLockedPairs(t *testing.T, parser EcosystemParser, manager string, lock, reordered []byte, want []string) {
	t.Helper()
	var before []sbom.Component
	var edges []sbom.Dependency
	for i, content := range [][]byte{lock, reordered, lock} {
		notes := &producerNotes{}
		in := ParseInput{Dir: filepath.Join("testdata", manager), Path: manager + ".lock", Content: content}
		components, deps, err := parser.Parse(withProducerNotes(context.Background(), notes), in)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, d := range deps {
			for _, child := range d.DependsOn {
				got = append(got, fmt.Sprintf("%s -> %s %s %t %s", strings.TrimPrefix(d.Ref, "pkg:npm/"), strings.TrimPrefix(child, "pkg:npm/"), d.Scope, d.Optional, d.RequestedRanges[child]))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("directed links with scope, optionality and request\ngot  %q\nwant %q", got, want)
		}
		if warnings := notes.lines(); !slices.Equal(warnings, []string{manager + ".lock: unresolved dependencies (ordinary 0, optional 2, peer 0)"}) {
			t.Fatalf("unresolved references: %v", warnings)
		}
		if i > 0 && (!reflect.DeepEqual(before, components) || !reflect.DeepEqual(edges, deps)) {
			t.Fatal("input order changed components or directed links")
		}
		before, edges = components, deps
	}
}
