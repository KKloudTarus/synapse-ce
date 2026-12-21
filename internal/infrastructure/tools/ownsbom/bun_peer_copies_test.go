package ownsbom

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const (
	bunPresetPURL  = "pkg:npm/%40cloudflare/unenv-preset@2.16.2"
	bunWebWrangler = "pkg:npm/wrangler@4.156.1"
	bunMCPWrangler = "pkg:npm/wrangler@4.147.0"
	bunWebWorkerd  = "pkg:npm/workerd@1.20261101.1"
	bunMCPWorkerd  = "pkg:npm/workerd@1.20261001.1"
)

// bunPeerCopiesLock installs one preset version twice, once under each wrangler release, and each copy sees
// a different workerd peer. swap puts the MCP copy in the hoisted slot instead of the web copy.
func bunPeerCopiesLock(swap bool) string {
	hoisted, nested := "web", "mcp"
	if swap {
		hoisted, nested = "mcp", "web"
	}
	wrangler := map[string]string{"web": "4.156.1", "mcp": "4.147.0"}
	workerd := map[string]string{"web": "1.20261101.1", "mcp": "1.20261001.1"}
	return `{"lockfileVersion":1,"packages":{
		"wrangler": ["wrangler@` + wrangler[hoisted] + `","",{"dependencies":{"@cloudflare/unenv-preset":"2.16.2","workerd":"` + workerd[hoisted] + `"}}],
		"@cloudflare/unenv-preset": ["@cloudflare/unenv-preset@2.16.2","",{"peerDependencies":{"workerd":"^1"},"optionalPeers":["workerd"]}],
		"workerd": ["workerd@` + workerd[hoisted] + `","",{}],
		"` + nested + `/wrangler": ["wrangler@` + wrangler[nested] + `","",{"dependencies":{"@cloudflare/unenv-preset":"2.16.2","workerd":"` + workerd[nested] + `"}}],
		"` + nested + `/wrangler/@cloudflare/unenv-preset": ["@cloudflare/unenv-preset@2.16.2","",{"peerDependencies":{"workerd":"^1"},"optionalPeers":["workerd"]}],
		"` + nested + `/wrangler/workerd": ["workerd@` + workerd[nested] + `","",{}]
	}}`
}

// bunReach returns every node reachable from start, start excluded.
func bunReach(deps []sbom.Dependency, start string) map[string]bool {
	out := make(map[string][]string)
	for _, d := range deps {
		out[d.Ref] = append(out[d.Ref], d.DependsOn...)
	}
	seen := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		for _, next := range out[node] {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	delete(seen, start)
	return seen
}

// bunRefOf maps each emitted graph node to the PURL its component carries.
func bunRefOf(t *testing.T, comps []sbom.Component) (map[string]string, map[string][]string) {
	t.Helper()
	purlOf := make(map[string]string, len(comps))
	nodesOf := make(map[string][]string)
	for _, c := range comps {
		id := c.DependencyID()
		if _, dup := purlOf[id]; dup {
			t.Fatalf("two components share graph node %q", id)
		}
		purlOf[id] = c.PURL
		nodesOf[c.PURL] = append(nodesOf[c.PURL], id)
	}
	return purlOf, nodesOf
}

func TestBunPeerPathsStayWithinTheSelectedCopy(t *testing.T) {
	for _, swap := range []bool{false, true} {
		comps, deps, err := Bun{}.Parse(context.Background(), ParseInput{Path: "/repo/bun.lock", Root: "/repo", Content: []byte(bunPeerCopiesLock(swap))})
		if err != nil {
			t.Fatalf("swap=%v: parse: %v", swap, err)
		}
		purlOf, nodesOf := bunRefOf(t, comps)
		if got := len(nodesOf[bunPresetPURL]); got != 2 {
			t.Fatalf("swap=%v: preset nodes = %d, want 2 (one per copy): %v", swap, got, nodesOf[bunPresetPURL])
		}
		for _, id := range nodesOf[bunPresetPURL] {
			if !strings.HasPrefix(id, "synapse:bun:bun.lock:") {
				t.Errorf("swap=%v: preset node %q does not name the lockfile and install path", swap, id)
			}
		}
		for _, purl := range []string{bunWebWrangler, bunMCPWrangler, bunWebWorkerd, bunMCPWorkerd} {
			if got := nodesOf[purl]; len(got) != 1 || got[0] != purl {
				t.Errorf("swap=%v: %s nodes = %v, want the PURL alone", swap, purl, got)
			}
		}
		for _, tc := range []struct{ start, own, other string }{
			{bunWebWrangler, bunWebWorkerd, bunMCPWorkerd},
			{bunMCPWrangler, bunMCPWorkerd, bunWebWorkerd},
		} {
			reached := make(map[string]bool)
			for node := range bunReach(deps, tc.start) {
				reached[purlOf[node]] = true
			}
			if !reached[tc.own] || !reached[bunPresetPURL] {
				t.Errorf("swap=%v: %s reaches %v, want its preset and %s", swap, tc.start, reached, tc.own)
			}
			if reached[tc.other] {
				t.Errorf("swap=%v: %s reaches %s, the other copy's peer", swap, tc.start, tc.other)
			}
		}
		for _, d := range deps {
			if purlOf[d.Ref] == bunPresetPURL && (d.Scope != "peer" || !d.Optional) {
				t.Errorf("swap=%v: preset edge %+v lost its optional peer metadata", swap, d)
			}
		}
	}
}

// TestBunIdenticalCopiesShareOneNode is the control: copies that reach the same packages stay one node named
// by the PURL, so an ordinary lockfile's graph is unchanged.
func TestBunIdenticalCopiesShareOneNode(t *testing.T) {
	const lock = `{"packages":{
		"a": ["a@1.0.0","",{"dependencies":{"lib":"^1"}}],
		"b": ["b@1.0.0","",{"dependencies":{"lib":"^1"}}],
		"lib": ["lib@1.0.0","",{"dependencies":{"leaf":"^1"}}],
		"b/lib": ["lib@1.0.0","",{"dependencies":{"leaf":"^1"}}],
		"leaf": ["leaf@1.0.0","",{}]
	}}`
	comps, deps, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 4 {
		t.Fatalf("components = %d, want 4: %+v", len(comps), comps)
	}
	for _, c := range comps {
		if c.DependencyRef != "" {
			t.Errorf("%s got a split node %q although its copies agree", c.PURL, c.DependencyRef)
		}
	}
	var edges []string
	for _, d := range deps {
		for _, to := range d.DependsOn {
			edges = append(edges, d.Ref+" -> "+to)
		}
	}
	slices.Sort(edges)
	want := []string{
		"pkg:npm/a@1.0.0 -> pkg:npm/lib@1.0.0",
		"pkg:npm/b@1.0.0 -> pkg:npm/lib@1.0.0",
		"pkg:npm/lib@1.0.0 -> pkg:npm/leaf@1.0.0",
	}
	if !slices.Equal(edges, want) {
		t.Errorf("edges = %v, want %v", edges, want)
	}
}

// TestBunCopiesSplitByWhatTheirChildrenReach covers copies whose direct children carry the same PURL but
// reach different packages one level down.
func TestBunCopiesSplitByWhatTheirChildrenReach(t *testing.T) {
	const lock = `{"packages":{
		"top": ["top@1.0.0","",{"dependencies":{"mid":"^1"}}],
		"mid": ["mid@1.0.0","",{"dependencies":{"leaf":"^1"}}],
		"leaf": ["leaf@1.0.0","",{}],
		"other": ["other@1.0.0","",{"dependencies":{"mid":"^1"}}],
		"other/mid": ["mid@1.0.0","",{"dependencies":{"leaf":"^1"}}],
		"other/mid/leaf": ["leaf@2.0.0","",{}]
	}}`
	comps, deps, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatal(err)
	}
	purlOf, nodesOf := bunRefOf(t, comps)
	if len(nodesOf["pkg:npm/mid@1.0.0"]) != 2 {
		t.Fatalf("mid nodes = %v, want two copies", nodesOf["pkg:npm/mid@1.0.0"])
	}
	for start, forbidden := range map[string]string{
		"pkg:npm/top@1.0.0":   "pkg:npm/leaf@2.0.0",
		"pkg:npm/other@1.0.0": "pkg:npm/leaf@1.0.0",
	} {
		for node := range bunReach(deps, start) {
			if purlOf[node] == forbidden {
				t.Errorf("%s reaches %s through a merged copy", start, forbidden)
			}
		}
	}
}

// bunCopyChainLock installs a chain of n packages twice, hoisted and under z. Only the last nested package
// sees a different leaf, so each refinement pass separates one more link of the nested chain.
func bunCopyChainLock(n int) string {
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":1,"packages":{"leaf":["leaf@1.0.0","",{}],"z":["z@1.0.0","",{}],"z/leaf":["leaf@2.0.0","",{}]`)
	for i := 0; i < n; i++ {
		deps := `{"leaf":"*"}`
		if i+1 < n {
			deps = `{"p` + strconv.Itoa(i+1) + `":"*"}`
		}
		name := "p" + strconv.Itoa(i)
		for _, key := range []string{name, "z/" + name} {
			b.WriteString(`,"` + key + `":["` + name + `@1.0.0","",{"dependencies":` + deps + `}]`)
		}
	}
	b.WriteString("}}")
	return b.String()
}

func TestBunCopyChainFallsBackWithinBudget(t *testing.T) {
	notes := &producerNotes{}
	ctx := withProducerNotes(context.Background(), notes)
	components, deps, err := Bun{}.Parse(ctx, ParseInput{Path: "bun.lock", Content: []byte(bunCopyChainLock(3000))})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range components {
		if c.DependencyRef != "" {
			t.Fatalf("a chain past the comparison budget must keep one node per version, got %s", c.DependencyRef)
		}
	}
	if len(components) != 3003 || len(deps) == 0 {
		t.Fatalf("components = %d, dependencies = %d", len(components), len(deps))
	}
	if !slices.ContainsFunc(notes.list, func(note string) bool { return strings.Contains(note, "too many to compare") }) {
		t.Fatalf("the fallback must be noted, got %v", notes.list)
	}

	// A short chain stays within the budget and is split exactly.
	components, _, err = Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(bunCopyChainLock(20))})
	if err != nil {
		t.Fatal(err)
	}
	split := 0
	for _, c := range components {
		if c.DependencyRef != "" {
			split++
		}
	}
	if split != 2*20 {
		t.Fatalf("a short chain must split both copies of every link, got %d split nodes", split)
	}
}
