package jvmreach

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
)

// scanDispatch is the reference definition of virtual dispatch: every known class is tested against
// the owner and resolved through its superclasses. The indexed resolution must equal it.
func scanDispatch(g *methodGraph, c callSite, pointsTo bool) []string {
	isSubtype := func(typ, want string) bool {
		seen := map[string]bool{}
		for queue := []string{typ}; len(queue) > 0; {
			cur := queue[len(queue)-1]
			queue = queue[:len(queue)-1]
			if cur == want {
				return true
			}
			if cur == "" || seen[cur] {
				continue
			}
			seen[cur] = true
			if cls := g.classes[cur]; cls != nil {
				queue = append(append(queue, cls.super), cls.interfaces...)
			}
		}
		return false
	}
	declared := func(typ string) string {
		if cls := g.classes[typ]; cls != nil && cls.methods[methodSig(c.name, c.desc)] != nil {
			return fullMethodKey(typ, c.name, c.desc)
		}
		return ""
	}
	selected := func(typ string) string {
		for seen := map[string]bool{}; !seen[typ] && g.classes[typ] != nil; typ = g.classes[typ].super {
			if key := declared(typ); key != "" {
				return key
			}
			seen[typ] = true
		}
		return ""
	}
	if c.opcode == 0xb8 || c.opcode == 0xb7 {
		return uniqueSorted([]string{declared(c.owner)})
	}
	if pointsTo && !c.receiverUnknown {
		var narrowed []string
		known := true
		for _, typ := range c.receiverTypes {
			if isSubtype(typ, c.owner) {
				key := selected(typ)
				known = known && key != ""
				narrowed = append(narrowed, key)
			}
		}
		if narrowed = uniqueSorted(narrowed); known && len(narrowed) > 0 {
			return narrowed
		}
	}
	out := []string{declared(c.owner)}
	for name := range g.classes {
		if isSubtype(name, c.owner) {
			out = append(out, selected(name))
		}
	}
	return uniqueSorted(out)
}

// randomHierarchy mixes interfaces, abstract classes, overrides and bridge pairs. Any type can name
// a supertype that is missing, and in broken input also itself or one of its subtypes.
func randomHierarchy(rng *rand.Rand, broken bool) *methodGraph {
	g := newMethodGraph()
	n := 2 + rng.Intn(24)
	name := func(i int) string { return fmt.Sprintf("pkg/T%02d", i) }
	super := func(i int) string {
		switch r := rng.Intn(10); {
		case r == 0:
			return "missing/Base"
		case r == 1 || (i == 0 && !broken):
			return "java/lang/Object"
		case broken:
			return []string{name(rng.Intn(n)), ""}[rng.Intn(8)/7]
		default:
			return name(rng.Intn(i))
		}
	}
	names := []string{"run", "get", "put"}
	descs := []string{"()V", "()Ljava/lang/Object;", "()Lpkg/T00;"}
	randomCall := func() callSite {
		c := callSite{
			opcode: []byte{0xb6, 0xb6, 0xb9, 0xb9, 0xb7, 0xb8, 0xba}[rng.Intn(7)],
			owner:  name(rng.Intn(n)), name: names[rng.Intn(3)], desc: descs[rng.Intn(3)],
			receiverUnknown: rng.Intn(2) == 0,
		}
		if rng.Intn(6) == 0 {
			c.owner = []string{"missing/Base", "java/lang/Object", "missing/Unused"}[rng.Intn(3)]
		}
		for range rng.Intn(3) {
			c.receiverTypes = append(c.receiverTypes, name(rng.Intn(n)))
		}
		return c
	}
	for i := range n {
		cls := &classModel{name: name(i), super: super(i), methods: map[string]*methodModel{}}
		for range rng.Intn(3) {
			if iface := super(i); iface != "" {
				cls.interfaces = append(cls.interfaces, iface) // duplicates included
			}
		}
		for range rng.Intn(4) {
			m := &methodModel{owner: cls.name, name: names[rng.Intn(3)], desc: descs[rng.Intn(3)]}
			for range rng.Intn(5) { // none models an abstract method
				m.calls = append(m.calls, randomCall())
			}
			cls.methods[methodSig(m.name, m.desc)] = m
			if i < 3 {
				g.entrypoints = append(g.entrypoints, fullMethodKey(m.owner, m.name, m.desc))
			}
		}
		g.classes[cls.name] = cls
	}
	return g
}

func TestIndexedDispatchMatchesClassScan(t *testing.T) {
	ctx := context.Background()
	edges := 0
	for seed := range int64(1000) {
		g := randomHierarchy(rand.New(rand.NewSource(seed)), seed%2 == 1)
		for _, pointsTo := range []bool{false, true} {
			want := map[string][]string{}
			for _, cls := range g.classes {
				for _, m := range cls.methods {
					var targets []string
					for _, c := range m.calls {
						if c.opcode != 0xba {
							targets = append(targets, scanDispatch(g, c, pointsTo)...)
						}
					}
					if targets = uniqueSorted(targets); len(targets) > 0 {
						want[fullMethodKey(m.owner, m.name, m.desc)] = targets
						edges += len(targets)
					}
				}
			}
			g.edges = map[string][]string{}
			if err := g.buildEdges(ctx, pointsTo); err != nil {
				t.Fatal(err)
			}
			for from, targets := range g.edges {
				if len(targets) == 0 {
					delete(g.edges, from)
				}
			}
			if !reflect.DeepEqual(g.edges, want) {
				t.Fatalf("seed %d pointsTo=%v:\n got %q\nwant %q", seed, pointsTo, g.edges, want)
			}
			gotReached, gotPrev, err := reachableMethods(ctx, g.edges, g.entrypoints)
			if err != nil {
				t.Fatal(err)
			}
			wantReached, wantPrev, err := reachableMethods(ctx, want, g.entrypoints)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotReached, wantReached) || !reflect.DeepEqual(gotPrev, wantPrev) {
				t.Fatalf("seed %d pointsTo=%v: reached methods or paths differ", seed, pointsTo)
			}
		}
	}
	if edges < 5_000 {
		t.Fatalf("only %d edges compared", edges)
	}
}

// countingContext counts cancellation checks, which every hierarchy query makes at least once.
type countingContext struct {
	context.Context
	checks int
}

func (c *countingContext) Err() error {
	c.checks++
	return c.Context.Err()
}

// Checks and allocations measure the work without a clock: a class scan per call multiplies the
// checks by the number of classes, a hierarchy walk per repeated call multiplies both.
func TestVirtualDispatchWorkBound(t *testing.T) {
	const classes, calls = 1000, 1000
	model := func(name, super string, methods ...*methodModel) *classModel {
		cls := &classModel{name: name, super: super, methods: map[string]*methodModel{}}
		for _, m := range methods {
			m.owner = name
			cls.methods[methodSig(m.name, m.desc)] = m
		}
		return cls
	}
	for _, tc := range []struct {
		name  string
		super string
		owner func(call int) string
	}{
		{"one owner with every class below it", "pkg/Base", func(int) string { return "pkg/Base" }},
		{"another owner per call", "java/lang/Object", func(call int) string { return fmt.Sprintf("pkg/C%d", call) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caller := &methodModel{name: "start", desc: "()V"}
			for i := range calls {
				caller.calls = append(caller.calls, callSite{opcode: 0xb6, owner: tc.owner(i), name: "run", desc: "()V", receiverUnknown: true})
			}
			proto := map[string]*classModel{
				"pkg/App":  model("pkg/App", "java/lang/Object", caller),
				"pkg/Base": model("pkg/Base", "java/lang/Object", &methodModel{name: "run", desc: "()V"}),
			}
			for i := range classes {
				name := fmt.Sprintf("pkg/C%d", i)
				proto[name] = model(name, tc.super)
			}
			var checks int
			allocs := testing.AllocsPerRun(1, func() {
				ctx := &countingContext{Context: context.Background()}
				g := newMethodGraph()
				g.classes = proto
				if err := g.buildEdges(ctx, false); err != nil {
					t.Fatal(err)
				}
				checks = ctx.checks
			})
			if limit := 4 * (classes + calls); checks > limit || allocs > float64(limit) {
				t.Fatalf("%d checks and %v allocations for %d classes and %d calls, want at most %d each", checks, allocs, classes, calls, limit)
			}
			t.Logf("%d checks, %v allocations", checks, allocs)
		})
	}
}

// On a chain, each owner has every class below it as a target, so results grow with the square of
// the depth. The cache stops at its ceiling and later calls are still resolved.
func TestVirtualDispatchCacheIsBounded(t *testing.T) {
	const depth = 1100
	name := func(i int) string { return fmt.Sprintf("pkg/C%04d", i) }
	g := newMethodGraph()
	for i := range depth {
		super := "java/lang/Object"
		if i > 0 {
			super = name(i - 1)
		}
		g.classes[name(i)] = &classModel{name: name(i), super: super, interfaces: []string{super, super}, methods: map[string]*methodModel{
			methodSig("run", "()V"): {owner: name(i), name: "run", desc: "()V"},
		}}
	}
	for i := range depth {
		targets, err := g.resolveCall(context.Background(), callSite{opcode: 0xb6, owner: name(i), name: "run", desc: "()V", receiverUnknown: true}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(targets) != depth-i || !slices.IsSorted(targets) {
			t.Fatalf("owner %d: %d targets, want %d in order", i, len(targets), depth-i)
		}
	}
	cached, links := 0, 0
	for _, targets := range g.dispatch {
		cached += len(targets)
	}
	for _, subs := range g.subtypes {
		links += len(subs)
	}
	if cached > maxTier2Edges || len(g.dispatch) == depth {
		t.Fatalf("cache holds %d targets for %d of %d calls", cached, len(g.dispatch), depth)
	}
	if links != depth {
		t.Fatalf("index holds %d links for %d classes", links, depth)
	}
}
