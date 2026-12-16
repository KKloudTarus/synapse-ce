package callgraph

import "sort"

// RootKind explains why a symbol is an entrypoint. A Go builder marks every first-party exported symbol as a
// root so a library's public surface is never reported unreachable, but that conservative set says nothing
// about what an executable actually runs. The kind keeps the two apart: only program_main and program_init
// are executable entry evidence; the other kinds belong to the library view.
type RootKind string

const (
	// RootProgramMain is func main of a package main: the runtime enters the program here.
	RootProgramMain RootKind = "program_main"
	// RootProgramInit is an initializer of a package main (the synthesized init and each source func init).
	// The runtime runs it before main, and it calls the initializers of every package the program imports.
	RootProgramInit RootKind = "program_init"
	// RootPackageInit is an initializer of a non-main package. It runs only when a program imports the
	// package, so it is executable only when an executable root reaches it.
	RootPackageInit RootKind = "package_init"
	// RootRouteHandler is a function registered on an HTTP router. It runs only when the registration runs.
	RootRouteHandler RootKind = "route_handler"
	// RootExportedAPI is an exported first-party function or method: a caller outside the analyzed module may
	// call it, so the library view keeps it as a root even when no program in the module calls it.
	RootExportedAPI RootKind = "exported_api"
	// RootUnclassified is reported for an entrypoint the builder gave no kind (an older producer, or a
	// builder that does not classify roots). It is never executable evidence.
	RootUnclassified RootKind = "unclassified"
)

// rootKindRank orders kinds by strength of entry evidence; when one symbol qualifies for several kinds the
// lowest rank wins, so an exported route handler is reported as a route handler.
var rootKindRank = map[RootKind]int{
	RootProgramMain:  0,
	RootProgramInit:  1,
	RootPackageInit:  2,
	RootRouteHandler: 3,
	RootExportedAPI:  4,
}

// Valid reports whether k is a kind a builder may emit. RootUnclassified is a read-side default, not a
// producer value.
func (k RootKind) Valid() bool {
	_, ok := rootKindRank[k]
	return ok
}

// Executable reports whether k is executable entry evidence on its own.
func (k RootKind) Executable() bool {
	return k == RootProgramMain || k == RootProgramInit
}

// Reason is the fixed explanation shown with a path that starts at a root of this kind.
func (k RootKind) Reason() string {
	switch k {
	case RootProgramMain:
		return "program entry point (func main)"
	case RootProgramInit:
		return "program initializer (runs before main)"
	case RootPackageInit:
		return "package initializer (runs only if a program imports the package)"
	case RootRouteHandler:
		return "registered HTTP route handler"
	case RootExportedAPI:
		return "exported library symbol (callable by code outside the analyzed module)"
	default:
		return "entrypoint with no recorded root kind"
	}
}

// Stronger reports whether k is stronger entry evidence than other. An invalid kind is never stronger.
func (k RootKind) Stronger(other RootKind) bool {
	rk, ok := rootKindRank[k]
	if !ok {
		return false
	}
	ro, ok := rootKindRank[other]
	return !ok || rk < ro
}

// ExecutableView says whether the graph can support an executable-path claim.
type ExecutableView string

const (
	// ExecutableViewUnclassified: no executable root is known and at least one declared root has no usable
	// kind (the builder recorded none, or recorded a value the reader does not recognize), so an executable
	// root may still exist among them. No executable claim is made.
	ExecutableViewUnclassified ExecutableView = "unclassified"
	// ExecutableViewUnavailable: every declared root is classified and none is executable (a library-only
	// module, or a program whose main package failed to load). No executable claim is made.
	ExecutableViewUnavailable ExecutableView = "unavailable"
	// ExecutableViewAvailable: at least one executable root exists; ExecutablePathTo answers from it.
	ExecutableViewAvailable ExecutableView = "available"
)

// RootKindOf returns the recorded kind of an entrypoint, or RootUnclassified when the graph carries none for
// it (or the recorded value is not a valid kind).
func (g Graph) RootKindOf(entry string) RootKind {
	if k, ok := g.RootKinds[entry]; ok && k.Valid() {
		return k
	}
	return RootUnclassified
}

// ExecutableRoots returns the entrypoints whose kind is executable, sorted so the executable view does not
// depend on the order a builder listed its entrypoints in.
func (g Graph) ExecutableRoots() []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range g.Entrypoints {
		if e == "" || seen[e] || !g.RootKindOf(e).Executable() {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// ExecutableView reports whether the graph can support executable-path claims. One known executable root
// makes the view available. Otherwise the view is unavailable only when every declared root carries a
// usable kind: a single classified export does not establish that the unclassified roots beside it are
// non-executable, so any unclassified root keeps the view unclassified.
func (g Graph) ExecutableView() ExecutableView {
	if len(g.ExecutableRoots()) > 0 {
		return ExecutableViewAvailable
	}
	declared := false
	for _, e := range g.Entrypoints {
		if e == "" {
			continue
		}
		declared = true
		if g.RootKindOf(e) == RootUnclassified {
			return ExecutableViewUnclassified
		}
	}
	if !declared {
		return ExecutableViewUnclassified
	}
	return ExecutableViewUnavailable
}

// ExecutablePathTo returns a shortest call path to target that starts at an executable root, or nil when no
// executable root reaches it (including when the executable view is not available). Unlike PathTo it never
// starts at an exported library symbol, so a symbol only an uncalled export reaches has no executable path.
// Roots are tried in sorted order, so equal-length paths resolve the same way for any entrypoint order.
func (g Graph) ExecutablePathTo(target string) []string {
	return pathFrom(g.adjacency(), g.ExecutableRoots(), target)
}
