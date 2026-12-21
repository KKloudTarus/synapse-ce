package httpapi

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every route on the human plane must pass the authorization chokepoint. The one class of defect
// this catches is the one that shipped: a route registered directly against the mux, with no
// authz wrapper, because the handler "obviously" only returns the caller's own data. An inventory
// test is the cheap guard, since the hostile harness can only cover routes someone remembered to
// add to its table.
//
// publicRoutePatterns are the deliberate unauthenticated exceptions: liveness and readiness
// probes, and the OIDC login redirect, callback and session probe, which run before any principal
// exists. Adding to this list is a security decision, so it lives here in one visible place. The
// consent gate, the identity echo and logout are not public: they need an authenticated principal
// (rt.authenticated or rt.recoverable) but no role.
var publicRoutePatterns = map[string]string{
	"GET /healthz":                                   "liveness probe, documented as unauthenticated",
	"GET /readyz":                                    "readiness probe, documented as unauthenticated",
	"GET /api/auth/oidc/login":                       "starts the login redirect, before any principal exists",
	"GET /api/auth/oidc/callback":                    "completes the login redirect, before any principal exists",
	"GET /api/auth/session":                          "session probe the dashboard calls on every page; answers unauthenticated itself",
	"GET /api/auth/enterprise/context":               "deployment-defined approved login choices",
	"POST /api/auth/enterprise/begin":                "caller-bound purpose and protocol state before login",
	"GET /api/auth/enterprise/callback":              "one-use caller-bound protocol callback",
	"POST /api/auth/enterprise/recovery":             "exact one-use emergency activation, rate bounded",
	"POST /api/auth/enterprise/switch":               "exact source/CSRF response recovery before authenticating revoked source; fresh commands authenticate internally",
	"POST /api/auth/enterprise/invitation":           "exact typed invitation code and caller-bound approved destination protocol",
	"GET /api/auth/enterprise/invitation/pending":    "only a boolean for a sealed caller-bound pending mailbox proof",
	"POST /api/auth/enterprise/invitation/challenge": "sealed verified invitation context plus bound one-time mailbox proof",
}

// registeredRoutes parses router.go into the routes it actually registers. Parsing rather than
// matching text is what makes the guards below hard to fool: a registration written across several
// lines, one built with mux.Handle, or a line that merely mentions rt.authz in a comment all read
// correctly, and a form the parser does not model is a failure rather than a silent skip. The outer
// mux Router.Handler builds is left out here: TestEveryNonHumanRouteHasAReasonedEntry reads it.
func registeredRoutes(t *testing.T) []RouteRegistration {
	t.Helper()
	routes, _ := routerRegistrations(t)
	if len(routes) < 100 {
		t.Fatalf("found %d route registrations; the inventory is no longer reading the route table", len(routes))
	}
	return routes
}

// TestEveryHumanRouteGoesThroughAuthz walks the route table in router.go and fails for any route
// that is not guarded by one of the authorization guards (each calls authz.Decide), unless it is
// listed above as a deliberate public exception.
func TestEveryHumanRouteGoesThroughAuthz(t *testing.T) {
	var unguarded []string
	for _, route := range registeredRoutes(t) {
		if route.Class(publicSet()) != RouteUnclassified {
			continue
		}
		unguarded = append(unguarded, fmt.Sprintf("%s (router.go:%d, outermost wrapper %q)", route.Pattern, route.Line, route.Guard))
	}
	sort.Strings(unguarded)
	for _, route := range unguarded {
		t.Errorf("route %s is registered without an authorization guard and is not a documented public route", route)
	}
}

func publicSet() map[string]bool {
	out := make(map[string]bool, len(publicRoutePatterns))
	for pattern := range publicRoutePatterns {
		out[pattern] = true
	}
	return out
}

// TestPublicRouteExceptionsAreAllRegistered keeps the exception list honest in both directions: an
// entry that matches no real route is a stale exemption that would hide the next unguarded route,
// and an entry for a route that IS wrapped in rt.authz is an exemption nobody needs.
func TestPublicRouteExceptionsAreAllRegistered(t *testing.T) {
	registered := map[string]RouteRegistration{}
	for _, route := range allHumanRoutes(t) {
		registered[route.Pattern] = route
	}
	for pattern := range publicRoutePatterns {
		route, ok := registered[pattern]
		if !ok {
			t.Errorf("public-route exception %q matches no registered route; remove the stale exemption", pattern)
			continue
		}
		if route.Guard != "" {
			t.Errorf("public-route exception %q is in fact wrapped in %s; remove the exemption rather than leaving it to cover a future route", pattern, route.Guard)
		}
	}
}

// TestTenantScopedRoutesAreCoveredByTheHostileHarness reports how much of the tenant-scoped
// surface the cross-tenant harness actually proves, so the gap is visible and cannot grow.
//
// Coverage is measured on the WHOLE pattern with its parameters filled in, not on the fixed prefix
// before the first parameter. Measuring the prefix counts every route under /api/v1/engagements as
// covered the moment the harness mentions any engagement path once, so the number rises with each
// new route and the guard can never fire for the case it exists to catch.
//
// A route earns credit only with a completed owner outcome: a read whose owned result the
// generated sweep asserts (a seed declares that the route serves tenantA its own data, and the sweep
// fails by name when it does not), or a write whose stored effect the write sweep reads back
// (harnessWriteStoredEffect: tenantA's own write changed what tenantA's GET of that path, or its
// nearest parent, returns). Both sweeps also send tenantB's request for the same path, so every
// credited route carries its unrelated-tenant check. A write that only answered tenantA with a
// success shows a status, not a stored effect, and stays unmeasured. A request
// the harness merely sends does not earn credit: a cross-tenant denial, an absent-object control or
// a request the owner's role is refused proves the guard turns something away, not that the owner's
// operation completed. Those are reported as their own categories and stay unmeasured.
func TestTenantScopedRoutesAreCoveredByTheHostileHarness(t *testing.T) {
	harness := harnessSource(t)

	tenantScoped := map[string]bool{}
	for _, route := range registeredRoutes(t) {
		// A route that names one tenant's resource by id carries that tenant's data when the id is
		// guessed or copied, which is exactly what the harness exists to reject.
		if isTenantScopedPattern(route.Pattern) {
			tenantScoped[route.Pattern] = true
		}
	}
	if len(tenantScoped) == 0 {
		t.Fatal("found no tenant-scoped routes; the inventory is no longer reading the route table")
	}

	var observations []harnessObservation
	// Owner outcomes: the reads the generated sweep proves serve tenantA its own data, and the writes
	// the write sweep proves. A route listed as unaddressable cannot also be declared as serving: the
	// sweep fails on that contradiction, so nothing here credits a route the sweep never reached.
	for route := range harnessExpectedRoutes() {
		observations = append(observations, harnessObservation{route: route, kind: harnessOwnerOutcome})
	}
	for _, route := range harnessWriteStoredEffect {
		observations = append(observations, harnessObservation{route: route, kind: harnessOwnerOutcome})
	}
	// A proven write without a read-back effect shows that tenantA's request succeeded, not what it
	// stored, so it is an owner status. A foreign success shown to leave tenantA's record unchanged
	// is an unrelated-tenant check: tenantA's own write was never sent.
	for _, route := range harnessWriteProven {
		observations = append(observations, harnessObservation{route: route, kind: harnessOwnerStatusOnly})
	}
	for route := range harnessWriteForeignNoEffect {
		observations = append(observations, harnessObservation{route: route, kind: harnessForeignCheck})
	}
	// Unrelated-tenant checks: every route the generated sweep addresses gets a tenantB probe.
	for _, route := range tenantScopedGETRoutes(t) {
		if _, listed := harnessKnownUnaddressable[route]; listed {
			continue
		}
		if concreteHarnessPath(route) != "" {
			observations = append(observations, harnessObservation{route: route, kind: harnessForeignCheck})
		}
	}
	// The hand-written case table: each row names the caller's tenant and the status it expects.
	rows := harnessCaseRows(harness)
	if len(rows) < 40 {
		t.Fatalf("read %d hand-written harness cases; the case table is no longer being parsed", len(rows))
	}
	for _, row := range rows {
		for pattern := range tenantScoped {
			method, path, _ := strings.Cut(pattern, " ")
			if row.method == method && patternMatcher(path).MatchString(row.path) {
				observations = append(observations, harnessObservation{route: pattern, kind: row.kind()})
			}
		}
	}

	ledger := reconcileHarnessCoverage(tenantScoped, observations)

	// The honest measurement under the owner-outcome rule. The earlier count credited any request
	// the harness source mentioned, including cross-tenant denials, requests the owner's role is
	// refused and writes that only answered tenantA with a success. The ratchet may only improve:
	// raise the floor when you add coverage, never lower it.
	const minimumCovered = 179
	if len(ledger.credited) < minimumCovered {
		t.Errorf("hostile harness proves an owner outcome on %d of %d tenant-scoped routes, below the ratchet of %d; add cases rather than lowering the floor.\nUnmeasured:\n  %s",
			len(ledger.credited), len(tenantScoped), minimumCovered, strings.Join(ledger.unmeasured(), "\n  "))
	}
	t.Logf("hostile harness proves an owner outcome on %d of %d tenant-scoped routes; %d unmeasured", len(ledger.credited), len(tenantScoped), len(ledger.unmeasured()))
	t.Logf("unmeasured with only an unrelated-tenant check (%d):\n  %s", len(ledger.foreignOnly), strings.Join(ledger.foreignOnly, "\n  "))
	t.Logf("unmeasured with only an absent-object control (%d):\n  %s", len(ledger.absentOnly), strings.Join(ledger.absentOnly, "\n  "))
	t.Logf("unmeasured with only an owner success status, no owned result or stored effect (%d):\n  %s", len(ledger.statusOnly), strings.Join(ledger.statusOnly, "\n  "))
	t.Logf("unmeasured with only requests the caller is refused (%d):\n  %s", len(ledger.rejectedOnly), strings.Join(ledger.rejectedOnly, "\n  "))
	t.Logf("unmeasured with no observation (%d)", len(ledger.unobserved))
}

// harnessObservationKind is what one harness request shows about a route.
type harnessObservationKind int

const (
	// harnessOwnerOutcome is a completed owner operation: an owned read result or a stored write
	// effect, proven by a sweep that also sent the unrelated tenant's request.
	harnessOwnerOutcome harnessObservationKind = iota
	// harnessForeignCheck is an unrelated tenant turned away from the owner's path.
	harnessForeignCheck
	// harnessAbsentControl is the owner's own tenant asking for an object that does not exist.
	harnessAbsentControl
	// harnessRejected is a request the caller's role or authentication is refused. It shows the
	// authorization guard, not tenant isolation, and never earns owner credit.
	harnessRejected
	// harnessOwnerStatusOnly is an owner request expected to succeed whose result the case table
	// does not inspect. A status alone does not show the owned result, so it earns no credit.
	harnessOwnerStatusOnly
)

type harnessObservation struct {
	route string
	kind  harnessObservationKind
}

// harnessCoverageLedger splits the tenant-scoped routes by the strongest evidence the harness holds
// for each. Every route lands in exactly one list, so the lists add up to the inventory and no
// observation source adds a denominator of its own.
type harnessCoverageLedger struct {
	credited, foreignOnly, absentOnly, statusOnly, rejectedOnly, unobserved []string
}

func (l harnessCoverageLedger) unmeasured() []string {
	out := make([]string, 0, len(l.foreignOnly)+len(l.absentOnly)+len(l.statusOnly)+len(l.rejectedOnly)+len(l.unobserved))
	out = append(out, l.foreignOnly...)
	out = append(out, l.absentOnly...)
	out = append(out, l.statusOnly...)
	out = append(out, l.rejectedOnly...)
	out = append(out, l.unobserved...)
	sort.Strings(out)
	return out
}

// reconcileHarnessCoverage credits a route once when it holds an owner outcome. Observations are
// collected per route as a set, so a route observed twice, by two sweeps or by a sweep and the case
// table, counts once, and an observation for a route outside the inventory is ignored. A route
// without an owner outcome is filed under its strongest remaining evidence: an unrelated-tenant
// check, then an absent-object control, then an owner status without a result, then a refused
// request.
func reconcileHarnessCoverage(inventory map[string]bool, observations []harnessObservation) harnessCoverageLedger {
	seen := map[string]map[harnessObservationKind]bool{}
	for _, obs := range observations {
		if !inventory[obs.route] {
			continue
		}
		if seen[obs.route] == nil {
			seen[obs.route] = map[harnessObservationKind]bool{}
		}
		seen[obs.route][obs.kind] = true
	}
	var ledger harnessCoverageLedger
	for route := range inventory {
		kinds := seen[route]
		switch {
		case kinds[harnessOwnerOutcome]:
			ledger.credited = append(ledger.credited, route)
		case kinds[harnessForeignCheck]:
			ledger.foreignOnly = append(ledger.foreignOnly, route)
		case kinds[harnessAbsentControl]:
			ledger.absentOnly = append(ledger.absentOnly, route)
		case kinds[harnessOwnerStatusOnly]:
			ledger.statusOnly = append(ledger.statusOnly, route)
		case kinds[harnessRejected]:
			ledger.rejectedOnly = append(ledger.rejectedOnly, route)
		default:
			ledger.unobserved = append(ledger.unobserved, route)
		}
	}
	for _, list := range [][]string{ledger.credited, ledger.foreignOnly, ledger.absentOnly, ledger.statusOnly, ledger.rejectedOnly, ledger.unobserved} {
		sort.Strings(list)
	}
	return ledger
}

// harnessCaseRow is one row of the hand-written case table in TestHostileHarness.
type harnessCaseRow struct {
	tenant, method, path, status string
}

// kind classifies a row by the caller's tenant and the status it expects. The fixture's owner
// tenant is tenantA; any other named tenant is the unrelated one.
func (r harnessCaseRow) kind() harnessObservationKind {
	owner := r.tenant == "tenantA"
	switch {
	case owner && harnessSuccessStatus(r.status):
		return harnessOwnerStatusOnly
	case owner && r.status == "NotFound":
		return harnessAbsentControl
	case !owner && r.tenant != "" && (r.status == "NotFound" || r.status == "Forbidden"):
		return harnessForeignCheck
	default:
		return harnessRejected
	}
}

// harnessSuccessStatus reports whether an http.StatusX name the case table uses is a 2xx status.
func harnessSuccessStatus(name string) bool {
	switch name {
	case "OK", "Created", "Accepted", "NoContent":
		return true
	}
	return false
}

// harnessCaseRowPattern matches a case table row:
// {"name", "role", "tenant", authed, http.MethodX, "/path", http.StatusY}.
var harnessCaseRowPattern = regexp.MustCompile(`\{"[^"]*",\s*"(\w*)",\s*"(\w*)",\s*(?:true|false),\s*http\.Method(\w+),\s*"(/[^"]*)",\s*http\.Status(\w+)\}`)

func harnessCaseRows(source string) []harnessCaseRow {
	var rows []harnessCaseRow
	for _, m := range harnessCaseRowPattern.FindAllStringSubmatch(source, -1) {
		rows = append(rows, harnessCaseRow{tenant: m[2], method: strings.ToUpper(m[3]), path: m[4], status: m[5]})
	}
	return rows
}

// patternMatcher turns a ServeMux pattern into a matcher for the concrete paths the harness sends.
// A {name} segment matches one path segment; a {name...} wildcard matches the rest of the path.
func patternMatcher(path string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for {
		open := strings.Index(path, "{")
		if open < 0 {
			b.WriteString(regexp.QuoteMeta(path))
			break
		}
		closeAt := strings.Index(path[open:], "}")
		if closeAt < 0 {
			b.WriteString(regexp.QuoteMeta(path))
			break
		}
		b.WriteString(regexp.QuoteMeta(path[:open]))
		if strings.HasSuffix(path[open:open+closeAt], "...") {
			b.WriteString(".+")
		} else {
			b.WriteString("[^/]+")
		}
		path = path[open+closeAt+1:]
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
