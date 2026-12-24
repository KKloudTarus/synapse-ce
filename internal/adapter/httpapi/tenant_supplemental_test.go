package httpapi

import (
	"encoding/csv"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Historical assessment data, recorded at the commits named in the fixture files. It is
// deliberately never converted to live harness observations or ratchet credit.
func reconcileSupplemental(rows [][]string, denominator int) error {
	seen := map[string]bool{}
	origins := map[string]int{}
	measured, pairs, measuredInventory := 0, 0, 0
	outstanding := map[string]bool{
		"POST /api/v1/engagements/{id}/dast/proposals":                                           false,
		"POST /api/v1/engagements/{id}/dast/proposals/{aid}/run":                                 false,
		"POST /api/v1/engagements/{id}/judgments/{jid}/runtime-verification/proposals/{aid}/run": false,
	}
	for _, row := range rows {
		if len(row) != 4 {
			return fmt.Errorf("invalid row: %v", row)
		}
		route, origin, evidence := row[0], row[1], row[2]
		if seen[route] {
			return fmt.Errorf("duplicate route %s", route)
		}
		seen[route] = true
		switch origin {
		case "inventory", "writes", "both":
			origins[origin]++
		default:
			return fmt.Errorf("unknown category %q", origin)
		}
		n, err := strconv.Atoi(row[3])
		if err != nil {
			return err
		}
		switch evidence {
		case "read", "stored effect", "preview":
			if n != 6 && n != 12 {
				return fmt.Errorf("invalid observation count for %s", route)
			}
			measured++
			if origin != "writes" {
				measuredInventory++
			}
		case "-":
			if _, ok := outstanding[route]; !ok || n != 0 {
				return fmt.Errorf("unexpected unmeasured route %s", route)
			}
			outstanding[route] = true
		default:
			return fmt.Errorf("unknown evidence %q", evidence)
		}
		pairs += n
	}
	for route, present := range outstanding {
		if !present {
			return fmt.Errorf("missing outstanding route %s", route)
		}
	}
	if len(seen) != 91 || measured != 88 || pairs != 540 || origins["inventory"]+origins["both"] != 79 || origins["writes"]+origins["both"] != 43 || origins["both"] != 31 {
		return fmt.Errorf("wrong totals: routes=%d measured=%d pairs=%d origins=%v", len(seen), measured, pairs, origins)
	}
	inventoryGaps := origins["inventory"] + origins["both"]
	if denominator-inventoryGaps != 222 {
		return fmt.Errorf("historical relation: %d - %d inventory gaps != 222 credited routes", denominator, inventoryGaps)
	}
	// Historical reconciliation: 77 of 79 inventory gaps have evidence;
	// 222 + 77 = 299 stays within 301. Writes-only routes already had credit.
	if 222+measuredInventory > denominator {
		return fmt.Errorf("historical evidence exceeds inventory: 222 + %d > %d", measuredInventory, denominator)
	}
	return nil
}

func supplementalRows(t *testing.T) [][]string {
	t.Helper()
	data, err := os.ReadFile("testdata/tenant_supplemental_8182c72e.csv")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rows[0], []string{"route", "gap_origin", "evidence", "observations"}) {
		t.Fatal("unexpected fixture header")
	}
	return rows[1:]
}

func TestSupplementalHistoricalReconciliation(t *testing.T) {
	rows := supplementalRows(t)
	if err := reconcileSupplemental(rows, 301); err != nil {
		t.Fatal(err)
	}
	registered := map[string]bool{}
	for _, r := range registeredRoutes(t) {
		registered[r.Pattern] = true
	}
	var absent []string
	for _, row := range rows {
		if !registered[row[0]] {
			absent = append(absent, row[0])
		}
	}
	sort.Strings(absent)
	var wantAbsent []string // No historical routes are absent on current main.
	if !reflect.DeepEqual(absent, wantAbsent) {
		t.Fatalf("historical routes absent or renamed: %v; review route changes and update wantAbsent explicitly, preserving the historical fixture", absent)
	}

}

func TestSupplementalRejectsMutations(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"duplicate", "duplicate route POST /api/v1/agents/{id}/revoke"},
		{"category", `unknown category "unknown"`},
		{"evidence", `unknown evidence "unknown"`},
		{"total", "wrong totals: routes=91 measured=88 pairs=546 origins=map[both:31 inventory:48 writes:12]"},
		{"denominator", "historical relation: 392 - 79 inventory gaps != 222 credited routes"},
		{"outstanding", "missing outstanding route POST /api/v1/engagements/{id}/dast/proposals"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := supplementalRows(t)
			denominator := 301
			switch tc.name {
			case "duplicate":
				rows = append(rows, append([]string(nil), rows[0]...))
			case "category":
				rows[0][1] = "unknown"
			case "evidence":
				rows[0][2] = "unknown"
			case "total":
				rows[0][3] = "12"
			case "denominator":
				denominator += 91
			case "outstanding":
				for i, row := range rows {
					if row[2] == "-" {
						rows = append(rows[:i], rows[i+1:]...)
						break
					}
				}
			}
			if err := reconcileSupplemental(rows, denominator); err == nil || err.Error() != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// Later owner evidence is recorded independently, in three rounds per route.
// A queued runtime-verification run is an owner status, not a verification result.
func TestSupplementalLaterEvidence(t *testing.T) {
	data, err := os.ReadFile("testdata/tenant_supplemental_80da2745.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 5 {
		t.Fatalf("want exactly three later evidence rows, got %d", len(lines)-2)
	}
	want := []string{
		"202 | 1 pending approval | 404, nothing stored",
		"200 | 17 evidence records | 404, nothing stored, no request to the target",
		"202 | 1 queued run | 404, nothing stored",
	}
	var routes []string
	for _, row := range supplementalRows(t) {
		if row[2] == "-" {
			routes = append(routes, row[0])
		}
	}
	for i, route := range routes {
		expected := "| `" + route + "` | " + want[i] + " |"
		if strings.TrimSpace(lines[i+2]) != expected {
			t.Errorf("80da2745 evidence differs: %s", lines[i+2])
		}
	}
}
