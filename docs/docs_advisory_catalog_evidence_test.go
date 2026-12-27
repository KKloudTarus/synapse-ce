package docs_test

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// TestVersionTableMatchesTheComparators decides each row of the published version table again. A change to a comparator
// has to change the table with it.
func TestVersionTableMatchesTheComparators(t *testing.T) {
	rows, err := csv.NewReader(strings.NewReader(readRepoFile(t, "docs/evidence/advisory-catalog/versions.csv"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if header := strings.Join(rows[0], ","); header != "ecosystem,bound,value,position,version,affected,supported,at_8182c72e" {
		t.Fatalf("header: %s", header)
	}
	answer := map[bool]string{true: "yes", false: "no"}
	positions := map[string]map[string]bool{}
	differ := 0
	for _, row := range rows[1:] {
		ecosystem, bound, value, position, version := row[0], row[1], row[2], row[3], row[4]
		events := []advisory.Event{{Introduced: "0"}}
		switch bound {
		case "introduced":
			events[0].Introduced = value
		case "fixed":
			events = append(events, advisory.Event{Fixed: value})
		case "last_affected":
			events = append(events, advisory.Event{LastAffected: value})
		default:
			t.Fatalf("%v: unknown bound", row)
		}
		ranges := []advisory.Range{{Type: "ECOSYSTEM", Events: events}}
		if got := answer[advisory.Affected(ecosystem, version, ranges, nil)]; got != row[5] {
			t.Errorf("%v: affected %s", row, got)
		}
		if got := answer[advisory.RangesEvaluable(ecosystem, version, ranges)]; got != row[6] {
			t.Errorf("%v: supported %s", row, got)
		}
		if position != "undecided" {
			want := map[string]bool{"introduced": position != "before", "fixed": position == "before", "last_affected": position != "after"}[bound]
			if answer[want] != row[5] {
				t.Errorf("%v: affected %s does not follow from the position", row, row[5])
			}
		}
		if row[5] != row[7] {
			differ++
		}
		key := ecosystem + " " + bound + " " + value
		if positions[key] == nil {
			positions[key] = map[string]bool{}
		}
		positions[key][position] = true
	}
	for key, seen := range positions {
		if !seen["undecided"] && !(seen["before"] && seen["equal"] && seen["after"]) {
			t.Errorf("%s: only %v", key, seen)
		}
	}
	// The README gives both numbers.
	if len(rows)-1 != 213 || differ != 22 {
		t.Errorf("%d rows, %d of them different at the old revision", len(rows)-1, differ)
	}
}
