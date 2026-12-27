package advisory

import (
	"fmt"
	"testing"
)

// The previous owner has many aliases. Most disappear, but one still has
// its own observation and another is reachable only through stale ownership.
func TestConnectedGroupsExpandEachOwnerOnce(t *testing.T) {
	const n = 128
	aliases := []string{"C", "STALE"}
	for i := range n {
		aliases = append(aliases, fmt.Sprintf("A-%03d", i))
	}
	rows := 0
	reads := map[string]int{}
	observations := func(ids []string) ([]Observation, error) {
		id := ids[0]
		reads[id]++
		switch id {
		case "C", "STALE", "A-000":
			return []Observation{{Advisory: Advisory{ID: id}}}, nil
		}
		return nil, nil
	}
	owners := func(ids []string) (map[string]string, error) {
		held := map[string]string{}
		for _, name := range ids {
			held[name] = "C"
			rows++
		}
		return held, nil
	}
	expand := func(ids []string) ([]string, error) {
		if len(ids) != 1 || ids[0] != "C" {
			t.Fatalf("expanding %v", ids)
		}
		rows += len(aliases)
		return aliases, nil
	}
	groups, abandoned, err := ConnectedGroups([]string{"C"}, aliases[2:], observations, owners, expand)
	if err != nil || len(groups) != 3 || len(abandoned) != 0 {
		t.Fatalf("groups=%v abandoned=%v err=%v", groups, abandoned, err)
	}
	for _, id := range aliases {
		if reads[id] != 1 {
			t.Errorf("read %s %d times", id, reads[id])
		}
	}
	if rows != 2*len(aliases) {
		t.Fatalf("read %d alias rows for %d names", rows, len(aliases))
	}
}
