package migrations

import (
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"testing"
)

// historicalGaps lists the version gaps already shipped before this guard. Goose applies migrations
// in order without allowing a lower version after a higher one (goose.UpContext with out-of-order
// migrations disabled), so a shipped gap can never be filled. The list may only shrink.
var historicalGaps = map[int]int{
	186: 190,
	203: 205,
	206: 208,
	235: 237,
}

var migrationName = regexp.MustCompile(`^([0-9]+)_[a-z0-9_]+\.sql$`)

// TestMigrationVersionsLeaveNoNewGap refuses a migration numbered past an unreleased one. A database
// migrated to the higher version first refuses the lower one later with "found N missing migrations
// before current version", so a later migration must land after every lower number it skips.
func TestMigrationVersionsLeaveNoNewGap(t *testing.T) {
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]string{}
	versions := make([]int, 0, len(entries))
	for _, entry := range entries {
		m := migrationName.FindStringSubmatch(entry.Name())
		if m == nil {
			t.Fatalf("migration %q does not match NNNN_name.sql", entry.Name())
		}
		version, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatal(err)
		}
		if other, dup := seen[version]; dup {
			t.Fatalf("migration version %d is used by %s and %s", version, other, entry.Name())
		}
		seen[version] = entry.Name()
		versions = append(versions, version)
	}
	sort.Ints(versions)
	for i := 1; i < len(versions); i++ {
		prev, next := versions[i-1], versions[i]
		if next == prev+1 {
			continue
		}
		if historicalGaps[prev] == next {
			continue
		}
		t.Errorf("migration %s follows %s with versions %d..%d missing; land the lower-numbered migrations first or renumber this unreleased file",
			seen[next], seen[prev], prev+1, next-1)
	}
}
