package gitdiff

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
)

func TestChangedLinesAsFileChanges(t *testing.T) {
	changed := ChangedLines{"b.go": {7: true}, "a.go": {3: true, 1: true, 2: true, 9: true}}
	changes := changed.FileChanges()
	want := []projectanalysis.FileChange{
		{Status: projectanalysis.FileStatusModified, OldPath: "a.go", NewPath: "a.go", Added: []projectanalysis.LineRange{{Start: 1, End: 3}, {Start: 9, End: 9}}},
		{Status: projectanalysis.FileStatusModified, OldPath: "b.go", NewPath: "b.go", Added: []projectanalysis.LineRange{{Start: 7, End: 7}}},
	}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes = %+v, want %+v", changes, want)
	}
	if got := projectanalysis.ChangedLineSet(changes); !reflect.DeepEqual(got, map[string]map[int]bool(changed)) {
		t.Fatalf("the ranges read back as %v, want %v", got, changed)
	}
}
