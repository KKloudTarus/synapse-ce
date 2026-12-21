package telemetry

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
)

func TestMustNotShedClassesMatchesMustNotShed(t *testing.T) {
	got := map[detection.Class]bool{}
	for _, c := range MustNotShedClasses() {
		if got[c] {
			t.Fatalf("class %s listed twice", c)
		}
		got[c] = true
	}
	for _, c := range detection.Classes() {
		if got[c] != MustNotShed(c) {
			t.Errorf("class %s: listed=%v, MustNotShed=%v", c, got[c], MustNotShed(c))
		}
	}
	if !got[detection.ClassPrivilege] || !got[detection.ClassFile] {
		t.Errorf("MustNotShedClasses() = %v, want privilege and file included", MustNotShedClasses())
	}
}
