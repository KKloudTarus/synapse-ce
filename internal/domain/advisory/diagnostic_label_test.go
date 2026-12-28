package advisory

import "testing"

func TestInvalidRecordLabelRestrictsColon(t *testing.T) {
	for id, want := range map[string]string{
		"RHSA-2026:0001":         "RHSA-2026:0001",
		"OSV-123":                "OSV-123",
		"token:private":          "[redacted]",
		"RHSA-2026:private":      "[redacted]",
		"RHSA-2026:0001:private": "[redacted]",
	} {
		if got := InvalidRecordLabel(id); got != want {
			t.Errorf("label for %q = %q, want %q", id, got, want)
		}
	}
}
