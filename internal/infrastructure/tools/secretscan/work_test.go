package secretscan

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Keys inside one long value must not each read the rest of it.
func TestAssignedValuesReadALongRunOnce(t *testing.T) {
	text := strings.Repeat("token=", 5000)
	for name, body := range map[string]string{"ends at a boundary": text, "has no boundary": text + ".",
		"other keys": strings.Repeat("nonce_key=", 5000)} {
		read := 0
		for _, span := range assignedValues(assignedKeyRe)("a.txt", body, false) {
			read += span[1] - span[0]
		}
		if read > len(body) {
			t.Errorf("%s: %d characters returned for a text of %d", name, read, len(body))
		}
	}
	var run plainRun
	if start, end := run.valueAt(text, 6); start != 6 || end != len(text) {
		t.Fatalf("value = %d..%d", start, end)
	}
	// A second read of the characters would stop at the space.
	if _, end := run.valueAt(text[:60]+" "+text[61:], 12); end != len(text) {
		t.Errorf("the run was read again: end = %d", end)
	}
}

func TestLineIsCheckedOncePerRule(t *testing.T) {
	checks := 0
	s := New()
	s.rules = []rule{{id: "word", re: regexp.MustCompile(`[a-z]+`), lineSkip: func(string) bool { checks++; return checks == 2 }}}
	var out []ports.SecretRawFinding
	line := strings.Repeat("word ", 1000)
	s.scanContent(t.Context(), "a.txt", []byte(line+"\n"+line+"\n\n"+line), map[string]bool{}, &out, maxFindings, nil)
	if checks != 3 {
		t.Errorf("%d line checks for three lines", checks)
	}
	if got := findingKeys(out); got != "[word:1 word:4]" {
		t.Errorf("findings = %s", got)
	}
}

func TestCancellationStopsInsideAFile(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := New()
	rules := 0
	find := func(string, string, bool) [][2]int { rules++; cancel(); return nil }
	s.rules = []rule{{id: "first", find: find}, {id: "second", find: find}}
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "text\n")
	if _, err := s.ScanFiles(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want the cancellation", err)
	}
	if rules != 1 {
		t.Errorf("%d rules ran after the cancellation", rules-1)
	}
}
