//go:build cgo

package astwalk

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRubyReturnStress(t *testing.T) {
	for _, path := range []string{"a/f.rb", "z/f.rb"} {
		root := t.TempDir()
		writeFile(t, root, "middle/empty.rb", "")
		writeFile(t, root, "middle/other.py", "def g():\n    return rescue(1)\n")
		writeFile(t, root, path, "def f\n"+strings.Repeat("  return(foo rescue 1)\n", 2000)+"end\n")
		start := time.Now()
		m, err := MetricsFor(context.Background(), root)
		if err != nil || len(m.Functions) != 2 || m.Truncated {
			t.Fatalf("metrics %v, files %v, elapsed %s", err, m.Files, time.Since(start))
		}
		for _, f := range m.Functions {
			if f.Language == "Ruby" && (f.Cognitive != 2000 || f.Cyclomatic != 2001) || f.Language == "Python" && (f.Cognitive != 0 || f.Cyclomatic != 1) {
				t.Errorf("unexpected score %+v", f)
			}
		}
	}
}
