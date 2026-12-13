package sca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func TestUnresolvedLockfileWarningsAcrossCacheReads(t *testing.T) {
	root := t.TempDir()
	reg, err := ownsbom.New(ownsbom.Bun{})
	if err != nil {
		t.Fatal(err)
	}
	cache := sbomcache.New(t.TempDir())
	svc := identityService(reg, cache)
	for _, missing := range []bool{true, false} {
		lock := `{"lockfileVersion":1,"packages":{"a":["a@1.0.0","",{"optionalDependencies":{"b":"^1"}}]}}`
		if !missing {
			lock = `{"lockfileVersion":1,"packages":{"a":["a@1.0.0","",{"optionalDependencies":{"b":"^1"}}],"b":["b@1.0.0","",{}]}}`
		}
		if err := os.WriteFile(filepath.Join(root, "bun.lock"), []byte(lock), 0600); err != nil {
			t.Fatal(err)
		}
		for pass := 0; pass < 2; pass++ {
			doc, hit, err := svc.loadOrGenerateSBOM(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			if hit != (!missing && pass == 1) || strings.Contains(strings.Join(doc.Warnings, " "), "optional 1") != missing {
				t.Fatalf("pass %d missing %v cache hit %v warnings %q", pass, missing, hit, doc.Warnings)
			}
		}
	}
}
