package sca

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// The warning that two lockfiles disagree on a digest belongs to the generation that found it, so the document
// that carries it is not cached and the next scan of the same tree says it again. Lockfiles that agree give a
// document without the warning, which the second scan reads from the cache.
func TestDisagreeingChecksumWarningIsRepeatedOnEveryScan(t *testing.T) {
	const (
		first  = "sha512-FM9nNUYrRBAELZQT3xeZQ7fmMOBg6nWNmJKTcgsJeaLstP/UbvMxqb39pjHt9Jw6l6XLpIpt9Tke0i/xUxMiGq0=="
		second = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="
		note   = "lockfiles record different SHA512 digests for pkg:npm/minimist@1.2.5; the inventory lists none of them"
	)
	lock := func(integrity string) string {
		return `{"name":"svc","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
			`"":{"name":"svc","version":"1.0.0","dependencies":{"minimist":"1.2.5"}},` +
			`"node_modules/minimist":{"version":"1.2.5","integrity":"` + integrity + `"}}}`
	}
	for _, tc := range []struct {
		name   string
		other  string
		warned bool
	}{
		{"disagreeing", second, true},
		{"agreeing", first, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for dir, integrity := range map[string]string{"svc-a": first, "svc-b": tc.other} {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, dir, "package-lock.json"), []byte(lock(integrity)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			reg, err := ownsbom.New(ownsbom.NPM{})
			if err != nil {
				t.Fatal(err)
			}
			svc := identityService(reg, sbomcache.New(t.TempDir()))
			for pass := range 2 {
				doc, hit, err := svc.loadOrGenerateSBOM(context.Background(), root)
				if err != nil {
					t.Fatal(err)
				}
				if wantHit := !tc.warned && pass == 1; hit != wantHit || slices.Contains(doc.Warnings, note) != tc.warned {
					t.Fatalf("pass %d: cache hit %v, warnings %q; want hit %v and the warning %v", pass, hit, doc.Warnings, wantHit, tc.warned)
				}
			}
		})
	}
}
