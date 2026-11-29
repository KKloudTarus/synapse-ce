package npmresolve

import (
	"context"
	"path/filepath"
	"testing"
)

// bun.lock is read by the owned Bun parser. Resolving the package.json beside it with npm would add the
// version npm picks today next to the one Bun installed, so a range like ^4.17.20 put both lodash 4.17.20
// and the newest 4.x into the inventory, and the second was never installed.
//
// bun.lockb, the binary lockfile nothing but Bun reads, does not stop the resolver: its resolution is the
// only inventory such a directory gets, and the scan reports bun as unresolved so the reader knows the
// versions are npm's, not Bun's.
func TestResolveBesideBunLockfiles(t *testing.T) {
	const neverRuns = "/nonexistent/npm-should-never-run"

	text := t.TempDir()
	write(t, filepath.Join(text, "package.json"), `{"name":"x","version":"1.0.0"}`)
	write(t, filepath.Join(text, "bun.lock"), "{}")
	if comps, err := New(neverRuns).Resolve(context.Background(), text); err != nil || comps != nil {
		t.Errorf("bun.lock present must short-circuit to (nil, nil); got %d comps, err=%v", len(comps), err)
	}

	binary := t.TempDir()
	write(t, filepath.Join(binary, "package.json"), `{"name":"x","version":"1.0.0"}`)
	write(t, filepath.Join(binary, "bun.lockb"), "#!/usr/bin/env bun\nbun-lockfile-format-v0\n")
	if _, err := New(neverRuns).Resolve(context.Background(), binary); err == nil {
		t.Error("bun.lockb alone must not short-circuit: the resolver should have tried npm and failed on the missing binary")
	}
}
