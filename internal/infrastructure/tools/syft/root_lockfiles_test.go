package syft

import "testing"

// Syft reads bun.lock and deno.lock too. Like the other hoisted JavaScript lockfiles, they carry no
// per-workspace scope signal, so a per-directory manifest is chosen over them as the primary location.
func TestBunAndDenoLockfilesRankLikeTheOtherRootLockfiles(t *testing.T) {
	for _, lockfile := range []string{"yarn.lock", "pnpm-lock.yaml", "bun.lock", "deno.lock"} {
		if got := locRank("/apps/web/" + lockfile); got != 0 {
			t.Errorf("locRank(%s) = %d, want 0 like a root lockfile", lockfile, got)
		}
		component := cdxComponent{Properties: []cdxProperty{
			{Name: "syft:location:0:path", Value: "/apps/web/" + lockfile},
			{Name: "syft:location:1:path", Value: "/examples/demo/package.json"},
		}}
		if path, _ := component.primaryLocation(); path != "/examples/demo/package.json" {
			t.Errorf("%s: primary location = %s, want the per-directory manifest", lockfile, path)
		}
	}
}
