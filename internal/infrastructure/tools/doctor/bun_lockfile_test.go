package doctor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func probeBun(t *testing.T, files map[string]string) Report {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeFile(t, filepath.Join(dir, name), content)
	}
	rep, err := Probe(context.Background(), dir, Options{
		LookPath:     fakeLookPath(map[string]string{"npm": "/bin/npm"}),
		Version:      fakeVersion("9.8.0"),
		JavaHomePath: filepath.Join(dir, "missing-java-home"),
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	return rep
}

// A committed bun.lock is a lockfile the owned parser reads, so doctor must not tell the user to commit one.
func TestProbeBunTextLockfileIsReadyForSCA(t *testing.T) {
	rep := probeBun(t, map[string]string{"package.json": `{"name":"app","version":"1.0.0"}`, "bun.lock": "{}"})
	if sca := dimension(rep, "sca"); sca.Status != StatusFull {
		t.Fatalf("SCA readiness = %#v, want full for package.json beside bun.lock", sca)
	}
}

// bun.lockb is Bun's binary lockfile, which nothing but Bun can read. Doctor names it and says how to get
// the text lockfile, rather than telling the user to commit a lockfile they already committed.
func TestProbeBunBinaryLockfileSaysItIsNotRead(t *testing.T) {
	rep := probeBun(t, map[string]string{
		"package.json": `{"name":"app","version":"1.0.0"}`,
		"bun.lockb":    "#!/usr/bin/env bun\nbun-lockfile-format-v0\n",
	})
	sca := dimension(rep, "sca")
	if sca.Status != StatusPartial || !strings.Contains(sca.Reason, "bun.lockb") {
		t.Fatalf("SCA readiness = %#v, want partial naming bun.lockb", sca)
	}
	if !strings.Contains(sca.NextStep, "bun install --save-text-lockfile") {
		t.Fatalf("next step = %q, want the command that writes bun.lock", sca.NextStep)
	}
	// The inventory lists what the scan reads; an unread binary lockfile is not one of them.
	if hasMarker(rep.Inventory.Markers, "bun.lockb") {
		t.Fatalf("bun.lockb listed as a marker: %#v", rep.Inventory.Markers)
	}

	// The text lockfile beside it is what Bun 1.2 reads first, so the pair is ready.
	covered := probeBun(t, map[string]string{
		"package.json": `{"name":"app","version":"1.0.0"}`,
		"bun.lock":     "{}",
		"bun.lockb":    "#!/usr/bin/env bun\nbun-lockfile-format-v0\n",
	})
	if sca := dimension(covered, "sca"); sca.Status != StatusFull {
		t.Fatalf("SCA readiness = %#v, want full when bun.lock stands beside bun.lockb", sca)
	}
}
