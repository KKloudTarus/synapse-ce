package doctor

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const agreementBinaryLock = "#!/usr/bin/env bun\nbun-lockfile-format-v0\n\x00\x01\x02\x03"

// Doctor predicts what the scan will say about a tree's lockfiles. Each fixture runs through both the
// acquirer (whose result feeds completeness) and doctor, and they must agree on whether a bun.lock was
// counted and whether a bun.lockb went unread.
func TestDoctorAndAcquirerAgreeOnBunLockfiles(t *testing.T) {
	member := func(parts ...string) string { return filepath.Join(parts...) }
	tests := []struct {
		name       string
		files      map[string]string
		wantLocked bool // bun.lock counted
		wantUnread bool // a bun.lockb no bun.lock covers
	}{
		{
			name:       "text lockfile",
			files:      map[string]string{"package.json": `{"name":"app"}`, "bun.lock": "{}"},
			wantLocked: true,
		},
		{
			name:       "binary lockfile alone",
			files:      map[string]string{"package.json": `{"name":"app"}`, "bun.lockb": agreementBinaryLock},
			wantUnread: true,
		},
		{
			name: "text lockfile under node_modules",
			files: map[string]string{
				"package.json": `{"name":"app"}`,
				member("node_modules", "x", "package.json"): `{"name":"x"}`, member("node_modules", "x", "bun.lock"): "{}",
			},
		},
		{
			name: "binary lockfile under node_modules",
			files: map[string]string{
				"package.json": `{"name":"app"}`, "bun.lock": "{}",
				member("node_modules", "x", "package.json"): `{"name":"x"}`, member("node_modules", "x", "bun.lockb"): agreementBinaryLock,
			},
			wantLocked: true,
		},
		{
			name: "binary lockfile under vendor",
			files: map[string]string{
				"package.json": `{"name":"app"}`, "bun.lock": "{}",
				member("vendor", "x", "package.json"): `{"name":"x"}`, member("vendor", "x", "bun.lockb"): agreementBinaryLock,
			},
			wantLocked: true,
		},
		{
			name: "workspace member, array form",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["packages/*"]}`, "bun.lock": "{}",
				member("packages", "a", "package.json"): `{"name":"a"}`, member("packages", "a", "bun.lockb"): agreementBinaryLock,
			},
			wantLocked: true,
		},
		{
			name: "workspace member, packages form",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":{"packages":["packages/*"]}}`, "bun.lock": "{}",
				member("packages", "a", "package.json"): `{"name":"a"}`, member("packages", "a", "bun.lockb"): agreementBinaryLock,
			},
			wantLocked: true,
		},
		{
			name: "package outside the workspace globs",
			files: map[string]string{
				"package.json": `{"name":"root","workspaces":["packages/*"]}`, "bun.lock": "{}",
				member("tools", "x", "package.json"): `{"name":"x"}`, member("tools", "x", "bun.lockb"): agreementBinaryLock,
			},
			wantLocked: true,
			wantUnread: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tt.files {
				writeFile(t, filepath.Join(dir, name), content)
			}
			ws, err := acquire.New().Acquire(context.Background(), ports.AcquireRequest{Kind: ports.TargetLocal, Value: dir})
			if err != nil {
				t.Fatalf("Acquire: %v", err)
			}
			rep, err := Probe(context.Background(), dir, Options{
				LookPath:     fakeLookPath(map[string]string{"npm": "/bin/npm"}),
				Version:      fakeVersion("9.8.0"),
				JavaHomePath: filepath.Join(dir, "missing-java-home"),
			})
			if err != nil {
				t.Fatalf("Probe: %v", err)
			}

			acqLocked := slices.Contains(ws.Lockfiles, "bun.lock")
			docLocked := hasMarker(rep.Inventory.Markers, "bun.lock")
			acqUnread := slices.Contains(ws.UnresolvedEcosystems, "bun")
			docUnread := len(rep.Inventory.unreadBunLockfiles) > 0
			if acqLocked != tt.wantLocked || docLocked != tt.wantLocked {
				t.Errorf("bun.lock counted: acquirer %v (lockfiles %v), doctor %v, want %v", acqLocked, ws.Lockfiles, docLocked, tt.wantLocked)
			}
			if acqUnread != tt.wantUnread || docUnread != tt.wantUnread {
				t.Errorf("bun.lockb unread: acquirer %v (unresolved %v), doctor %v (%v), want %v",
					acqUnread, ws.UnresolvedEcosystems, docUnread, rep.Inventory.unreadBunLockfiles, tt.wantUnread)
			}
			sca := dimension(rep, "sca")
			if got := strings.Contains(sca.Reason, "bun.lockb"); got != tt.wantUnread {
				t.Errorf("doctor SCA reason %q names bun.lockb = %v, want %v", sca.Reason, got, tt.wantUnread)
			}
		})
	}
}

// A leftover bun.lockb in a workspace member cannot be cleared by running Bun there, so doctor names the
// other fix too.
func TestProbeBunNextStepNamesTheWorkspaceLeftover(t *testing.T) {
	rep := probeBun(t, map[string]string{"package.json": `{"name":"app","version":"1.0.0"}`, "bun.lockb": agreementBinaryLock})
	if step := dimension(rep, "sca").NextStep; !strings.Contains(step, "delete a leftover bun.lockb in a workspace member") {
		t.Fatalf("next step = %q, want the workspace-member fix", step)
	}
}
