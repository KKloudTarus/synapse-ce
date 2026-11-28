package sourceartifact

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
)

type relocationFixture struct {
	local     *Store
	objects   *Objects
	raw       *blob.Memory
	relocator *Relocator
	head      projectanalysis.SourceManifest
	base      projectanalysis.SourceManifest
}

func newRelocationFixture(t *testing.T) relocationFixture {
	t.Helper()
	raw := blob.NewMemory()
	objects, err := NewObjects(raw, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := newRelocationFixtureWith(t, objects)
	f.raw = raw
	return f
}

func newRelocationFixtureWith(t *testing.T, objects *Objects) relocationFixture {
	t.Helper()
	ctx := context.Background()
	local := New(t.TempDir(), 0, 0, 0)
	capture, err := local.Capture(ctx, "tenant", "project", "analysis", writeTree(t, map[string]string{"a.go": "package a\n", "b/b.go": "package b\n"}))
	if err != nil {
		t.Fatal(err)
	}
	base, err := local.CaptureBase(ctx, "tenant", "project", "analysis", map[string][]byte{"a.go": []byte("package old\n")})
	if err != nil {
		t.Fatal(err)
	}
	relocator, err := NewRelocator(local, objects, 4)
	if err != nil {
		t.Fatal(err)
	}
	return relocationFixture{local: local, objects: objects, relocator: relocator, head: capture.Manifest, base: base}
}

func (f relocationFixture) copy(t *testing.T, head, base projectanalysis.SourceManifest, retainedFrom time.Time) error {
	t.Helper()
	return f.relocator.CopyToObjects(context.Background(), "tenant", "project", "analysis", head, base, retainedFrom)
}

// TestRelocationCopiesHeadAndBaseAndIsIdempotent: the object store ends up serving the same head and base
// bytes the local store holds, and a second copy only verifies them.
func TestRelocationCopiesHeadAndBaseAndIsIdempotent(t *testing.T) {
	for _, b := range backends(t) {
		objects, ok := b.store.(*Objects)
		if !ok {
			continue
		}
		t.Run(b.name, func(t *testing.T) { relocationCopiesHeadAndBase(t, newRelocationFixtureWith(t, objects)) })
	}
}

func relocationCopiesHeadAndBase(t *testing.T, f relocationFixture) {
	ctx := context.Background()
	for attempt := 0; attempt < 2; attempt++ {
		if err := f.copy(t, f.head, f.base, time.Now()); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	for _, path := range []string{"a.go", "b/b.go"} {
		want, _, err := f.local.Load(ctx, "tenant", "project", "analysis", path)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := f.objects.Load(ctx, "tenant", "project", "analysis", path)
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: object=%q err=%v, local=%q", path, got, err, want)
		}
	}
	if got, _, err := f.objects.LoadBase(ctx, "tenant", "project", "analysis", "a.go"); err != nil || string(got) != "package old\n" {
		t.Fatalf("base = %q, %v", got, err)
	}
	// The local capture is left untouched for the rollback window.
	if _, _, err := f.local.Load(ctx, "tenant", "project", "analysis", "a.go"); err != nil {
		t.Fatalf("relocation changed the local capture: %v", err)
	}
}

// TestRelocationCopiesOnlyWhatTheAnalysisRecords: local bytes that differ from the analysis's manifest
// are refused, and nothing is published for that side.
func TestRelocationCopiesOnlyWhatTheAnalysisRecords(t *testing.T) {
	f := newRelocationFixture(t)
	recorded := f.head
	recorded.Files = append([]projectanalysis.SourceFile(nil), f.head.Files...)
	recorded.Files[0].Digest = sha256Hex([]byte("something else\n"))
	recorded.SetArtifactDigest()
	if err := f.copy(t, recorded, projectanalysis.SourceManifest{}, time.Now()); err == nil {
		t.Fatal("bytes that differ from the analysis record were copied")
	}
	if _, _, err := f.objects.Load(context.Background(), "tenant", "project", "analysis", recorded.Files[1].Path); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("a refused copy published a manifest: %v", err)
	}
}

// TestRelocationRefusesADifferentStoredManifest: an object capture that is not the one the analysis
// records is never overwritten or accepted.
func TestRelocationRefusesADifferentStoredManifest(t *testing.T) {
	f := newRelocationFixture(t)
	if _, err := f.objects.Capture(context.Background(), "tenant", "project", "analysis", writeTree(t, map[string]string{"other.go": "package other\n"})); err != nil {
		t.Fatal(err)
	}
	if err := f.copy(t, f.head, f.base, time.Now()); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("copy over a different capture = %v, want ErrConflict", err)
	}
	if got, _, err := f.objects.Load(context.Background(), "tenant", "project", "analysis", "other.go"); err != nil || string(got) != "package other\n" {
		t.Fatalf("the stored capture changed: %q %v", got, err)
	}
}

// TestRelocatedSourceExpiresOnItsOriginalClock: the copy is aged from when the source was first retained,
// so relocation never extends retention.
func TestRelocatedSourceExpiresOnItsOriginalClock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		retained time.Duration
		expired  bool
	}{
		{"older than retention", 48 * time.Hour, true},
		{"within retention", time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRelocationFixture(t)
			if err := f.copy(t, f.head, f.base, time.Now().Add(-tc.retained)); err != nil {
				t.Fatal(err)
			}
			if err := f.objects.CleanupExpired(context.Background(), time.Now().Add(-24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			_, _, err := f.objects.Load(context.Background(), "tenant", "project", "analysis", "a.go")
			if gone := errors.Is(err, projectanalysis.ErrSourceNotRetained); gone != tc.expired {
				t.Fatalf("expired=%v, load err=%v", gone, err)
			}
		})
	}
}

// TestRelocationFailsWhenTheLocalBytesAreGone: a capture the local store no longer holds cannot be copied.
func TestRelocationFailsWhenTheLocalBytesAreGone(t *testing.T) {
	f := newRelocationFixture(t)
	if err := f.local.DeleteAnalysis(context.Background(), "tenant", "project", "analysis"); err != nil {
		t.Fatal(err)
	}
	if err := f.copy(t, f.head, f.base, time.Now()); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("copy of a missing capture = %v", err)
	}
}

func (f relocationFixture) blobKey(side string, file projectanalysis.SourceFile) string {
	return f.objects.analysisKey("tenant", "project", "analysis", side) + "blobs/" + file.Digest + ".gz"
}

// TestRelocationVerifiesEveryCopiedBlob: a stored blob that does not match the record fails the copy,
// even when the manifest is already in place.
func TestRelocationVerifiesEveryCopiedBlob(t *testing.T) {
	f := newRelocationFixture(t)
	ctx := context.Background()
	if err := f.copy(t, f.head, f.base, time.Now()); err != nil {
		t.Fatal(err)
	}
	key := f.blobKey("", f.head.Files[0])
	if err := f.raw.DeleteObject(ctx, key); err != nil {
		t.Fatal(err)
	}
	junk, err := gzipBytes([]byte("tampered\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.raw.CreateObject(ctx, key, bytes.NewReader(junk), int64(len(junk))); err != nil {
		t.Fatal(err)
	}
	if err := f.copy(t, f.head, f.base, time.Now()); !errors.Is(err, projectanalysis.ErrSourceIntegrity) {
		t.Fatalf("copy over a tampered blob = %v, want integrity", err)
	}
}

// TestARerunRepairsAMissingBlob: a copy whose blob vanished after its manifest was written is completed by
// the next run.
func TestARerunRepairsAMissingBlob(t *testing.T) {
	f := newRelocationFixture(t)
	ctx := context.Background()
	if err := f.copy(t, f.head, f.base, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.raw.DeleteObject(ctx, f.blobKey("base", f.base.Files[0])); err != nil {
		t.Fatal(err)
	}
	if err := f.copy(t, f.head, f.base, time.Now()); err != nil {
		t.Fatalf("rerun = %v", err)
	}
	if got, _, err := f.objects.LoadBase(ctx, "tenant", "project", "analysis", "a.go"); err != nil || string(got) != "package old\n" {
		t.Fatalf("repaired base = %q, %v", got, err)
	}
}

// TestASideWithoutFilesIsNotCopied: a head the recorder reconciled to no file has no bytes to move, so a
// different capture already stored for it is not a conflict.
func TestASideWithoutFilesIsNotCopied(t *testing.T) {
	f := newRelocationFixture(t)
	if _, err := f.objects.Capture(context.Background(), "tenant", "project", "analysis", writeTree(t, map[string]string{"other.go": "package other\n"})); err != nil {
		t.Fatal(err)
	}
	empty := projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{}}
	empty.SetArtifactDigest()
	if err := f.copy(t, empty, projectanalysis.SourceManifest{}, time.Now()); err != nil {
		t.Fatalf("copy of a side with no file = %v", err)
	}
}

// TestALaterWriteIsNotAgedByTheRelocationMarker: once something newer than the marker is stored under the
// analysis, the sweep ages the capture by that write, not by the relocated source's original time.
func TestALaterWriteIsNotAgedByTheRelocationMarker(t *testing.T) {
	f := newRelocationFixture(t)
	ctx := context.Background()
	if err := f.copy(t, f.head, f.base, time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	later := f.objects.analysisKey("tenant", "project", "analysis", "") + "late-write"
	if err := f.raw.CreateObject(ctx, later, bytes.NewReader([]byte("x")), 1); err != nil {
		t.Fatal(err)
	}
	f.raw.SetModified(later, time.Now().Add(time.Minute))
	if err := f.objects.CleanupExpired(ctx, time.Now().Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.objects.Load(ctx, "tenant", "project", "analysis", "a.go"); err != nil {
		t.Fatalf("a capture with a later write was expired by the relocation marker: %v", err)
	}
}

func TestRelocationNeedsATenant(t *testing.T) {
	f := newRelocationFixture(t)
	if err := f.relocator.CopyToObjects(context.Background(), "", "project", "analysis", f.head, f.base, time.Now()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("copy without a tenant = %v", err)
	}
}
