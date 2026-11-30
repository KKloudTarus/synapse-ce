package sourceartifact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
)

// failingOpen fails every read with a transport error, as an unreachable object store does.
type failingOpen struct{ *blob.Memory }

func (failingOpen) OpenObject(context.Context, string) (io.ReadCloser, error) {
	return nil, errors.New("connection refused")
}

func verifiedFixture(t *testing.T) (relocationFixture, *ObjectVerifier) {
	t.Helper()
	f := newRelocationFixture(t)
	if err := f.copy(t, f.head, f.base, time.Now()); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObjectVerifier(f.objects, 2)
	if err != nil {
		t.Fatal(err)
	}
	return f, verifier
}

// TestObjectVerifierReadsBackWhatTheAPIServes: an intact copy verifies every available file of both
// sides; a deleted blob is missing, a replaced blob or a changed manifest entry is mismatched, and a
// deleted manifest counts once.
func TestObjectVerifierReadsBackWhatTheAPIServes(t *testing.T) {
	ctx := context.Background()
	f, verifier := verifiedFixture(t)
	check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base)
	if err != nil || !check.OK() || check.Checked != 3 {
		t.Fatalf("intact copy: %+v, %v", check, err)
	}

	f, verifier = verifiedFixture(t)
	if err := f.raw.DeleteObject(ctx, f.blobKey("", f.head.Files[0])); err != nil {
		t.Fatal(err)
	}
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base); err != nil || check.Missing != 1 || check.Mismatched != 0 {
		t.Fatalf("deleted blob: %+v, %v", check, err)
	}

	f, verifier = verifiedFixture(t)
	other, err := gzipBytes([]byte("package evil\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.raw.PutObject(ctx, f.blobKey("base", f.base.Files[0]), bytes.NewReader(other), int64(len(other))); err != nil {
		t.Fatal(err)
	}
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base); err != nil || check.Mismatched != 1 || check.Missing != 0 {
		t.Fatalf("replaced blob: %+v, %v", check, err)
	}

	// The analysis records an entry the stored manifest does not hold: the API would refuse to serve it.
	f, verifier = verifiedFixture(t)
	recorded := f.head
	recorded.Files = append([]projectanalysis.SourceFile(nil), f.head.Files...)
	recorded.Files[0].Lines++
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", recorded, f.base); err != nil || check.Mismatched != 1 {
		t.Fatalf("changed entry: %+v, %v", check, err)
	}

	f, verifier = verifiedFixture(t)
	if err := f.raw.DeleteObject(ctx, f.objects.analysisKey("tenant", "project", "analysis", "")+"manifest.json"); err != nil {
		t.Fatal(err)
	}
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base); err != nil || check.Missing != 1 || check.Checked != 1 {
		t.Fatalf("deleted head manifest: %+v, %v", check, err)
	}

	f, verifier = verifiedFixture(t)
	if err := f.raw.PutObject(ctx, f.objects.analysisKey("tenant", "project", "analysis", "base")+"manifest.json", bytes.NewReader([]byte("{")), 1); err != nil {
		t.Fatal(err)
	}
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base); err != nil || check.Mismatched != 1 {
		t.Fatalf("corrupt base manifest: %+v, %v", check, err)
	}
}

// TestObjectVerifierSeparatesTransientFailures: an unreachable store is an error, never a finding, and a
// capture in another tenant's or analysis's keys does not satisfy the read-back.
func TestObjectVerifierSeparatesTransientFailures(t *testing.T) {
	ctx := context.Background()
	f, _ := verifiedFixture(t)
	broken, err := NewObjects(failingOpen{f.raw}, "project-source", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObjectVerifier(broken, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", f.head, f.base); !errors.Is(err, projectanalysis.ErrSourceTransient) {
		t.Fatalf("unreachable store err = %v", err)
	}
	f, verifier = verifiedFixture(t)
	if check, err := verifier.VerifyObjects(ctx, "other-tenant", "project", "analysis", f.head, f.base); err != nil || check.Missing != 2 {
		t.Fatalf("other tenant: %+v, %v", check, err)
	}
	if _, err := verifier.VerifyObjects(ctx, "", "project", "analysis", f.head, f.base); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant err = %v", err)
	}
	// A side without an available file is not read.
	if check, err := verifier.VerifyObjects(ctx, "tenant", "project", "analysis", projectanalysis.SourceManifest{}, projectanalysis.SourceManifest{}); err != nil || check.Checked != 0 || !check.OK() {
		t.Fatalf("empty manifests: %+v, %v", check, err)
	}
}

// TestLocalCheckerAgreesWithTheCopy: a base side that lists only unavailable files and lost its local
// manifest blocks the copy, so the check must report it lost rather than intact.
func TestLocalCheckerAgreesWithTheCopy(t *testing.T) {
	ctx := context.Background()
	f := newRelocationFixture(t)
	root, err := f.local.sideRoot("tenant", "project", "analysis", "base")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	base := projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: "logo.png", Bytes: 9, Reason: projectanalysis.UnavailableBinary}}}
	copyErr := f.copy(t, f.head, base, time.Now())
	checker, err := NewLocalChecker(f.local, 2)
	if err != nil {
		t.Fatal(err)
	}
	checkErr := checker.CheckLocal(ctx, "tenant", "project", "analysis", f.head, base)
	if !errors.Is(copyErr, projectanalysis.ErrSourceNotRetained) || !errors.Is(checkErr, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("copy = %v, check = %v; both must report the capture lost", copyErr, checkErr)
	}
}

// TestLocalCheckerTellsALostCaptureFromAnIntactOne: an intact capture passes, a removed analysis directory
// reads as not retained, and a removed blob reads as an integrity failure.
func TestLocalCheckerTellsALostCaptureFromAnIntactOne(t *testing.T) {
	ctx := context.Background()
	f := newRelocationFixture(t)
	checker, err := NewLocalChecker(f.local, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckLocal(ctx, "tenant", "project", "analysis", f.head, f.base); err != nil {
		t.Fatalf("intact: %v", err)
	}
	root, err := f.local.sideRoot("tenant", "project", "analysis", "base")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "blobs", f.base.Files[0].Digest+".gz")); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckLocal(ctx, "tenant", "project", "analysis", f.head, f.base); !errors.Is(err, projectanalysis.ErrSourceIntegrity) {
		t.Fatalf("lost blob err = %v", err)
	}
	if err := f.local.DeleteAnalysis(ctx, "tenant", "project", "analysis"); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckLocal(ctx, "tenant", "project", "analysis", f.head, f.base); !errors.Is(err, projectanalysis.ErrSourceNotRetained) {
		t.Fatalf("lost capture err = %v", err)
	}
}
