package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

func TestParseSubcommandOptions(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		wantErr string
	}{
		{args: []string{verifyObjectsCommand}},
		{args: []string{verifyObjectsCommand, "-tenants", "a", "-resume-after", "x", "-concurrency", "64"}},
		{args: []string{verifyObjectsCommand, "-resume-after", "x"}, wantErr: "exactly one tenant"},
		{args: []string{verifyObjectsCommand, "-concurrency", "65"}, wantErr: "-concurrency"},
		{args: []string{verifyObjectsCommand, "-batch-size", "0"}, wantErr: "-batch-size"},
		{args: []string{verifyObjectsCommand, "-timeout", "0s"}, wantErr: "-timeout"},
		{args: []string{verifyObjectsCommand, "-actor", "ops"}, wantErr: "flag provided but not defined"},
		{args: []string{verifyObjectsCommand, "extra"}, wantErr: "unexpected arguments"},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-actor", "ops", "-reason", "volume lost"}},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-actor", "ops", "-reason", "volume lost", "-apply"}},
		{args: []string{retireLostCommand, "-analysis", "a", "-actor", "ops", "-reason", "lost"}, wantErr: "tenant"},
		{args: []string{retireLostCommand, "-tenant", "t", "-actor", "ops", "-reason", "lost"}, wantErr: "analysis"},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-reason", "lost"}, wantErr: "actor"},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-actor", "ops"}, wantErr: "reason"},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-actor", "ops", "-reason", "a\nb"}, wantErr: "one line"},
		{args: []string{retireLostCommand, "-tenant", "t", "-analysis", "a", "-actor", "ops", "-reason", "x", "-timeout", "0s"}, wantErr: "-timeout"},
	} {
		var err error
		switch tc.args[0] {
		case verifyObjectsCommand:
			_, err = parseVerifyOptions(tc.args[1:], io.Discard)
		case retireLostCommand:
			_, err = parseRetireOptions(tc.args[1:], io.Discard)
		}
		if (tc.wantErr == "" && err != nil) || (tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr))) {
			t.Fatalf("%v: err=%v, want %q", tc.args, err, tc.wantErr)
		}
	}
	// run dispatches on the subcommand and validates before it opens the database.
	if err := run([]string{retireLostCommand, "-tenant", "t"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "analysis") {
		t.Fatalf("run retire-lost err = %v", err)
	}
	if err := run([]string{verifyObjectsCommand, "-concurrency", "0"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "-concurrency") {
		t.Fatalf("run verify-objects err = %v", err)
	}
}

// TestRetireLostNeedsTheCaptureDirectory: a missing or defaulted mount would read every capture as lost,
// so the command refuses it.
func TestRetireLostNeedsTheCaptureDirectory(t *testing.T) {
	t.Setenv("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR", "")
	if err := requireCaptureDirectory(config.Config{ProjectSourceArtifactDir: t.TempDir()}); err == nil {
		t.Fatal("accepted the per-user default directory")
	}
	missing := filepath.Join(t.TempDir(), "absent")
	t.Setenv("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR", missing)
	if err := requireCaptureDirectory(config.Config{ProjectSourceArtifactDir: missing}); err == nil {
		t.Fatal("accepted a directory that is not mounted")
	}
	dir := t.TempDir()
	t.Setenv("SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR", dir)
	if err := requireCaptureDirectory(config.Config{ProjectSourceArtifactDir: dir}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("accepted an empty directory: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "lost+found"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := requireCaptureDirectory(config.Config{ProjectSourceArtifactDir: dir}); err == nil {
		t.Fatal("accepted a fresh volume root that holds only lost+found")
	}
	if err := os.Mkdir(filepath.Join(dir, "v2"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := requireCaptureDirectory(config.Config{ProjectSourceArtifactDir: dir}); err != nil {
		t.Fatal(err)
	}
}
