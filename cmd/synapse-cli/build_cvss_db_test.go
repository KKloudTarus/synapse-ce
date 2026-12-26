package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/nvd"
)

type failAfterGzipHeader struct {
	writes int
	err    error
}

func (w *failAfterGzipHeader) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > 1 {
		return 0, w.err
	}
	return len(p), nil
}

func (w *failAfterGzipHeader) Close() error { return nil }

type failingClose struct {
	io.Writer
	err error
}

func (c failingClose) Close() error { return c.err }

func TestBuildCVSSDBDestinationCloseFailure(t *testing.T) {
	feed := writeCVSSFeed(t)
	closeErr := errors.New("synthetic close failure")
	for _, compressed := range []bool{false, true} {
		_, err := writeCVSSDB([]string{feed}, failingClose{io.Discard, closeErr}, compressed)
		if !errors.Is(err, closeErr) || exitCodeFor(err) != exitRuntime {
			t.Errorf("compressed=%t: got %v, want close failure with runtime exit code", compressed, err)
		}
	}
}

func TestBuildCVSSDBGzipCloseFailure(t *testing.T) {
	feed := writeCVSSFeed(t)
	writeErr := errors.New("synthetic output failure")
	destination := &failAfterGzipHeader{err: writeErr}
	_, err := writeCVSSDB([]string{feed}, destination, true)
	if !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "finish gzip CVSS database") || exitCodeFor(err) != exitRuntime {
		t.Fatalf("got %v, want gzip finalization failure with runtime exit code", err)
	}
}

func TestBuildCVSSDBReportsFullDevice(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	feed := writeCVSSFeed(t)
	for _, name := range []string{"cvss.jsonl", "cvss.jsonl.gz"} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), name)
			if err := os.Symlink("/dev/full", out); err != nil {
				t.Fatal(err)
			}
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			stderr := os.Stderr
			os.Stderr = w
			buildErr := runBuildCVSSDB(out, []string{feed})
			os.Stderr = stderr
			_ = w.Close()
			printed, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if buildErr == nil || exitCodeFor(buildErr) != exitRuntime {
				t.Errorf("got %v, want a runtime failure", buildErr)
			}
			if len(printed) != 0 {
				t.Errorf("failed build printed %q", printed)
			}
		})
	}
}

func TestBuildCVSSDBReadableOutput(t *testing.T) {
	feed := writeCVSSFeed(t)
	for _, suffix := range []string{".jsonl", ".jsonl.GZ"} {
		out := filepath.Join(t.TempDir(), "cvss"+suffix)
		if err := runBuildCVSSDB(out, []string{feed}); err != nil {
			t.Fatal(err)
		}
		db, err := nvd.LoadOffline(out)
		if err != nil {
			t.Fatal(err)
		}
		if db.Size() != 1 {
			t.Fatalf("%s contains %d rows, want 1", suffix, db.Size())
		}
	}
}

func writeCVSSFeed(t *testing.T) string {
	t.Helper()
	feed := filepath.Join(t.TempDir(), "feed.json")
	const data = `{"CVE_Items":[{"cve":{"CVE_data_meta":{"ID":"CVE-2026-99999"}},"impact":{"baseMetricV3":{"cvssV3":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N","baseScore":5.3}}}}]}`
	if err := os.WriteFile(feed, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return feed
}
