package ownadvisory

import (
	"context"
	"fmt"
	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCSAFCarriesFractionalReleaseThroughDeduplication(t *testing.T) {
	dir := t.TempDir()
	for i, n := range []int{1, 2, 2} {
		data := strings.Replace(revisionDocument("n", "r", 1, "CVE-2099-0001"), "00:00:00Z", fmt.Sprintf("00:00:00.%09dZ", n), 1)
		writeFile(t, dir, fmt.Sprintf("%d.json", i), data)
	}
	var got []int
	_, err := NewCSAFDirFeed(dir).Each(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a.DocumentReleased.Nanosecond())
		return nil
	})
	if err != nil || !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("nanoseconds=%v err=%v", got, err)
	}
}
func TestCSAFRejectsFutureRelease(t *testing.T) {
	var doc csafDocument
	now := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	doc.Tracking.CurrentReleaseDate = now.Add(time.Second).Format(time.RFC3339)
	if !doc.released(now).IsZero() {
		t.Fatal("future revision accepted")
	}
}
