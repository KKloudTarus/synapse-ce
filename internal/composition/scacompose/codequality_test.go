package scacompose

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// A Project engine built without a confined runner must not grade maintainability or reliability as if
// the structural and bug checks had run and found nothing.
func TestCodeQualityWithoutRunnerQualifiesGrades(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("def f():\n    return 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := CodeQuality(config.Config{}, nil, nil).BuildReport(context.Background(), dir)
	if err != nil {
		t.Fatalf("BuildReport: %v", err)
	}
	unavailable := func(check string) rating.CheckOutcome {
		return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: "confined_tool_runner_unavailable"}
	}
	want := []rating.Gap{
		{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("structural")}},
		{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{unavailable("bugs"), unavailable("structural")}},
	}
	if !reflect.DeepEqual(rep.Rating.Gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", rep.Rating.Gaps, want)
	}
	if !rep.Rating.Unsupported(rating.Reliability) || !rep.Rating.Unsupported(rating.Maintainability) || rep.Rating.Unsupported(rating.Security) {
		t.Fatalf("unsupported dimensions wrong: %+v", rep.Rating.Gaps)
	}
}
