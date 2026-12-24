package scacompose

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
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
		{Dimension: rating.Security, Missing: []rating.CheckOutcome{unavailable("structural")}},
	}
	if !reflect.DeepEqual(rep.Rating.Gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", rep.Rating.Gaps, want)
	}
	if !rep.Rating.Unsupported(rating.Reliability) || !rep.Rating.Unsupported(rating.Maintainability) || !rep.Rating.Unsupported(rating.Security) {
		t.Fatalf("unsupported dimensions wrong: %+v", rep.Rating.Gaps)
	}
}

// missingToolRunner stands in for a confined runner whose tool binary is absent. It records the
// synapse-ast subcommands it was asked to run.
type missingToolRunner struct{ astCommands []string }

func (r *missingToolRunner) Run(_ context.Context, spec ports.ToolSpec) (ports.ToolResult, error) {
	if spec.Name == "synapse-ast" && len(spec.Args) > 0 {
		r.astCommands = append(r.astCommands, spec.Args[0])
	}
	return ports.ToolResult{}, fmt.Errorf("start tool: %w", os.ErrNotExist)
}

// With a runner, the structural and bug checks go through it, so a missing helper reads as the backend
// being unavailable rather than as checks nobody wired.
func TestCodeQualityWithRunnerRunsASTChecksThroughIt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("def f():\n    return 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &missingToolRunner{}
	rep, err := codeQuality(config.Config{ASTBin: "synapse-ast"}, runner, nil).BuildReport(context.Background(), dir)
	if err != nil {
		t.Fatalf("BuildReport: %v", err)
	}
	if got, want := runner.astCommands, []string{"quality", "metrics", "bugs"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("confined synapse-ast commands = %v, want %v", got, want)
	}
	unavailable := func(check string) rating.CheckOutcome {
		return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: "backend_unavailable"}
	}
	want := []rating.Gap{
		{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{unavailable("structural")}},
		{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{unavailable("bugs"), unavailable("structural")}},
		{Dimension: rating.Security, Missing: []rating.CheckOutcome{unavailable("structural")}},
	}
	if !reflect.DeepEqual(rep.Rating.Gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", rep.Rating.Gaps, want)
	}
}
