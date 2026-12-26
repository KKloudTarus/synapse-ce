package ast

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/toolrunner"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	// ErrMissing: no executable synapse-ast was found.
	ErrMissing = errors.New("synapse-ast was not found")
	// ErrNoBackend: the helper runs but was built without its parser.
	ErrNoBackend = errors.New("synapse-ast was built without its parser")
	// ErrNotChecked: this host has no writable temporary directory to check the helper with.
	ErrNotChecked = errors.New("synapse-ast could not be checked")
)

// maxCheckOutputBytes is ample for the answer to an empty directory.
const maxCheckOutputBytes = 64 << 10

// Check runs the helper on an empty directory, through the same runner as an analysis. Unlike the analysis
// methods it reports a helper that cannot start as an error, not as an unavailable backend. Set a deadline
// on ctx.
func (p *Provider) Check(ctx context.Context) error {
	if _, err := exec.LookPath(p.bin); err != nil {
		return ErrMissing
	}
	dir, err := os.MkdirTemp("", "synapse-ast-check-")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotChecked, err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	runner := p.runner
	if runner == nil {
		runner = toolrunner.NewExecRunner(0, 0)
	}
	res, err := runner.Run(ctx, ports.ToolSpec{
		Name: p.bin, Args: []string{"metrics", dir}, ReadOnlyPaths: []string{dir}, MaxOutputBytes: maxCheckOutputBytes,
	})
	if err != nil {
		return fmt.Errorf("run synapse-ast: %w", err)
	}
	if res.ExitCode == exitUnavailable {
		return ErrNoBackend
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("synapse-ast check: exit %d", res.ExitCode)
	}
	var answer struct {
		Functions []json.RawMessage `json:"functions"`
	}
	if err := json.Unmarshal(res.Stdout, &answer); err != nil || answer.Functions == nil {
		return errors.New("synapse-ast check: unexpected answer")
	}
	return nil
}
