package main

import (
	"io"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchcore/publication"
)

// Output formats for scorecard and compare.
const (
	formatJSON     = "json"
	formatMarkdown = "markdown"
)

func outputFormat(v *string) (string, error) {
	switch *v {
	case "", formatJSON:
		return formatJSON, nil
	case formatMarkdown:
		return formatMarkdown, nil
	default:
		return "", usageError{"-format must be json or markdown"}
	}
}

// renderReport writes a standalone report for a reader, naming the engine by its enrollment id.
func renderReport(w io.Writer, r benchcore.Report) error {
	return publication.RenderReport(w, r, publication.IdentityNames())
}

// renderComparison writes a comparison for a reader, naming participants by their labels.
func renderComparison(w io.Writer, c benchcore.Comparison) error {
	return publication.RenderComparison(w, c, publication.IdentityNames())
}
