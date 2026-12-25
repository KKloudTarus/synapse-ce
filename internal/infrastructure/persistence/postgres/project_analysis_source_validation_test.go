package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestValidatePublishedCaptureRejectsZeroRetainedSource(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []projectanalysis.SourceFile
	}{
		{name: "empty manifest"},
		{name: "unavailable only", files: []projectanalysis.SourceFile{{Path: "main.go", Bytes: 13, Reason: projectanalysis.UnavailableLimitExceeded}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writer := projectanalysis.SourceWriter{Actor: "ci-bot", ToolVersion: "synapse-cli/test", PublishedAt: time.Unix(1_700_000_000, 0).UTC()}
			manifest := projectanalysis.SourceManifest{Writer: &writer, Files: tc.files}
			manifest.SetArtifactDigest()
			capture := projectanalysis.SourceCapture{
				Capabilities: projectanalysis.SourceCapabilities{Source: projectanalysis.Capability{Available: true}},
				Manifest:     manifest,
			}
			if err := validatePublishedCapture(capture); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("validatePublishedCapture() error=%v, want validation", err)
			}
		})
	}
}

func TestValidateCaptureAcceptsConfigurationThatAFindingNames(t *testing.T) {
	analysis := projectanalysis.Analysis{
		Snapshot: measure.Snapshot{Nodes: []measure.Node{{Path: "main.go", Kind: measure.NodeFile}}},
		Annotations: []projectanalysis.Annotation{
			{Kind: finding.KindMisconfig, Location: finding.SourceLocation{File: "other.yaml", StartLine: 1, EndLine: 1}},
		},
		ConfigurationFiles: []string{"pod.yaml", ".env"},
	}
	for path, ok := range map[string]bool{"main.go": true, "pod.yaml": true, ".env": false, "other.yaml": false} {
		err := validateCaptureAgainstAnalysis(analysis, projectanalysis.SourceManifest{Files: []projectanalysis.SourceFile{{Path: path, Available: true}}})
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want accepted=%t", path, err, ok)
		}
	}
}
