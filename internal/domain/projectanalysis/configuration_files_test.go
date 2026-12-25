package projectanalysis

import (
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

func TestConfigurationFiles(t *testing.T) {
	at := func(kind finding.Kind, file string) Annotation {
		return Annotation{Kind: kind, Location: finding.SourceLocation{File: file, StartLine: 1, EndLine: 1}}
	}
	got := ConfigurationFiles([]Annotation{
		at(finding.KindMisconfig, "overlay/change.yaml"),
		at(finding.KindMisconfig, "overlay/change.yaml"),
		at(finding.KindSAST, "ci/deploy.toml"),
		// A file with a secret is left out, whichever finding comes first.
		at(finding.KindMisconfig, "k8s/secret.yaml"),
		at(finding.KindSecret, "k8s/secret.yaml"),
		at(finding.KindSecret, "config/app.yaml"),
		at(finding.KindMisconfig, "config/app.yaml"),
		// The retention policy still decides.
		at(finding.KindMisconfig, ".env"),
		at(finding.KindMisconfig, "deploy/tls.key"),
		at(finding.KindMisconfig, "node_modules/a/pod.yaml"),
		at(finding.KindMisconfig, "../outside.yaml"),
		at(finding.KindMisconfig, "/etc/passwd"),
		at(finding.KindMisconfig, ""),
		// A detector saw a credential in it.
		at(finding.KindMisconfig, "docker-compose.yml"),
		// The secret scan does not read these.
		at(finding.KindSAST, "bin/application.properties"),
		at(finding.KindMisconfig, ".terraform/modules/a/pod.yaml"),
	}, []string{"docker-compose.yml", "not-in-a-finding.yaml"})
	if !slices.Equal(got, []string{"ci/deploy.toml", "overlay/change.yaml"}) {
		t.Fatalf("files=%v", got)
	}
}
