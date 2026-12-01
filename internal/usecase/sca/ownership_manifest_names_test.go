package sca

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// A vulnerability in a component read from bun.lock, pubspec.lock or a workflow is routed to the owners of
// that file, as one read from package-lock.json is. Before, those locations were refused as non-manifests
// and the vulnerability carried no ownership path.
func TestOwnershipRoutesComponentsFromEveryProducerFile(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"package.json": `{"name":"app","dependencies":{"lodash":"4.17.20"}}`,
		"bun.lock": `{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "app", "dependencies": {"lodash": "4.17.20"}}},
  "packages": {"lodash": ["lodash@4.17.20", "", {}, "sha512-AAAA=="]}
}`,
		"app/pubspec.lock": `packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.13.5"
sdks:
  dart: ">=2.17.0 <3.0.0"
`,
		".github/workflows/ci.yml": `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4.1.7
`,
	}
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{ownershipReader: ownershipcapture.New(nil)}
	index := newOwnershipManifestIndex(doc)
	want := map[string]string{ // PURL type -> the file it was read from
		"pkg:npm/":           "bun.lock",
		"pkg:pub/":           "app/pubspec.lock",
		"pkg:githubactions/": ".github/workflows/ci.yml",
	}
	seen := map[string]bool{}
	for _, component := range doc.Components {
		for prefix, file := range want {
			if !strings.HasPrefix(component.PURL, prefix) {
				continue
			}
			seen[prefix] = true
			v := vulnerability.Vulnerability{Component: component.Name, Version: component.Version, PackagePURL: component.PURL}
			evidence := svc.ownershipManifestPaths(root, index, v)
			if evidence.Invalid || !reflect.DeepEqual(evidence.Paths, []string{file}) {
				t.Errorf("%s: ownership = %+v, want path %s", component.PURL, evidence, file)
			}
		}
	}
	for prefix, file := range want {
		if !seen[prefix] {
			t.Fatalf("the producer read no %s component from %s; components: %+v", prefix, file, doc.Components)
		}
	}
}
