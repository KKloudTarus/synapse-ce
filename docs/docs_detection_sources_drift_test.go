package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// detectionSourcesValue matches the value given to SYNAPSE_DETECTION_SOURCES in prose, shell and env files
// (NAME=value) and in Helm/Kubernetes env lists (name: NAME, then value: on the next line).
var detectionSourcesValue = regexp.MustCompile(`SYNAPSE_DETECTION_SOURCES(?:=|\s*\n\s*value:\s*)([A-Za-z0-9_,-]+)`)

// TestDocumentedDetectionSourcesResolve keeps every SYNAPSE_DETECTION_SOURCES value a reader can copy from the
// docs, the Dockerfiles or the chart README acceptable to the resolver the binaries run. A value that names an
// unknown source stops a scan at startup, so a wrong example breaks whoever follows it.
func TestDocumentedDetectionSourcesResolve(t *testing.T) {
	root := filepath.Join("..")
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "web", "testdata", ".claude", "bin", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name == "CHANGELOG.md" {
			// History quotes values that were wrong at the time; it is not an example to copy.
			return nil
		}
		if strings.HasSuffix(name, ".md") || strings.HasPrefix(name, "Dockerfile") || strings.HasSuffix(name, ".env.example") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range detectionSourcesValue.FindAllStringSubmatch(string(raw), -1) {
			value := strings.Trim(m[1], "`'\".")
			if value == "" {
				continue
			}
			checked++
			_, err := scacompose.ResolveDetectionSources(config.Config{DetectionSources: value}, scacompose.DetectionCandidates{}, nil)
			if err != nil && strings.Contains(err.Error(), "unknown SYNAPSE_DETECTION_SOURCES entry") {
				t.Errorf("%s: SYNAPSE_DETECTION_SOURCES=%s is refused at startup: %v", path, value, err)
			}
		}
	}
	if checked == 0 {
		t.Fatal("found no SYNAPSE_DETECTION_SOURCES value to check; the pattern no longer matches the docs")
	}
}
