package secretscan

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
)

// A file the scanner passes over must not count as free of credentials. The remaining extensions are binary
// formats, which are never kept as source text.
func TestSourcePolicyKnowsWhatTheScannerPassesOver(t *testing.T) {
	for dir := range defaultSkipDirs {
		if p := "a/" + dir + "/pod.yaml"; sourcepolicy.RetainPath(p) && sourcepolicy.SecretScanReads(p) {
			t.Errorf("%s: the scanner skips it and the policy would keep it", p)
		}
	}
	text := map[string]bool{".lock": true, ".sum": true, ".svg": true}
	binary := set(".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".class", ".exe", ".so", ".dll", ".dylib",
		".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".mov", ".bin", ".wasm")
	for ext := range defaultSkipExt {
		if text[ext] == binary[ext] {
			t.Errorf("%s: decide whether it is text, and if so add it to the source policy", ext)
		}
		if text[ext] && sourcepolicy.SecretScanReads("a"+ext) {
			t.Errorf("a%s: the scanner skips it and the policy would keep it", ext)
		}
	}
}
