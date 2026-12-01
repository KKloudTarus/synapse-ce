package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/alerting"
)

var (
	releasedHeading  = regexp.MustCompile(`(?m)^## \[(\d+)\.(\d+)\.(\d+)\]`)
	statedRemoval    = regexp.MustCompile(`removed in (?:\*\*)?(\d+\.\d+\.\d+)`)
	removalSemver    = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)
	legacyWebhookDoc = []string{
		"docs/guide/configuration.md",
		"docs/guide/fleet-blue-team.md",
		"docs/guide/notifications.md",
		"docs/guide/ui-walkthrough.md",
		"api/openapi.yaml",
		"web/src/pages/Settings/Alerting.tsx",
	}
)

func semver(t *testing.T, parts []string) [3]int {
	t.Helper()
	var v [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("version part %q: %v", p, err)
		}
		v[i] = n
	}
	return v
}

func semverLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// TestLegacyWebhookRemovalReleaseIsUnreleased keeps the legacy alert webhook's announced removal release
// ahead of every release already cut. The webhook still ships, so a removal release at or below the newest
// changelog heading tells operators it is gone from a version that still runs it.
func TestLegacyWebhookRemovalReleaseIsUnreleased(t *testing.T) {
	m := removalSemver.FindStringSubmatch(alerting.LegacyWebhookRemovalRelease)
	if m == nil {
		t.Fatalf("LegacyWebhookRemovalRelease %q is not x.y.z", alerting.LegacyWebhookRemovalRelease)
	}
	removal := semver(t, m[1:])
	changelog, err := os.ReadFile(filepath.Join("..", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range releasedHeading.FindAllStringSubmatch(string(changelog), -1) {
		if released := semver(t, h[1:]); !semverLess(released, removal) {
			t.Fatalf("LegacyWebhookRemovalRelease %s is not after released %s.%s.%s", alerting.LegacyWebhookRemovalRelease, h[1], h[2], h[3])
		}
	}
}

// TestLegacyWebhookDocsNameTheRemovalRelease keeps every page and the console naming the same removal
// release as the startup warning.
func TestLegacyWebhookDocsNameTheRemovalRelease(t *testing.T) {
	for _, rel := range legacyWebhookDoc {
		body, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.Contains(line, "deprecated") && !strings.Contains(line, "Deprecated") {
				continue
			}
			for _, m := range statedRemoval.FindAllStringSubmatch(line, -1) {
				found = true
				if m[1] != alerting.LegacyWebhookRemovalRelease {
					t.Errorf("%s states removal in %s, want %s: %s", rel, m[1], alerting.LegacyWebhookRemovalRelease, strings.TrimSpace(line))
				}
			}
		}
		if !found {
			t.Errorf("%s no longer states the legacy webhook removal release", rel)
		}
	}
}
