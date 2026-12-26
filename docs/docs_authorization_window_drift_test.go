package docs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
)

// TestAuthorizationWindowToleranceIsDocumented keeps the engagement guide and the console note in step with
// the tolerance the server applies at both ends of the authorization window. A reader who sets the end of
// the window must learn that traffic can continue for that long after it, and the number they read must be
// the one the execution guard enforces.
func TestAuthorizationWindowToleranceIsDocumented(t *testing.T) {
	skew := engagement.AuthorizationClockSkew
	if skew <= 0 || skew%time.Minute != 0 {
		t.Fatalf("AuthorizationClockSkew = %v, want a positive whole number of minutes", skew)
	}
	minutes := int(skew / time.Minute)

	guide, err := os.ReadFile(filepath.Join("guide", "governed-assessment-workflows.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(guide)), " ")
	for _, want := range []string{
		fmt.Sprintf("tolerance of %d minutes at each end", minutes),
		fmt.Sprintf("from %d minutes before the start until %d minutes after the end", minutes, minutes),
	} {
		if !strings.Contains(text, want) {
			t.Errorf("guide/governed-assessment-workflows.md does not say %q", want)
		}
	}

	console, err := os.ReadFile(filepath.Join("..", "web", "src", "lib", "authorizationWindow.ts"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`AUTHORIZATION_WINDOW_TOLERANCE_MINUTES\s*=\s*(\d+)`).FindSubmatch(console)
	if m == nil {
		t.Fatal("web/src/lib/authorizationWindow.ts does not define AUTHORIZATION_WINDOW_TOLERANCE_MINUTES")
	}
	if got := string(m[1]); got != fmt.Sprint(minutes) {
		t.Errorf("console tolerance = %s minutes, server tolerance = %d minutes", got, minutes)
	}

	for _, page := range []string{
		filepath.Join("..", "web", "src", "pages", "EngagementDetail", "SettingsTab.tsx"),
		filepath.Join("..", "web", "src", "pages", "Engagements", "components", "CreateEngagementForm.tsx"),
	} {
		raw, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "AUTHORIZATION_WINDOW_TOLERANCE_NOTE") {
			t.Errorf("%s sets the authorization window without showing AUTHORIZATION_WINDOW_TOLERANCE_NOTE", page)
		}
	}
}
