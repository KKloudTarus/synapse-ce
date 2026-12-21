package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The upgrade reconciliation note for imported SBOM license jobs (#1980) lives in the deployment
// guide. It names operator interfaces and failure reasons that the code defines; these guards keep
// the note in step with the code, so a rename or removal fails here instead of leaving an operator
// to follow a stale instruction during an upgrade.
//
// The answers for #1980 fix the facts the note must carry: the 409 reason a queued job without the
// admitted digest fails with, the interfaces an operator reconciles with, and the rule that an
// automatic snapshot never proves the original request finished.

const deploymentDoc = "guide/deployment.md"

// upgradeSectionAnchor is the heading of the #1980 transition note. Renaming or moving the note
// without updating this test fails here first.
const upgradeSectionAnchor = "## Upgrading with pending imported SBOM license jobs"

// readGuideDoc reads a guide document with CRLF line endings normalized, so a Windows checkout
// parses as the LF checkout does (the readLF pattern of docs_background_ownership_drift_test.go).
func readGuideDoc(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read docs/%s: %v", rel, err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// TestDeploymentUpgradeNoteExistsAndStaysLinked fails when the #1980 transition note is missing
// from the deployment guide or has lost the links from the imported-SBOM documentation that lead a
// reader to it.
func TestDeploymentUpgradeNoteExistsAndStaysLinked(t *testing.T) {
	deployment := readGuideDoc(t, deploymentDoc)
	if !strings.Contains(deployment, upgradeSectionAnchor) {
		t.Fatalf("docs/guide/deployment.md has no %q section; the #1980 upgrade reconciliation note moved or was removed", upgradeSectionAnchor)
	}

	links := map[string]string{
		"guide/governed-assessment-workflows.md": "deployment.md#upgrading-with-pending-imported-sbom-license-jobs",
		"guide/troubleshooting.md":               "deployment.md#upgrading-with-pending-imported-sbom-license-jobs",
		"guide/cli.md":                           "deployment.md#upgrading-with-pending-imported-sbom-license-jobs",
	}
	for file, anchor := range links {
		doc := readGuideDoc(t, file)
		if !strings.Contains(doc, anchor) {
			t.Errorf("docs/%s no longer links to the upgrade note (%s); an operator scanning the imported SBOM documentation will not find it", file, anchor)
		}
	}
}

// TestDeploymentUpgradeNoteNamesTheCodeFacts fails when the note stops stating the facts the code
// guarantees. Each needle is verified against the worktree's source: the conflict reason a queued
// job without the admitted digest fails with (internal/usecase/sca/service.go, the
// "admitted SBOM is no longer available" branch), the interfaces an operator reconciles with
// (internal/adapter/httpapi/router.go) and the sha256 field of the active import
// (internal/domain/importedsbom/imported_sbom.go).
func TestDeploymentUpgradeNoteNamesTheCodeFacts(t *testing.T) {
	deployment := readGuideDoc(t, deploymentDoc)
	section := upgradeSectionText(t, deployment, upgradeSectionAnchor)

	needles := []string{
		// The failure a job queued without the digest gets (service.go:3404, wrapped shared.ErrConflict).
		"admitted SBOM is no longer available for this scan",
		// Affected builds are identified by the missing digest, because 8daa08d7 is in no release tag.
		"8daa08d7",
		"#1889",
		// The document check an operator runs before resubmitting (importedsbom.Metadata.SHA256).
		"GET /api/v1/engagements/{id}/sbom",
		// Reconciliation views of a job.
		"GET /api/v1/sca/scans/",
		"GET /api/v1/engagements/{id}/scan-runs",
		// A new license-only request (scaScanRequest.Mode, httpapi/sca_handler.go).
		"POST /api/v1/sca/scans",
		// Explicit snapshot precondition (finalizeAssessmentSnapshot: Idempotency-Key + If-Match).
		"If-Match",
		"Idempotency-Key",
		// The sealed-run and snapshot distinctions (#1980 acceptance criteria).
		"sealed",
	}
	for _, needle := range needles {
		if !strings.Contains(section, needle) {
			t.Errorf("the upgrade note in docs/guide/deployment.md no longer mentions %q; the #1980 facts drifted", needle)
		}
	}

	// The note must tell an operator to compute the intended digest from the artifact itself,
	// because no supported operator interface reports the digest a queued job was admitted with.
	if !strings.Contains(section, "sha256sum") {
		t.Errorf("the upgrade note must tell the operator to compute the intended digest from the artifact itself (sha256sum); no API returns the digest of a queued job")
	}

	// The never-do list is an acceptance criterion: no queue edits, no forged digest, no
	// newest-import blindness.
	for _, banned := range []string{"Never", "snapshot"} {
		if !strings.Contains(section, banned) {
			t.Errorf("the upgrade note must keep the %q warning", banned)
		}
	}
}

// upgradeSectionText returns the note's section, from its heading to the next same-or-higher
// level heading.
func upgradeSectionText(t *testing.T, doc, heading string) string {
	t.Helper()
	start := strings.Index(doc, heading)
	if start < 0 {
		t.Fatalf("heading %q not found", heading)
	}
	rest := doc[start+len(heading):]
	end := strings.Index(rest, "\n## ")
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}
