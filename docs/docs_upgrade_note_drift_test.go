package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guards the imported SBOM upgrade note in the deployment guide against drift from the code-defined facts
// it quotes, so a stale instruction fails here instead of reaching an operator.

const deploymentDoc = "guide/deployment.md"

// upgradeSectionAnchor is the heading of the imported SBOM upgrade transition note.
const upgradeSectionAnchor = "## Upgrading with pending imported SBOM license jobs"

// readGuideDoc reads a guide document with CRLF normalized, so a Windows checkout parses as LF.
func readGuideDoc(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read docs/%s: %v", rel, err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// TestDeploymentUpgradeNoteExistsAndStaysLinked fails when the upgrade transition note is missing
// from the deployment guide or has lost the links from the imported-SBOM documentation that lead a
// reader to it.
func TestDeploymentUpgradeNoteExistsAndStaysLinked(t *testing.T) {
	deployment := readGuideDoc(t, deploymentDoc)
	if !strings.Contains(deployment, upgradeSectionAnchor) {
		t.Fatalf("docs/guide/deployment.md has no %q section; the upgrade reconciliation note moved or was removed", upgradeSectionAnchor)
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

// TestDeploymentUpgradeNoteNamesTheCodeFacts fails when the note stops stating the stored job
// error, operator interfaces or never-do rules the code defines.
func TestDeploymentUpgradeNoteNamesTheCodeFacts(t *testing.T) {
	deployment := readGuideDoc(t, deploymentDoc)
	section := upgradeSectionText(t, deployment, upgradeSectionAnchor)

	needles := []string{
		// The stored job error (shared.ErrConflict text plus the refusal).
		"conflict: admitted SBOM is no longer available for this scan",
		// Affected builds lack the digest; 8daa08d7 is in no release tag.
		"8daa08d7",
		"#1889",
		// The document check before resubmitting.
		"GET /api/v1/engagements/{id}/sbom",
		// Reconciliation views.
		"GET /api/v1/sca/scans/{id}",
		"GET /api/v1/engagements/{id}/scan-runs",
		// A new license-only request.
		"POST /api/v1/sca/scans",
		// Explicit snapshot precondition.
		"If-Match",
		"Idempotency-Key",
		// The sealed-run and snapshot distinctions.
		"sealed",
		// The refusal covers every imported SBOM scan mode, not only license-only scans.
		"`vulnerabilities`",
		// Finalize names the new job's run, never a run under a failed job.
		"run ID is its job ID",
	}
	for _, needle := range needles {
		if !strings.Contains(section, needle) {
			t.Errorf("the upgrade note in docs/guide/deployment.md no longer mentions %q; the code-defined facts drifted", needle)
		}
	}

	// The digest must come from the artifact: no interface reports a queued job's digest.
	if !strings.Contains(section, "sha256sum") {
		t.Errorf("the upgrade note must tell the operator to compute the intended digest from the artifact itself (sha256sum); no API returns the digest of a queued job")
	}

	// The stored error has no HTTP status; a worker, not an HTTP response, records it.
	if strings.Contains(section, "409 Conflict") {
		t.Errorf("the upgrade note quotes a %q HTTP status in the stored job error; the worker records only %q", "409 Conflict:", "conflict: admitted SBOM is no longer available for this scan")
	}

	// The never-do rules are an acceptance criterion.
	for _, banned := range []string{"edit queue rows", "forge", "newest"} {
		if !strings.Contains(section, banned) {
			t.Errorf("the upgrade note must keep the never-do rule matching %q", banned)
		}
	}
}

// TestDeploymentUpgradeNoteKeepsSubmittersPausedUntilReconciled fails when the note stops telling
// the operator to keep every submitter, CI SBOM pushes included, paused for the whole
// reconciliation. A pipeline that pushes an SBOM between the digest check and the resubmission
// replaces the active import, so the resubmitted job would be admitted against another document.
func TestDeploymentUpgradeNoteKeepsSubmittersPausedUntilReconciled(t *testing.T) {
	deployment := readGuideDoc(t, deploymentDoc)
	section := upgradeSectionText(t, deployment, upgradeSectionAnchor)

	const beforeHeading = "### Before the upgrade"
	beforeAt := strings.Index(section, beforeHeading)
	if beforeAt < 0 {
		t.Fatalf("the upgrade note has no %q step", beforeHeading)
	}
	before := section[beforeAt+len(beforeHeading):]
	if next := strings.Index(before, "\n### "); next >= 0 {
		before = before[:next]
	}
	if !strings.Contains(before, "keep them stopped until every recorded job is reconciled") {
		t.Errorf("the first step of the upgrade note must say to keep submitters stopped until every recorded job is reconciled, not only until the upgrade starts")
	}
	if !strings.Contains(before, "--push-sbom") {
		t.Errorf("the first step of the upgrade note must name CI jobs that push SBOMs (--push-sbom) among the submitters to stop")
	}

	const resumeHeading = "### Resume submitters"
	resumeAt := strings.Index(section, resumeHeading)
	if resumeAt < 0 {
		t.Fatalf("the upgrade note has no %q step; nothing says when submitters may resume", resumeHeading)
	}
	if checkAt := strings.Index(section, "### Check the document, then resubmit"); checkAt < 0 || resumeAt < checkAt {
		t.Errorf("%q must come after the document check and resubmission, so submitters resume only once reconciliation is done", resumeHeading)
	}
	resume := section[resumeAt:]
	for _, needle := range []string{"--push-sbom", "Resume them only after that", "replaces the one you compared"} {
		if !strings.Contains(resume, needle) {
			t.Errorf("the %q step no longer mentions %q", resumeHeading, needle)
		}
	}

	// The cross-reference from step 1 must resolve to the resume step's anchor.
	if !strings.Contains(before, "(#resume-submitters)") {
		t.Errorf("step 1 must link to the resume step (#resume-submitters)")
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
