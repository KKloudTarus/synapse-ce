package sca

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/ignore"
	"github.com/KKloudTarus/synapse-ce/internal/domain/jssymbols"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vex"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/gobinsubject"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/pyreach"
)

// suppressedByFloor reports whether a vulnerability is NOT promoted to a finding because it
// falls below the severity floor. Only ACTIONABLE third-party vulns are gated: an unversioned
// (first-party-historic) advisory and an unknown-severity advisory are ALWAYS promoted. This is
// the single source of truth shared by buildFindings (what it skips) and countBelowThreshold
// (what it reports as hidden), so the "no silent gap" count can never drift from what was
// actually suppressed.
func suppressedByFloor(v vulnerability.Vulnerability, min int) bool {
	return !v.Unversioned && v.Severity != shared.SeverityUnknown && shared.SeverityRank(v.Severity) < min
}

// countBelowThreshold counts detected vulnerabilities that buildFindings will NOT promote
// because they fall below the severity floor. Surfaced on ScanResult so a raised floor can
// never silently hide detected vulns.
func countBelowThreshold(vulns []vulnerability.Vulnerability, minSeverity shared.Severity) int {
	min := shared.SeverityRank(minSeverity)
	n := 0
	for _, v := range vulns {
		if suppressedByFloor(v, min) {
			n++
		}
	}
	return n
}

// countUnfixedSuppressed counts vulnerabilities that buildFindings will NOT promote ONLY because
// --ignore-unfixed is on and they have no available fix (and they were not already below the
// severity floor). Surfaced so the suppression is visible, never silent.
func countUnfixedSuppressed(vulns []vulnerability.Vulnerability, minSeverity shared.Severity, ignoreUnfixed bool) int {
	if !ignoreUnfixed {
		return 0
	}
	min := shared.SeverityRank(minSeverity)
	n := 0
	for _, v := range vulns {
		if !suppressedByFloor(v, min) && v.FixedVersion == "" {
			n++
		}
	}
	return n
}

// layerNote renders the container-image layer attribution for a vuln (Epic D): which layer
// introduced it and whether that layer belongs to the base image (OS/distro rootfs) vs an
// application layer added on top – so a report tells an operator where to remediate (the base
// image vs. their own Dockerfile/app deps). Empty for non-image scans (no layer attributed).
func layerNote(v vulnerability.Vulnerability) string {
	if v.LayerID == "" || v.LayerIndex == nil {
		return ""
	}
	origin := "application layer"
	if v.InBaseImage {
		origin = "base image"
	}
	s := fmt.Sprintf("Image layer: %d (%s)", *v.LayerIndex, origin)
	if cmd := strings.TrimSpace(v.LayerCreatedBy); cmd != "" {
		const max = 120
		if r := []rune(cmd); len(r) > max {
			cmd = string(r[:max]) + "…"
		}
		s += ": " + cmd
	}
	return s
}

// noFixNote renders a human remediation note for a vuln with no fixed version, from its
// FixState, so the report reflects WHY there is no fix (vendor won't fix vs. not yet).
func noFixNote(state string) string {
	switch state {
	case "wont-fix":
		return "No fix available: the vendor will not fix this."
	case "deferred":
		return "No fix available: the vendor has deferred the fix."
	case "not-fixed":
		return "No fix available yet."
	default:
		return "No fix available."
	}
}

// buildFindings derives findings from a scan result: vulnerabilities at/above
// minSeverity (and, when ignoreUnfixed, only those with an available fix) and
// policy-denied licenses. Each finding has a deterministic id + dedup key so
// re-scans update in place (1:1), never duplicate.
func buildFindings(engagementID shared.ID, res *ScanResult, now time.Time, minSeverity shared.Severity, ignoreUnfixed bool, sastRaws []ports.SASTRawFinding) []finding.Finding {
	out := make([]finding.Finding, 0)
	min := shared.SeverityRank(minSeverity)

	for _, v := range res.Vulnerabilities {
		// An advisory matched to a component with no resolvable version (the project's
		// own first-party modules scanned from source) CANNOT be confirmed – there is
		// no version to compare to the affected range. These are recorded as
		// first-party historical advisories (informational), never as actionable
		// third-party findings, so they never pollute remediation queues or
		// critical/high counts (trust fix).
		class := finding.ClassThirdParty
		if v.Unversioned {
			class = finding.ClassFirstPartyHistoric
		}
		// Severity threshold applies to ACTIONABLE third-party findings only (an unversioned /
		// first-party-historic advisory and an unknown-severity advisory are always promoted) –
		// the same predicate countBelowThreshold reports on, so the two can never disagree.
		if suppressedByFloor(v, min) {
			continue
		}
		// --ignore-unfixed: a vulnerability with no available fix is not promoted to a finding
		// (it stays in the vuln inventory + is counted in UnfixedSuppressed, never silently lost).
		if ignoreUnfixed && v.FixedVersion == "" {
			continue
		}
		dedup := vulnDedupKey(v)
		desc := v.Description
		if v.FixedVersion != "" {
			desc = strings.TrimSpace(desc + "\nFixed in: " + v.FixedVersion)
		} else if len(v.UnresolvedFixedVersions) > 0 {
			desc = strings.TrimSpace(desc + "\nA fix is published (" + strings.Join(v.UnresolvedFixedVersions, ", ") + "), but it cannot be confirmed for the installed build.")
		} else if note := noFixNote(v.FixState); note != "" {
			desc = strings.TrimSpace(desc + "\n" + note)
		}
		if note := layerNote(v); note != "" {
			desc = strings.TrimSpace(desc + "\n" + note)
		}
		out = append(out, finding.Finding{
			ID:                findingID(engagementID, dedup),
			EngagementID:      engagementID,
			Title:             fmt.Sprintf("%s in %s@%s", v.ID, v.Component, v.Version),
			Description:       desc,
			Severity:          v.Severity,
			CVSSVector:        v.CVSSVector,
			KEV:               v.KEV,
			PublicExploit:     v.PublicExploit,  // D1.3: surface the "public exploit exists" signal on the finding
			EPSSPercentile:    v.EPSSPercentile, // D1.3: the EPSS rank, a triage aid beside RiskScore
			RiskScore:         v.RiskScore(),
			FixedVersion:      v.FixedVersion,
			DirectBumps:       v.Introducers, // the minimal-upgrade set (D3.8), computed by PackageGraph.Reach in attachDependencyPaths
			Sources:           v.Sources,
			Confidence:        v.Confidence,
			AdvisoryID:        v.ID,
			Class:             class,
			Scope:             v.Scope,
			Reachability:      v.Reachability,
			ClassReachability: v.ClassReachability,
			Impact:            v.Impact,
			Priority:          v.Priority,
			Status:            finding.StatusOpen,
			Kind:              finding.KindSCA,
			DedupKey:          dedup,
			Audit:             shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}

	for _, l := range res.Licenses {
		if l.Verdict != ports.LicenseDeny {
			continue
		}
		dedup := "license:" + l.License
		out = append(out, finding.Finding{
			ID:           findingID(engagementID, dedup),
			EngagementID: engagementID,
			Title:        "Denied license: " + l.License,
			Description:  "Policy-denied license used by: " + strings.Join(l.Components, ", "),
			Severity:     shared.SeverityMedium,
			Class:        finding.ClassThirdParty,
			Scope:        sbom.ScopeProduction,
			Reachability: vulnerability.ReachMedium,
			Impact:       vulnerability.ImpactMediumAction,
			Priority:     3,
			Status:       finding.StatusOpen,
			Kind:         finding.KindSCA,
			DedupKey:     dedup,
			Audit:        shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}
	for _, sr := range sastRaws {
		// Deterministic pattern-SAST hit: first-party, actionable, ungated (ProposedBy == ""),
		// publishable like SCA. Respect the engagement severity threshold (Unknown always promoted).
		if sr.Severity != shared.SeverityUnknown && shared.SeverityRank(sr.Severity) < min {
			continue
		}
		// Dedup on rule+file+line so a re-scan updates in place (1:1). The same helper keys
		// deterministic AI-triage evidence, preventing context/finding identity drift.
		dedup := sastFindingDedupKey(sr)
		scope := rootRelativeFileScope(sr.File)
		confidence := sr.Confidence
		if confidence == "" {
			confidence = vulnerability.ConfidenceForSources(1)
		}
		out = append(out, finding.Finding{
			ID:             findingID(engagementID, dedup),
			EngagementID:   engagementID,
			Title:          fmt.Sprintf("%s (%s:%d)", sr.Title, sr.File, sr.Line),
			Description:    sastDescription(sr),
			Severity:       sr.Severity,
			CWE:            sr.CWE,
			Sources:        []string{"synapse-pattern-sast"},
			Confidence:     confidence,
			Class:          finding.ClassFirstParty,
			Scope:          scope,
			Reachability:   vulnerability.Reachability(scope, true),
			Impact:         vulnerability.Impact(sr.Severity, scope),
			Priority:       sastPriority(sr.Severity),
			Status:         finding.StatusOpen,
			Kind:           sastKind(sr),
			RuleKey:        sr.RuleID,
			DedupKey:       dedup,
			SourceLocation: sourceLocation(sr.File, sr.Line),
			Audit:          shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}
	return out
}

// sastKind routes a pattern-SAST raw to the right finding kind so security weaknesses (Kind=sast)
// are not diluted by style/quality lint in the output: a maintainability code-smell becomes
// Kind=quality and a likely bug becomes Kind=reliability. An empty classification (the default for
// the security-focused rules) stays Kind=sast.
func sastKind(sr ports.SASTRawFinding) finding.Kind {
	switch sr.RuleQuality {
	case "maintainability":
		return finding.KindQuality
	case "reliability":
		return finding.KindReliability
	default:
		return finding.KindSAST
	}
}

// nonProductionSecretPath reports whether a secret hit sits in a test/fixture/example/docs/detector
// path rather than shippable code. Such hits are overwhelmingly fake credentials (test doubles,
// documentation samples, docker-compose dev defaults) or the secret-scanner's OWN detector patterns —
// reporting them as leaked production credentials is noise. Suppressed by default; --include-test keeps them.
func nonProductionSecretPath(p string) bool {
	lp := strings.ToLower(filepath.ToSlash(p))
	base := lp[strings.LastIndex(lp, "/")+1:]
	for _, seg := range []string{"/test/", "/tests/", "/testdata/", "/fixtures/", "/fixture/",
		"/examples/", "/example/", "/mock/", "/mocks/", "/docs/", "/doc/", "/samples/", "/testing/"} {
		if strings.Contains(lp, seg) {
			return true
		}
	}
	if strings.HasSuffix(lp, "_test.go") || strings.HasSuffix(lp, ".test.js") || strings.HasSuffix(lp, ".test.ts") ||
		strings.HasSuffix(lp, ".spec.js") || strings.HasSuffix(lp, ".spec.ts") || strings.Contains(base, "_test.") ||
		strings.HasSuffix(lp, ".md") || strings.HasSuffix(lp, ".sample") || strings.HasSuffix(lp, ".example") ||
		strings.HasPrefix(base, "docker-compose") || base == "patterns.yaml" || base == "patterns.yml" {
		return true
	}
	return false
}

// CredentialScan names each source file in which a detector saw a credential: a hit of the secret scan, or of a
// rule for a hardcoded credential. It includes the hits that a filter keeps out of the findings, and holds no
// part of a credential.
type CredentialScan struct {
	Files []string `json:"files"`
}

func (c *CredentialScan) add(files ...string) {
	if c == nil {
		return // the secret scan was incomplete, which further hits do not change
	}
	c.Files = append(c.Files, files...)
	slices.Sort(c.Files)
	c.Files = slices.Compact(c.Files)
}

func secretFiles(raws []ports.SecretRawFinding) []string {
	files := make([]string, 0, len(raws))
	for _, raw := range raws {
		files = append(files, raw.File)
	}
	return files
}

func credentialSASTFiles(raws []ports.SASTRawFinding) []string {
	var files []string
	for _, raw := range raws {
		if slices.ContainsFunc(cweTokens(raw.CWE), sourcepolicy.CredentialCWE) {
			files = append(files, raw.File)
		}
	}
	return files
}

func credentialQualityFiles(findings []finding.Finding) []string {
	var files []string
	for _, item := range findings {
		if item.SourceLocation != nil && slices.ContainsFunc(cweTokens(item.CWE), sourcepolicy.CredentialCWE) {
			files = append(files, item.SourceLocation.File)
		}
	}
	return files
}

func credentialConfigurationFiles(raws []ports.MisconfigRawFinding) []string {
	var files []string
	for _, raw := range raws {
		if sourcepolicy.CredentialConfigurationRule(raw.RuleID) {
			files = append(files, raw.File)
		}
	}
	return files
}

// buildSecretFindings turns redacted secret hits into ungated Kind=secret findings (deterministic,
// publishable like SCA). The Match is already redacted by the scanner, so the raw credential is never
// stored in the finding, the evidence seal, or the report.
func buildSecretFindings(engagementID shared.ID, raws []ports.SecretRawFinding, now time.Time, minSeverity shared.Severity, includeTest bool) []finding.Finding {
	min := shared.SeverityRank(minSeverity)
	kept := make([]ports.SecretRawFinding, 0, len(raws))
	for _, sr := range raws {
		if sr.Severity != shared.SeverityUnknown && shared.SeverityRank(sr.Severity) < min {
			continue
		}
		// Suppress test/fixture/docs/detector-pattern hits by default (fake creds, not leaked
		// production secrets); --include-test keeps them for completeness.
		if !includeTest && nonProductionSecretPath(sr.File) {
			continue
		}
		kept = append(kept, sr)
	}
	spreadByIndex, skip := groupHistorySightings(kept)

	out := make([]finding.Finding, 0, len(kept))
	for i, sr := range kept {
		if skip[i] {
			continue
		}
		// Dedup on rule+file+line so a re-scan updates in place (1:1). A git-history hit adds a "history"
		// marker, plus its introducing commit when resolved, so a committed-then-removed secret is its own
		// finding rather than colliding with a working-tree one at the same path:line.
		dedup := "secret:" + sr.RuleID + ":" + sr.File + ":" + strconv.Itoa(sr.Line)
		if sr.FromHistory {
			dedup += ":history"
			if sr.Commit != "" {
				dedup += ":" + sr.Commit
			}
		}
		scope := rootRelativeFileScope(sr.File)
		out = append(out, finding.Finding{
			ID:           findingID(engagementID, dedup),
			EngagementID: engagementID,
			Title:        fmt.Sprintf("%s (%s:%d)", sr.Title, sr.File, sr.Line),
			Description:  secretDescription(sr) + secretSpreadSentence(spreadByIndex[i]),
			Severity:     sr.Severity,
			Sources:      []string{"synapse-secret-scan"},
			Confidence:   secretFindingConfidence(sr),
			Class:        finding.ClassFirstParty,
			Scope:        scope,
			// Reachability/Impact are left empty on purpose: a hardcoded secret is a PRESENCE fact, not a
			// reachable-code weakness, so the scope+severity impact model the SAST loop uses does not apply.
			Priority:       sastPriority(sr.Severity),
			Status:         finding.StatusOpen,
			Kind:           finding.KindSecret,
			RuleKey:        sr.RuleID,
			DedupKey:       dedup,
			SourceLocation: sourceLocation(sr.File, sr.Line),
			Audit:          shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}
	return out
}

// secretHistorySpread describes how widely one leaked credential appears in the repository history.
type secretSpread struct {
	occurrences int
	files       int
	commits     int
	firstSeen   string
}

// groupHistorySightings collapses every git-history sighting of the SAME credential into one representative.
//
// A history hit is a LEAKED CREDENTIAL, not a line to edit: the blob carrying it is already immutable, and
// the remediation is one rotation however many commits hold it. Keying each sighting separately turned 50
// leaked credentials in one live repository into 581 rows, the same per-commit inflation gitleaks produces
// (163 rows for 33 credentials), and it is not what an operator acts on. A working-tree hit is left alone,
// because there each location is a line to change.
//
// The representative is the EARLIEST sighting, ordered by FirstSeen then commit, file and line, so it is
// canonical rather than a product of scan order: adding new commits cannot move it, and the dedup key
// therefore stays stable across scans. The credential's fingerprint groups the sightings and is deliberately
// NOT part of the dedup key, because a dedup key ships in exports and a digest of a WEAK credential is a
// crackable hash of it.
//
// It returns the spread keyed by the representative's index in kept, and the set of indices to skip.
func groupHistorySightings(kept []ports.SecretRawFinding) (map[int]secretSpread, map[int]bool) {
	members := make(map[string][]int)
	var order []string
	for i, sr := range kept {
		if !sr.FromHistory || sr.Fingerprint == "" {
			continue
		}
		key := sr.RuleID + "\x00" + sr.Fingerprint
		if _, seen := members[key]; !seen {
			order = append(order, key)
		}
		members[key] = append(members[key], i)
	}
	spreads := make(map[int]secretSpread, len(order))
	skip := make(map[int]bool)
	for _, key := range order {
		idx := members[key]
		if len(idx) == 1 {
			continue // one sighting: nothing to collapse and no spread worth stating
		}
		best := idx[0]
		files := make(map[string]struct{}, len(idx))
		commits := make(map[string]struct{}, len(idx))
		for _, i := range idx {
			sr := kept[i]
			files[sr.File] = struct{}{}
			if sr.Commit != "" {
				commits[sr.Commit] = struct{}{}
			}
			if earlierSighting(sr, kept[best]) {
				best = i
			}
		}
		for _, i := range idx {
			if i != best {
				skip[i] = true
			}
		}
		// The earliest date shown is the representative's own, so the sentence and the dedup key name the
		// same sighting. A dated sighting always outranks an undated one, so this is empty only when no
		// sighting of the credential has a date.
		spreads[best] = secretSpread{occurrences: len(idx), files: len(files), commits: len(commits), firstSeen: kept[best].FirstSeen}
	}
	return spreads, skip
}

// earlierSighting orders two sightings of one credential so the representative is canonical. A sighting with
// a resolved date wins over one without, because an unattributed hit cannot be placed in time. Dates are
// compared as instants: FirstSeen keeps the author's UTC offset, so 2026-01-01T01:00:00+03:00 is earlier
// than 2025-12-31T23:00:00Z even though it sorts later as a string. Sightings at the same instant fall
// through to commit, file and line, then to the raw date text, so the order never depends on scan order.
func earlierSighting(a, b ports.SecretRawFinding) bool {
	if (a.FirstSeen == "") != (b.FirstSeen == "") {
		return a.FirstSeen != ""
	}
	if c := compareFirstSeen(a.FirstSeen, b.FirstSeen); c != 0 {
		return c < 0
	}
	if a.Commit != b.Commit {
		return a.Commit < b.Commit
	}
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != b.Line {
		return a.Line < b.Line
	}
	return a.FirstSeen < b.FirstSeen
}

// compareFirstSeen orders two RFC 3339 dates by the instant they name: -1 when a is earlier, 1 when b is
// earlier, 0 when they name the same instant. A date that parses outranks one that does not, and two
// unparseable dates compare as text, so the order stays total and deterministic.
func compareFirstSeen(a, b string) int {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	switch {
	case errA == nil && errB == nil:
		return ta.Compare(tb)
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

// secretSpreadSentence states how widely one leaked credential appears, so an operator sees the one rotation
// to perform and how much of the history still exposes the value.
func secretSpreadSentence(s secretSpread) string {
	if s.occurrences <= 1 {
		return ""
	}
	out := fmt.Sprintf(" This credential appears %s in the repository history", pluralCount(s.occurrences, "time"))
	if s.files > 1 {
		out += fmt.Sprintf(", across %s", pluralCount(s.files, "file"))
	}
	if s.commits > 1 {
		out += fmt.Sprintf(", in %s", pluralCount(s.commits, "commit"))
	}
	out += "."
	if s.firstSeen != "" {
		out += " Earliest sighting: " + s.firstSeen + "."
	}
	out += " Rewriting history does not rotate it; rotate the credential once and the whole spread is closed."
	return out
}

func pluralCount(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// lowSignalSecretRules are the entropy/context-based secret rules whose matches carry more false
// positives than the fixed-prefix vendor-token rules (AKIA…, ghp_…, glpat-…, xox…, PEM blocks, etc.).
// Everything not listed here is a distinctive fixed-format token, so a match is high-confidence.
var lowSignalSecretRules = map[string]bool{
	"generic-secret":        true, // catch-all high-entropy assignment
	"generic-high-entropy":  true, // keyword-free high-entropy blob (D6.7); always quarantined to needs-verify
	"aws-secret-access-key": true, // entropy-only 40-char base64, no distinctive prefix
	"db-connection-string":  true, // credential embedded in an otherwise ordinary URL
	"jwt":                   true, // JWTs are common and frequently non-secret
	// A password read from a JDBC URL or a Spring datasource key: the key is the anchor, the value has no
	// distinctive shape, which is db-connection-string's case.
	"jdbc-connection-string":        true,
	"jdbc-oracle-connection-string": true,
	"spring-datasource-password":    true,
}

// keywordFreeEntropyRule is the D6.7 detector whose keyword-free hits are always routed to needs-verify.
const keywordFreeEntropyRule = "generic-high-entropy"

// quarantineUnkeyedEntropySecrets routes keyword-free high-entropy secret hits (the generic-high-entropy
// rule, D6.7) into the needs-verify queue: they stay reported and evidence-sealed, but are exempt from the
// --fail-on gate, because a bare high-entropy blob with no adjacent keyword is lower-confidence and must not
// fail a build on its own. It runs unconditionally (independent of detection priority), never removes a
// finding, and skips a hit already accepted (suppressed) or already queued.
func quarantineUnkeyedEntropySecrets(res *ScanResult) {
	if res == nil {
		return
	}
	queued := res.NeedsVerifyKeys()
	if queued == nil {
		queued = map[string]bool{}
	}
	accepted := res.SuppressedKeys()
	for _, f := range res.Findings {
		if f.RuleKey != keywordFreeEntropyRule {
			continue
		}
		if queued[f.DedupKey] || accepted[f.DedupKey] {
			continue
		}
		res.NeedsVerification = append(res.NeedsVerification, NeedsVerifyFinding{
			DedupKey: f.DedupKey, Title: f.Title,
			Reason: "keyword-free high-entropy string (unverified) – verify before acting",
		})
		queued[f.DedupKey] = true // dedup within this pass
	}
}

// secretRuleConfidence tags a secret finding's confidence: high for the fixed-prefix vendor-token rules
// (a match is structurally unambiguous), medium for the entropy/context-based rules above — so
// --min-confidence can filter the noisier ones.
func secretRuleConfidence(ruleID string) string {
	if lowSignalSecretRules[ruleID] {
		return vulnerability.ConfidenceMedium
	}
	return vulnerability.ConfidenceHigh
}

func secretDescription(sr ports.SecretRawFinding) string {
	base := fmt.Sprintf("A %s secret was detected (rule %s). Rotate the credential and remove it from source; prefer a secret manager or environment injection. Match (redacted): %s",
		sr.Category, sr.RuleID, sr.Match)
	if sr.Commit != "" {
		commit := sr.Commit
		if len(commit) > 12 {
			commit = commit[:12] // short hash for readability; the full id is the dedup key
		}
		attribution := "Found in git history, introduced in commit " + commit
		if sr.Author != "" {
			attribution += " by " + sr.Author
		}
		if sr.FirstSeen != "" {
			attribution += " on " + sr.FirstSeen
		}
		base += ". " + attribution + ". Rotate it: a committed-then-removed secret remains recoverable from the repository history."
	}
	// Active-verification verdict (D6.3), when the opt-in check ran. Verified is the strongest signal (a
	// live credential); unverified never removes the finding (a rotated/revoked secret is still a leak).
	switch sr.Verified {
	case ports.SecretVerified:
		base += " Active verification confirmed this credential is LIVE against its provider; rotate it immediately."
	case ports.SecretUnverified:
		base += " Active verification found this credential is not currently live (it may have been rotated or revoked); still remove it from source."
	}
	return base
}

// secretFindingConfidence tags a secret finding's confidence, raising an actively-verified live credential
// to very_high — strictly ABOVE the high base the fixed-prefix vendor-token rules already carry, so a
// confirmed-live leak is observably distinguished from an unchecked one and sorts to the top (the D6.3
// "raises above needs-verify" signal). An unverified or unknown verdict keeps the rule's base confidence, so
// a check that could not confirm the credential never lowers or suppresses the finding.
func secretFindingConfidence(sr ports.SecretRawFinding) string {
	if sr.Verified == ports.SecretVerified {
		return vulnerability.ConfidenceVeryHigh
	}
	return secretRuleConfidence(sr.RuleID)
}

// buildMisconfigFindings turns insecure IaC/config settings into ungated Kind=misconfig findings
// (deterministic, publishable like SCA). Each is a first-party presence fact located at file:line.
func buildMisconfigFindings(engagementID shared.ID, raws []ports.MisconfigRawFinding, now time.Time, minSeverity shared.Severity) []finding.Finding {
	min := shared.SeverityRank(minSeverity)
	out := make([]finding.Finding, 0, len(raws))
	for _, mr := range raws {
		if mr.Severity != shared.SeverityUnknown && shared.SeverityRank(mr.Severity) < min {
			continue
		}
		// Dedup on rule+file+line so a re-scan updates in place (1:1).
		dedup := "misconfig:" + mr.RuleID + ":" + mr.File + ":" + strconv.Itoa(mr.Line)
		if mr.Rendered != "" {
			// A rendered finding's authored File:Line can be shared by several rendered resources: two
			// overlays over one base, or two containers that both fall back to the resource declaration.
			// The render and the resource keep each its own stored row; the display keeps the shared line.
			dedup += ":" + mr.Rendered + ":" + mr.Resource
		} else if mr.ListItem != "" {
			dedup += ":" + mr.ListItem + ":" + mr.Resource
		}
		scope := rootRelativeFileScope(mr.File)
		location := sourceLocation(mr.File, mr.Line)
		if location != nil {
			location.Origin = mr.Location
		}
		out = append(out, finding.Finding{
			ID:           findingID(engagementID, dedup),
			EngagementID: engagementID,
			Title:        fmt.Sprintf("%s (%s:%d)", mr.Title, mr.File, mr.Line),
			Description:  misconfigDescription(mr),
			Severity:     mr.Severity,
			Sources:      []string{"synapse-misconfig"},
			Confidence:   vulnerability.ConfidenceForSources(1),
			Class:        finding.ClassFirstParty,
			Scope:        scope,
			// Reachability/Impact are left empty on purpose: a misconfiguration is a static PRESENCE fact
			// in a config file, not a reachable-code weakness, so the SAST scope+severity impact model
			// does not apply.
			Priority:       sastPriority(mr.Severity),
			Status:         finding.StatusOpen,
			Kind:           finding.KindMisconfig,
			RuleKey:        mr.RuleID,
			DedupKey:       dedup,
			SourceLocation: location,
			Audit:          shared.Audit{CreatedAt: now, UpdatedAt: now},
		})
	}
	return out
}

func misconfigDescription(mr ports.MisconfigRawFinding) string {
	res := strings.TrimSpace(mr.Resource)
	out := fmt.Sprintf("[%s] %s", mr.RuleID, mr.Description)
	if res != "" {
		out = fmt.Sprintf("%s [%s]. %s", res, mr.RuleID, mr.Description)
	}
	if mr.ListItem != "" {
		out += " List item: " + mr.ListItem + "."
	}
	if note := misconfigLocationNote(mr.Location); note != "" {
		out += " " + note
	}
	if note := misconfigRenderNote(mr.Rendered); note != "" {
		out += " " + note
	}
	return out
}

// misconfigRenderNote names the render and the namespace of a finding evaluated on rendered manifests.
// Rendered resources that differ only in namespace share File:Line, rule and resource label, so without
// this their expanded records read the same. rendered is "kustomization|namespace", empty for a file
// scanned as written.
func misconfigRenderNote(rendered string) string {
	if rendered == "" {
		return ""
	}
	render, namespace := rendered, ""
	if i := strings.LastIndex(rendered, "|"); i >= 0 {
		render, namespace = rendered[:i], rendered[i+1:]
	}
	switch {
	case render != "" && namespace != "":
		return fmt.Sprintf("Rendered by %s in namespace %s.", render, namespace)
	case render != "":
		return fmt.Sprintf("Rendered by %s.", render)
	case namespace != "":
		return fmt.Sprintf("Rendered in namespace %s.", namespace)
	}
	return ""
}

// misconfigLocationNote says what File:Line points at when the finding was evaluated on a rendered manifest
// and the location is not the authored line of the reported field.
func misconfigLocationNote(location string) string {
	switch location {
	case ports.MisconfigLocationResource:
		return "Location: the resource declaration. The rule describes the resource as a whole or a field it lacks, or no single authored line supplied the rendered value."
	case ports.MisconfigLocationPatch:
		return "Location: the kustomization entry of the inline patch that set this field. The patch is a folded scalar, so the field's own line inside it is not known; the resource is declared elsewhere."
	case ports.MisconfigLocationRender:
		return "Location: the kustomization that produced the resource. No scanned file declares it, so it was generated or renamed during the build."
	}
	return ""
}

func sastDescription(sr ports.SASTRawFinding) string {
	desc := strings.TrimSpace(sr.Description)
	proof := []string{}
	if sr.OWASP2025 != "" {
		proof = append(proof, "OWASP/CWE mapping: "+sr.OWASP2025+" / "+sr.CWE)
	}
	if sr.EntryPoint != "" && sr.EntryPoint != sr.Route {
		proof = append(proof, "Entrypoint/control: "+sr.EntryPoint)
	}
	if sr.Source != "" {
		proof = append(proof, "Source: "+sr.Source)
	}
	if sr.SourceEvidence != "" {
		proof = append(proof, "Source evidence: "+sr.SourceEvidence)
	}
	if sr.Sink != "" {
		proof = append(proof, "Sink/control: "+sr.Sink)
	}
	if sr.SinkEvidence != "" {
		proof = append(proof, "Sink evidence: "+sr.SinkEvidence)
	}
	if sr.ControlEvidence != "" {
		proof = append(proof, "Control evidence: "+sr.ControlEvidence)
	}
	if sr.RouteMiddleware != "" {
		proof = append(proof, "Route middleware: "+sr.RouteMiddleware)
	}
	if sr.AuthEvidence != "" {
		proof = append(proof, "Auth evidence: "+sr.AuthEvidence)
	}
	if sr.Exposure != "" {
		proof = append(proof, "Exposure: "+sr.Exposure)
	}
	if sr.TrustBoundary != "" {
		proof = append(proof, "Trust boundary: "+sr.TrustBoundary)
	}
	if sr.Impact != "" {
		proof = append(proof, "Impact hypothesis: "+sr.Impact)
	}
	if sr.Route != "" {
		proof = append(proof, "Route reachability: "+sr.Route)
	}
	if sr.AuthScope != "" {
		auth := sr.AuthScope
		if sr.RoleCheck != "" {
			auth += " (" + sr.RoleCheck + ")"
		}
		proof = append(proof, "Auth/role context: "+auth)
	}
	if sr.DataFlow != "" {
		proof = append(proof, "Dataflow: "+sr.DataFlow)
	}
	if sr.DataFlowEvidence != "" {
		proof = append(proof, "Dataflow evidence: "+sr.DataFlowEvidence)
	}
	if sr.DataFlowConfidence != "" {
		proof = append(proof, "Dataflow confidence: "+sr.DataFlowConfidence)
	}
	if sr.ValidationMethod != "" || sr.ValidationDisposition != "" {
		validation := strings.TrimSpace(sr.ValidationMethod + " / " + sr.ValidationDisposition)
		validation = strings.Trim(validation, " /")
		proof = append(proof, "Validation receipt: "+validation)
	}
	if sr.Preconditions != "" {
		proof = append(proof, "Preconditions/proof gaps: "+sr.Preconditions)
	}
	if sr.CounterEvidence != "" {
		proof = append(proof, "Counterevidence: "+sr.CounterEvidence)
	}
	if sr.ValidationRubric != "" {
		proof = append(proof, "Validation rubric: "+sr.ValidationRubric)
	}
	if sr.Exploitability != "" {
		proof = append(proof, "Exploitability validation: "+sr.Exploitability)
	}
	if sr.AttackPath != "" {
		proof = append(proof, "Attack-path calibration: "+sr.AttackPath)
	}
	if sr.SeverityRationale != "" {
		proof = append(proof, "Severity rationale: "+sr.SeverityRationale)
	}
	if len(proof) == 0 {
		return desc
	}
	if desc != "" {
		desc += "\n\n"
	}
	return desc + "AppSec validation envelope:\n- " + strings.Join(proof, "\n- ")
}

// sastPriority maps a SAST severity to the unified risk priority (1 highest.. 5). SAST hits have no
// KEV/EPSS, so priority comes straight from severity; 1 stays reserved for KEV-driven SCA findings.
func sourceLocation(file string, line int) *finding.SourceLocation {
	location := &finding.SourceLocation{File: file, StartLine: line, EndLine: line}
	if location.Validate() != nil {
		return nil
	}
	return location
}

func sastPriority(sev shared.Severity) int {
	switch sev {
	case shared.SeverityCritical, shared.SeverityHigh:
		return 2
	case shared.SeverityMedium:
		return 3
	default:
		return 4
	}
}

// buildCodeQualityFindings stamps the transient code-quality producer output with
// the engagement identity and audit fields required by the finding store.
func buildCodeQualityFindings(engagementID shared.ID, items []finding.Finding, now time.Time) []finding.Finding {
	out := make([]finding.Finding, 0, len(items))
	for _, item := range items {
		scope := rootRelativeFileScope(codeQualityFile(item.DedupKey))
		item.ID = findingID(engagementID, item.DedupKey)
		item.EngagementID = engagementID
		item.Scope = scope
		item.Reachability = vulnerability.Reachability(scope, true)
		item.Impact = vulnerability.Impact(item.Severity, scope)
		item.Priority = sastPriority(item.Severity)
		item.Audit = shared.Audit{CreatedAt: now, UpdatedAt: now}
		out = append(out, item)
	}
	return out
}

// rootRelativeFileScope classifies a SAST, secret, misconfig or code-quality finding by its file. The ports
// contract makes that file relative to the scanned source root, so the directory heuristics see only the
// project's own directories. A producer that breaks the contract with an absolute path gets the file name
// alone classified (sbom.ClassifyScope with no root), so a demo/ or test/ above the checkout never demotes
// the finding out of the gate.
func rootRelativeFileScope(file string) string {
	return sbom.ClassifyScope("", file, "")
}

func codeQualityFile(dedupKey string) string {
	parts := strings.Split(dedupKey, ":")
	if len(parts) < 5 || parts[0] != "cq" {
		return ""
	}
	return strings.Join(parts[3:len(parts)-1], ":")
}

// findingID is a stable id derived from the engagement + dedup key, so the same
// issue always maps to the same finding across re-scans.
func findingID(engagementID shared.ID, dedupKey string) shared.ID {
	sum := sha256.Sum256([]byte(engagementID.String() + "|" + dedupKey))
	return shared.ID(hex.EncodeToString(sum[:16]))
}

// vulnDedupKey is the idempotency key for a vuln-derived finding (advisory+component+version). It is the
// single source of truth shared by buildFindings (which sets it as the finding's DedupKey) and
// reachabilitySubjects (which joins back to it) – so the reachability subject's FindingID provably matches
// a persisted finding and the two can never drift.
func vulnDedupKey(v vulnerability.Vulnerability) string {
	return vulnerability.DedupKey(v.ID, v.Component, v.Version)
}

// SuppressedFinding marks a finding a .synapseignore rule accepts. CRUCIALLY the finding STAYS in the
// actionable Findings set – reported, persisted, and sealed into the evidence chain like any other, so a
// suppression can never hide a finding from a deliverable or the tamper-evident record. This record only
// ADDS an accepted-risk annotation (which rule matched, and why) that a CI --fail-on gate consults to
// exempt the finding. Governance over Trivy: acceptance suppresses the GATE, not the finding's visibility.
type SuppressedFinding struct {
	DedupKey string `json:"dedup_key"` // the accepted finding's key (also its --fail-on gate-exemption key)
	Title    string `json:"title"`
	RuleID   string `json:"rule_id"` // the .synapseignore id that matched (a CVE/GHSA or a dedup key)
	Reason   string `json:"reason,omitempty"`
}

// applySuppressions ANNOTATES findings matched by the .synapseignore policy as accepted-risk (in
// SuppressedFindings) without removing them from res.Findings, and records expired + malformed rule ids so
// they get fixed. A finding matches on its exact dedup key, its advisory id as printed in the report, or any
// alias of that advisory, so a rule naming CVE-2023-4863 still matches the finding reported as the GHSA that
// aliases it. Deterministic; nothing is removed, so nothing can be hidden – only the CI gate is exempted.
func applySuppressions(res *ScanResult, set ignore.Set, now time.Time) {
	if res == nil || len(set) == 0 {
		return
	}
	advisoryIDs := vulnerability.MatchIDsByDedupKey(res.Vulnerabilities)
	for _, f := range res.Findings {
		ids := append([]string{f.DedupKey}, advisoryIDs[f.DedupKey]...)
		if rule, matched := set.Match(ids, now); matched {
			res.SuppressedFindings = append(res.SuppressedFindings, SuppressedFinding{DedupKey: f.DedupKey, Title: f.Title, RuleID: rule.ID, Reason: rule.Reason})
		}
	}
	for _, r := range set.Expired(now) {
		res.ExpiredSuppressions = append(res.ExpiredSuppressions, r.ID)
	}
	for _, r := range set.Malformed() {
		res.MalformedSuppressions = append(res.MalformedSuppressions, r.ID)
	}
}

// applyVEX annotates findings that an in-repo OpenVEX not_affected/fixed statement targets as accepted-risk
// on the SAME retain-and-mark surface as .synapseignore: the finding STAYS in res.Findings (reported +
// sealed), only exempted from the --fail-on gate, with the VEX justification as the reason. A statement
// matches by advisory id or any alias of it, plus component (+ version), via the shared domain/vex
// matcher. Nothing is removed.
func applyVEX(res *ScanResult, doc vex.Document) {
	if res == nil || len(doc.Statements) == 0 {
		return
	}
	// Index the findings by every id a statement may name, so each statement reaches its candidates with one
	// map read: the advisory id parsed from the dedup key, plus the vuln's MatchIDs.
	advisoryIDs := vulnerability.MatchIDsByDedupKey(res.Vulnerabilities)
	type productKey struct{ component, version string }
	keys := make([]productKey, len(res.Findings))
	index := vex.AdvisoryIndex{}
	for i, f := range res.Findings {
		a, comp, ver, ok := vulnerability.ParseDedupKey(f.DedupKey)
		if !ok {
			continue
		}
		keys[i] = productKey{comp, ver}
		index.Add(i, append([]string{a}, advisoryIDs[f.DedupKey]...)...)
	}
	accepted := make(map[string]bool, len(res.SuppressedFindings))
	for _, sf := range res.SuppressedFindings {
		accepted[sf.DedupKey] = true // don't double-annotate a finding already accepted (.synapseignore or earlier stmt)
	}
	for _, st := range doc.Statements {
		if !st.Suppresses() { // only not_affected / fixed exempt the gate; affected/under_investigation don't
			continue
		}
		// A `not_affected` asserts "not exploitable" (a reachability claim); `fixed` asserts remediation
		// (orthogonal to reachability). Only the former is reconciled against Synapse's own reachability.
		notAffected := strings.EqualFold(strings.TrimSpace(st.Status), "not_affected")
		for _, i := range st.Candidates(index) {
			f := res.Findings[i]
			if accepted[f.DedupKey] {
				continue
			}
			if !st.TargetsProduct(keys[i].component, keys[i].version) {
				continue
			}
			// Reachability reconciliation (EPIC #1042, #1-bar): a not_affected must not exempt the CI gate for a
			// finding Synapse independently PROVED reachable (a finding-level reachable verdict, e.g. a runtime
			// or DAST hit). The finding stays actionable and the conflict is surfaced, mirroring the
			// control-plane VEX guard. (Call-graph reachability is judgment-scoped and lives on the control
			// plane, not in this in-scan path; the finding field is the reachability signal available here.)
			if notAffected && f.Reachability == string(judgment.Reachable) {
				res.SourceWarnings = append(res.SourceWarnings, fmt.Sprintf(
					"in-repo VEX not_affected for %q was NOT applied to a Synapse-reachable finding (%s); it stays on the gate",
					st.Vulnerability, f.DedupKey))
				continue
			}
			accepted[f.DedupKey] = true
			reason := "VEX " + st.Status
			if st.Justification != "" {
				reason += ": " + st.Justification
			}
			res.SuppressedFindings = append(res.SuppressedFindings, SuppressedFinding{DedupKey: f.DedupKey, Title: f.Title, RuleID: st.Vulnerability, Reason: reason})
		}
	}
}

// NeedsVerifyFinding marks a vuln finding the precise detection-priority quarantined as lower-confidence
// (a single, uncorroborated detection source, and not KEV). The finding STAYS in Findings (reported +
// evidence-sealed); this only labels it needs-verify and exempts it from the --fail-on gate – the
// "quarantine into a verify queue, don't drop" alternative to Trivy dropping imprecise matches.
type NeedsVerifyFinding struct {
	DedupKey string `json:"dedup_key"`
	Title    string `json:"title"`
	Reason   string `json:"reason"`
}

// applyDetectionPriority, in precise mode, quarantines single-source (uncorroborated) non-KEV vuln findings
// into res.NeedsVerification WITHOUT removing them. KEV (actively exploited), multi-source (corroborated),
// and non-vuln findings (deterministic SAST/secret/misconfig/license) always stay actionable. Comprehensive
// mode is a no-op. Deterministic; nothing is removed, so nothing is hidden – only the gate is exempted.
func applyDetectionPriority(res *ScanResult, priority string) {
	if res == nil || priority != DetectionPrecise {
		return
	}
	verified := res.SuppressedKeys() // already-accepted findings aren't re-labeled needs-verify
	for _, f := range res.Findings {
		if !strings.HasPrefix(f.DedupKey, "vuln:") { // only advisory-vuln findings; first-party stays actionable
			continue
		}
		if f.KEV || len(f.Sources) > 1 || verified[f.DedupKey] { // KEV + corroborated + accepted stay as-is
			continue
		}
		res.NeedsVerification = append(res.NeedsVerification, NeedsVerifyFinding{
			DedupKey: f.DedupKey, Title: f.Title,
			Reason: "≤1 detection source (uncorroborated) – verify before acting",
		})
	}
}

// NeedsVerifyKeys returns the dedup keys a CI gate should exempt from --fail-on (the needs-verify queue).
func (r *ScanResult) NeedsVerifyKeys() map[string]bool {
	if len(r.NeedsVerification) == 0 {
		return nil
	}
	m := make(map[string]bool, len(r.NeedsVerification))
	for _, n := range r.NeedsVerification {
		m[strings.TrimSpace(n.DedupKey)] = true
	}
	return m
}

// SuppressedKeys returns the dedup keys a CI gate should exempt from --fail-on (the accepted-risk set).
func (r *ScanResult) SuppressedKeys() map[string]bool {
	if len(r.SuppressedFindings) == 0 {
		return nil
	}
	m := make(map[string]bool, len(r.SuppressedFindings))
	for _, s := range r.SuppressedFindings {
		m[strings.TrimSpace(s.DedupKey)] = true
	}
	return m
}

// reachabilitySubjects builds the per-finding reachability inputs: each PROMOTED finding that maps
// to an advisory carrying affected symbols becomes a subject keyed by the real finding id. Joining via the
// finding's DedupKey (the "vuln:id:component:version" key buildFindings derives) guarantees the subject's
// FindingID matches a persisted finding, and only advisories with symbols (the Go vuln DB form) are worth
// a symbol-level reachability query – non-symbol findings are skipped.
func reachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability) []ports.ReachabilitySubject {
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		if v, ok := byDedup[f.DedupKey]; ok && len(v.AffectedSymbols) > 0 {
			subs = append(subs, ports.ReachabilitySubject{
				FindingID:   f.ID,
				Symbols:     v.AffectedSymbols,
				PackagePURL: v.PackagePURL,
			})
		}
	}
	return subs
}

// goBinaryReachabilitySubjects narrows the raise-only binary analyzer to Go components whose advisory
// identity can be tied back to the scanned SBOM. It encodes the exact module PURL with each affected symbol,
// so an advisory from another ecosystem or module cannot raise a finding through an unrelated Go binary.
// A gap in this attribution is no coverage: the original finding remains reported and no judgment is made.
func goBinaryReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	type candidate struct {
		identity goPackageIdentity
		purl     string
		symbols  map[string]struct{}
		invalid  bool
	}

	byDedup := make(map[string]*candidate, len(vulns))
	for _, v := range vulns {
		key := vulnDedupKey(v)
		identity, ok := goVulnerabilityIdentity(v)
		if existing, exists := byDedup[key]; exists {
			// A single persisted finding cannot safely stand for contradictory vulnerability records.
			// Keep the raw PURL comparison exact: even PURLs with an equivalent parsed package/version can
			// carry distinct qualifiers, and collapsing them would turn an attribution ambiguity into a proof.
			// Reject the group rather than selecting whichever source happened to arrive last.
			if !ok || existing.identity != identity || existing.purl != v.PackagePURL {
				existing.invalid = true
				continue
			}
			for _, symbol := range v.AffectedSymbols {
				if symbol = strings.TrimSpace(symbol); symbol != "" {
					existing.symbols[symbol] = struct{}{}
				}
			}
			continue
		}
		entry := &candidate{identity: identity, purl: v.PackagePURL, symbols: map[string]struct{}{}}
		if !ok {
			entry.invalid = true
		}
		for _, symbol := range v.AffectedSymbols {
			if symbol = strings.TrimSpace(symbol); symbol != "" {
				entry.symbols[symbol] = struct{}{}
			}
		}
		byDedup[key] = entry
	}

	sbomIdentities := make(map[goPackageIdentity]bool)
	if doc != nil {
		for _, component := range doc.Components {
			if identity, ok := goComponentIdentity(component); ok {
				sbomIdentities[identity] = true
			}
		}
	}

	var subjects []ports.ReachabilitySubject
	for _, f := range findings {
		entry, ok := byDedup[f.DedupKey]
		if !ok || entry.invalid || len(entry.symbols) == 0 {
			continue
		}
		// A binary symbol alone does not prove which dependency it belongs to. Require an exact canonical
		// Go identity from this scan's SBOM; absent or non-Go-only SBOM data is no coverage.
		if !sbomIdentities[entry.identity] {
			continue
		}
		symbols := make([]string, 0, len(entry.symbols))
		for symbol := range entry.symbols {
			if subject, ok := gobinsubject.Encode(entry.purl, symbol); ok {
				symbols = append(symbols, subject)
			}
		}
		if len(symbols) == 0 {
			continue
		}
		sort.Strings(symbols)
		subjects = append(subjects, ports.ReachabilitySubject{FindingID: f.ID, Symbols: symbols, PackagePURL: entry.purl})
	}
	return subjects
}

type goPackageIdentity struct {
	packageName string
	version     string
}

func goVulnerabilityIdentity(v vulnerability.Vulnerability) (goPackageIdentity, bool) {
	if ecosystem := strings.TrimSpace(v.Ecosystem); ecosystem != "" && !strings.EqualFold(ecosystem, "go") {
		return goPackageIdentity{}, false
	}
	return goIdentity(strings.TrimSpace(v.Component), strings.TrimSpace(v.Version), v.PackagePURL)
}

func goComponentIdentity(component sbom.Component) (goPackageIdentity, bool) {
	return goIdentity(strings.TrimSpace(component.Name), strings.TrimSpace(component.Version), component.PURL)
}

func goIdentity(component, version, purl string) (goPackageIdentity, bool) {
	parsed, ok := gobinsubject.ParsePURL(purl)
	if !ok || component == "" || version == "" {
		return goPackageIdentity{}, false
	}
	packageName, purlVersion := parsed.Module, parsed.Version
	if packageName == "stdlib" {
		canonicalVersion := strings.TrimPrefix(purlVersion, "go")
		if canonicalVersion == "" || strings.TrimPrefix(version, "go") != canonicalVersion {
			return goPackageIdentity{}, false
		}
		if component != "stdlib" && component != "go"+canonicalVersion {
			return goPackageIdentity{}, false
		}
		return goPackageIdentity{packageName: packageName, version: canonicalVersion}, true
	}
	if component != packageName || version != purlVersion {
		return goPackageIdentity{}, false
	}
	return goPackageIdentity{packageName: packageName, version: purlVersion}, true
}

// pyReachabilitySubjects builds the per-finding inputs for TIER-1 Python import-reachability: each promoted
// finding whose vulnerable component is a PyPI package (identified by its SBOM component's pkg:pypi/ PURL)
// becomes a subject keyed by the real finding id, with the PyPI DISTRIBUTION name as the single symbol (the
// pyreach analyzer expands it to candidate import names). Unlike the Go path this needs NO affected symbols
// — the "is this package imported at all" question is package-level. Findings without a PyPI component are
// skipped (they get no Python reachability judgment).
func pyReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	pypi := map[string]bool{} // lowercased PyPI component name → true
	for _, c := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), "pkg:pypi/") {
			pypi[strings.ToLower(c.Name)] = true
		}
	}
	if len(pypi) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok || !pypi[strings.ToLower(v.Component)] {
			continue
		}
		subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: []string{v.Component}})
	}
	return subs
}

// pySymbolReachabilitySubjects builds Tier-2 Python subjects from the exact PyPI component identity and
// advisory-provided affected symbols. A missing or malformed symbol drops the entire finding: Tier-2 must
// never invent a callable or decide a negative from only the subset it happened to understand.
func pySymbolReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	purlByComponent := map[string]string{}
	for _, component := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(component.PURL)), "pkg:pypi/") {
			purlByComponent[strings.ToLower(component.Name)+"\x00"+component.Version] = component.PURL
		}
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, vulnerability := range vulns {
		byDedup[vulnDedupKey(vulnerability)] = vulnerability
	}
	var subjects []ports.ReachabilitySubject
	for _, item := range findings {
		vulnerability, ok := byDedup[item.DedupKey]
		if !ok || len(vulnerability.AffectedSymbols) == 0 {
			continue
		}
		purl := purlByComponent[strings.ToLower(vulnerability.Component)+"\x00"+vulnerability.Version]
		if purl == "" {
			continue
		}
		seen := map[string]bool{}
		encoded := make([]string, 0, len(vulnerability.AffectedSymbols))
		placeable := true
		for _, raw := range vulnerability.AffectedSymbols {
			subject, valid := pyreach.SymbolSubject(purl, raw)
			if !valid {
				placeable = false
				break
			}
			if !seen[subject] {
				seen[subject] = true
				encoded = append(encoded, subject)
			}
		}
		if placeable && len(encoded) > 0 {
			subjects = append(subjects, ports.ReachabilitySubject{FindingID: item.ID, Symbols: encoded})
		}
	}
	return subjects
}

// detectionSourceNames returns the names of the run detection sources – the cross-check "run set",
// so a source that ran but reported nothing for a vuln is correctly flagged as a disagreement.
func detectionSourceNames(sources []ports.DetectionSource) []string {
	out := make([]string, 0, len(sources))
	for _, src := range sources {
		out = append(out, src.Name())
	}
	return out
}

// jsReachabilitySubjects builds Tier-1 JavaScript reachability subjects. Unlike the Python builder, the
// symbol is the EXACT component purl rather than the package name: npm routinely installs several
// versions of one package, so a name alone would not say which one a reachability verdict is about.
func jsReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	// component name + version -> exact purl, for the npm slice of the document.
	purlByComponent := map[string]string{}
	for _, c := range doc.Components {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), "pkg:npm/") {
			continue
		}
		purlByComponent[strings.ToLower(c.Name)+"\x00"+c.Version] = c.PURL
	}
	if len(purlByComponent) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok {
			continue
		}
		purl, ok := purlByComponent[strings.ToLower(v.Component)+"\x00"+v.Version]
		if !ok {
			// Without an exact component identity there is no subject to answer for; saying nothing is
			// the honest outcome.
			continue
		}
		subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: []string{purl}})
	}
	return subs
}

// jsSymbolReachabilitySubjects builds TIER-2 JavaScript subjects: one per (component, affected export)
// pair, encoded as `pkg:npm/name@version#export`.
//
// It runs only for findings whose advisory names affected symbols. A vulnerability with no symbol has no
// Tier-2 question to ask — "which export" is the whole point — and asking it anyway would compare the
// package name against export names and come back not-reached for everything.
//
// A symbol the domain cannot place onto an export name (a deep import path, a nested member) is DROPPED
// rather than passed through, for the same reason: it could never match, so it would be sealed as a
// false negative at full confidence.
func jsSymbolReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	purlByComponent := map[string]string{}
	for _, c := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), "pkg:npm/") {
			purlByComponent[strings.ToLower(c.Name)+"\x00"+c.Version] = c.PURL
		}
	}
	if len(purlByComponent) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}

	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok || len(v.AffectedSymbols) == 0 {
			continue
		}
		purl, ok := purlByComponent[strings.ToLower(v.Component)+"\x00"+v.Version]
		if !ok {
			continue
		}
		// Every affected symbol must be placeable, or the finding gets NO tier-2 subject at all.
		//
		// Dropping only the unplaceable ones would leave the rest forming a subject, and the coordinator
		// concludes not-reachable when none of the symbols it was handed is reached — so an advisory
		// listing ["template", "Class.prototype.escape"] would be sealed not-reachable on the strength of
		// `template` alone, with the symbol nobody could evaluate silently discarded.
		symbols := make([]string, 0, len(v.AffectedSymbols))
		seen := map[string]bool{}
		placeable := true
		for _, raw := range v.AffectedSymbols {
			export, ok := jssymbols.NormalizeAffectedSymbol(v.Component, raw)
			if !ok {
				placeable = false
				break
			}
			subject, ok := jssymbols.Subject(purl, export)
			if !ok {
				placeable = false
				break
			}
			if seen[export] {
				continue
			}
			seen[export] = true
			symbols = append(symbols, subject)
		}
		if placeable && len(symbols) > 0 {
			subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: symbols})
		}
	}
	return subs
}

// ecosystemReachabilitySubjects builds Tier-1 subjects for a package-URL ecosystem whose reachability is
// answered by NAME (Rust crates, Composer packages, Ruby gems), mirroring the Python builder. The
// JavaScript ecosystem is deliberately not built this way: it installs several versions of one package,
// so its subjects carry the exact component purl instead.
func ecosystemReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM, purlPrefix string) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	names := map[string]bool{}
	for _, c := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), purlPrefix) {
			names[strings.ToLower(c.Name)] = true
		}
	}
	if len(names) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok || !names[strings.ToLower(v.Component)] {
			continue
		}
		subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: []string{v.Component}})
	}
	return subs
}

// unanalyzedReachabilityEcosystems returns the sorted, distinct ecosystems that HAVE a finding in this scan
// but for which Synapse has NO reachability engine: engine-less LANGUAGE ecosystems (swift, pub, hex, conda,
// cran, julia, ...) AND every OS-package ecosystem (Debian/Ubuntu deb, Alpine apk, RHEL/Fedora rpm, Arch
// alpm), which are reachability-blind by construction (#820, #1062). A finding is mapped to its component
// through its vulnerability. The result drives an explicit no_analysis coverage statement so such an
// ecosystem never reads as reachability-clean (EPIC #1042 E.1). It never returns an ecosystem Synapse can
// analyze, so a supported ecosystem is never falsely marked un-analyzable.
//
// An OS-package component is reported under its DISTRO ecosystem key (Debian:12, Alpine:v3.18), matching how
// its findings and advisories are keyed, instead of the uninformative bare PURL type. OS packages are handled
// EXPLICITLY (not merely as an engine-less type) so a future change to the engine set can never silently drop
// them into implied-clean; an unmapped distro falls back to the bare PURL type, still emitted, never dropped.
func unanalyzedReachabilityEcosystems(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []string {
	if doc == nil {
		return nil
	}
	type ecoEntry struct{ typ, label string } // typ gates the engine check; label is what is reported
	// Key components by name AND version (the identity a vulnerability carries), not name alone: two
	// ecosystems can publish the same package name, and a name-only key would let one overwrite the other
	// and mislabel a finding's ecosystem. A name+version can still (rarely) exist in more than one
	// ecosystem, so collect ALL its entries and report every engine-less one, never implying clean.
	entriesByNameVer := make(map[string][]ecoEntry, len(doc.Components))
	for _, c := range doc.Components {
		t := strings.ToLower(purlType(c.PURL))
		if t == "" {
			continue
		}
		label := t
		if isOSPackage(c.PURL) {
			// Distro-key the label (Debian:12, Alpine:v3.18) so the coverage reads as the real ecosystem. An
			// unmapped or version-less distro (an unsupported release, or rolling-release Arch alpm, which has
			// no distro-release key) keeps the bare PURL type: still emitted, never dropped into implied-clean.
			if eco := sbom.IdentityFromComponent(c).Ecosystem; eco != "" {
				label = eco
			}
		}
		k := componentNameVerKey(c.Name, c.Version)
		dup := false
		for _, e := range entriesByNameVer[k] {
			if e.typ == t && e.label == label {
				dup = true
				break
			}
		}
		if !dup {
			entriesByNameVer[k] = append(entriesByNameVer[k], ecoEntry{typ: t, label: label})
		}
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok {
			continue
		}
		for _, e := range entriesByNameVer[componentNameVerKey(v.Component, v.Version)] {
			// OS packages are ALWAYS unanalyzed (reachability-blind), independent of the engine set; a language
			// ecosystem is unanalyzed only when it has no engine.
			if !isOSPackageType(e.typ) && reachabilityEngineExists(e.typ) {
				continue
			}
			if seen[e.label] {
				continue
			}
			seen[e.label] = true
			out = append(out, e.label)
		}
	}
	sort.Strings(out)
	return out
}

// isOSPackageType reports whether an ecosystem PURL type is an OS package manager (deb/apk/rpm/alpm).
func isOSPackageType(t string) bool {
	switch t {
	case "deb", "apk", "rpm", "alpm":
		return true
	}
	return false
}

// componentNameVerKey is the case-insensitive name@version identity used to join a vulnerability to its SBOM
// component (the same identity an SCA match is keyed on).
func componentNameVerKey(name, version string) string {
	return strings.ToLower(strings.TrimSpace(name)) + "@" + strings.TrimSpace(version)
}

func containsString(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// jvmReachRoots returns the workspace directories the JVM reachability tagger should scan: the build tree
// (dir) plus the extracted image rootfs (rootfs) when present and distinct. An image target's dir is the
// packed OCI layout — not walkable for classes/jars — so a containerized Java app's shipped fat jars are
// only reachable under rootfs (D4.8). Empty entries are dropped and the two are de-duplicated.
func jvmReachRoots(dir, rootfs string) []string {
	var dirs []string
	if strings.TrimSpace(dir) != "" {
		dirs = append(dirs, dir)
	}
	if r := strings.TrimSpace(rootfs); r != "" && r != strings.TrimSpace(dir) {
		dirs = append(dirs, r)
	}
	return dirs
}

// jvmReachabilityVerdicts builds the per-finding JVM class-reachability verdicts for D4.4: each promoted
// finding whose vulnerability carries a JVM reachability tag (Reachable / Unreferenced, set in-scan by the
// jvmreach tagger) becomes a verdict keyed by the real finding id, joined via the finding DedupKey exactly
// like reachabilitySubjects. A finding with no JVM tag (non-JVM component, or a not-built target) is skipped,
// so no judgment is minted for it.
func jvmReachabilityVerdicts(findings []finding.Finding, vulns []vulnerability.Vulnerability) []ports.JVMReachabilityVerdict {
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var out []ports.JVMReachabilityVerdict
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok {
			continue
		}
		switch v.ClassReachability {
		case sbom.ReachabilityReachable:
			out = append(out, ports.JVMReachabilityVerdict{FindingID: f.ID, Reachable: true})
		case sbom.ReachabilityUnreferenced:
			out = append(out, ports.JVMReachabilityVerdict{FindingID: f.ID, Reachable: false})
		}
	}
	return out
}

// rustSymbolReachabilitySubjects builds Tier-2 Rust subjects: each promoted finding on a cargo (crates.io)
// component whose advisory names affected functions becomes a subject carrying those functions verbatim (the
// RustSec "crate::path::func" form), which the raise-only Rust symbol analyzer matches against first-party
// source. A finding with no cargo component or no affected symbols is skipped (it gets no Tier-2 verdict).
func rustSymbolReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	cargo := map[string]bool{}
	for _, c := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), "pkg:cargo/") {
			cargo[strings.ToLower(c.Name)+"\x00"+c.Version] = true
		}
	}
	if len(cargo) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok || len(v.AffectedSymbols) == 0 {
			continue
		}
		if !cargo[strings.ToLower(v.Component)+"\x00"+v.Version] {
			continue
		}
		subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: v.AffectedSymbols})
	}
	return subs
}

// sourceSymbolReachabilitySubjects builds Tier-2 affected-symbol subjects for a source ecosystem addressed
// by a PURL prefix (composer/gem/nuget), mirroring rustSymbolReachabilitySubjects: a finding contributes a
// subject only when its vulnerability carries affected symbols AND its component matches the prefix at the
// exact (name, version). The symbols are the curated/advisory affected symbols the raise-only symreach
// analyzer tail-matches against observed source references.
func sourceSymbolReachabilitySubjects(findings []finding.Finding, vulns []vulnerability.Vulnerability, doc *sbom.SBOM, purlPrefix string) []ports.ReachabilitySubject {
	if doc == nil {
		return nil
	}
	match := map[string]bool{}
	for _, c := range doc.Components {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.PURL)), purlPrefix) {
			match[strings.ToLower(c.Name)+"\x00"+c.Version] = true
		}
	}
	if len(match) == 0 {
		return nil
	}
	byDedup := make(map[string]vulnerability.Vulnerability, len(vulns))
	for _, v := range vulns {
		byDedup[vulnDedupKey(v)] = v
	}
	var subs []ports.ReachabilitySubject
	for _, f := range findings {
		v, ok := byDedup[f.DedupKey]
		if !ok || len(v.AffectedSymbols) == 0 {
			continue
		}
		if !match[strings.ToLower(v.Component)+"\x00"+v.Version] {
			continue
		}
		subs = append(subs, ports.ReachabilitySubject{FindingID: f.ID, Symbols: v.AffectedSymbols})
	}
	return subs
}
