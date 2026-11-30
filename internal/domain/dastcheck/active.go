package dastcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Active check IDs. Each one sends a fixed, benign payload set into one discovered parameter at a
// time. None is production-safe: an active scan is an intrusive action and runs only after a
// human approves its exact configuration.
const (
	ActiveXSSReflected  = "xss-reflected"
	ActiveSQLiError     = "sqli-error"
	ActiveSQLiBoolean   = "sqli-boolean"
	ActivePathTraversal = "path-traversal"
	ActiveOpenRedirect  = "open-redirect"
	ActiveSSTI          = "ssti-arithmetic"
)

// ActiveCatalog is the operator-facing metadata for the active corpus. It is kept apart from
// Catalog, which stays the passive, production-safe set.
var ActiveCatalog = []CatalogEntry{
	{ID: ActiveOpenRedirect, CWE: "CWE-601", Class: ClassBrokenAccessControl, Title: "Open redirect", Description: "A redirect parameter sent the client to a reserved .invalid host chosen by the scanner. The redirect is observed and never followed.", Remediation: "Redirect only to relative paths or to an allowlist of known hosts."},
	{ID: ActivePathTraversal, CWE: "CWE-22", Class: ClassBrokenAccessControl, Title: "Path traversal", Description: "A file parameter returned the signature of a well-known operating-system release file that the baseline response did not contain. Only the signature lines are kept as evidence.", Remediation: "Resolve the requested name against a fixed root and reject any path that leaves it."},
	{ID: ActiveSQLiBoolean, CWE: "CWE-89", Class: ClassInjection, Title: "SQL injection (boolean differential)", Description: "Two true conditions reproduced the baseline response and two false conditions changed it, on a baseline that was identical across two requests.", Remediation: "Use parameterized queries for every value that reaches SQL."},
	{ID: ActiveSQLiError, CWE: "CWE-89", Class: ClassInjection, Title: "SQL injection (error-based)", Description: "A single or double quote appended to a parameter produced a database error signature absent from the baseline response.", Remediation: "Use parameterized queries and do not return database errors to clients."},
	{ID: ActiveSSTI, CWE: "CWE-1336", Class: ClassInjection, Title: "Server-side template injection", Description: "A template expression multiplying two scanner-chosen numbers came back evaluated between two unique markers.", Remediation: "Pass user input to templates as data, never as template source."},
	{ID: ActiveXSSReflected, CWE: "CWE-79", Class: ClassInjection, Title: "Reflected cross-site scripting", Description: "A unique, non-executing element name injected into a parameter was parsed as an HTML element in an HTML response.", Remediation: "Encode output for its HTML context and set a restrictive Content-Security-Policy."},
}

// ActiveChecks is the executable counterpart of ActiveCatalog.
var ActiveChecks = []Check{
	{ID: ActiveOpenRedirect, CWE: "CWE-601", Class: ClassBrokenAccessControl, BlastRadius: RadiusReadOnly, ProofClass: "redirect_location"},
	{ID: ActivePathTraversal, CWE: "CWE-22", Class: ClassBrokenAccessControl, BlastRadius: RadiusReadOnly, ProofClass: "file_signature"},
	{ID: ActiveSQLiBoolean, CWE: "CWE-89", Class: ClassInjection, BlastRadius: RadiusReadOnly, ProofClass: "boolean_differential"},
	{ID: ActiveSQLiError, CWE: "CWE-89", Class: ClassInjection, BlastRadius: RadiusReadOnly, ProofClass: "database_error"},
	{ID: ActiveSSTI, CWE: "CWE-1336", Class: ClassInjection, BlastRadius: RadiusReadOnly, ProofClass: "arithmetic_marker"},
	{ID: ActiveXSSReflected, CWE: "CWE-79", Class: ClassInjection, BlastRadius: RadiusReadOnly, ProofClass: "html_element"},
}

// ValidateActive checks catalog parity and refuses any active check marked production-safe.
func ValidateActive(catalog []CatalogEntry, checks []Check) error {
	if err := ValidateParity(catalog, checks); err != nil {
		return err
	}
	for _, check := range checks {
		if check.ProductionSafe {
			return fmt.Errorf("%w: active DAST check %q cannot be production-safe", shared.ErrValidation, check.ID)
		}
	}
	return nil
}

// ActiveCheck returns the active check with id.
func ActiveCheck(id string) (Check, bool) {
	for _, check := range ActiveChecks {
		if check.ID == id {
			return check, true
		}
	}
	return Check{}, false
}

// ActiveFingerprint is the stable dedup token of one active finding. It covers what was found and
// where, and excludes the per-scan marker so a rescan updates the same finding.
func ActiveFingerprint(checkID, method, endpoint, location, parameter string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{checkID, strings.ToUpper(method), endpoint, location, parameter}, "\n")))
	return "active_" + hex.EncodeToString(sum[:])
}
