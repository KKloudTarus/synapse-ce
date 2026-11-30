package dastcheck

import (
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestValidateParity(t *testing.T) {
	catalog := []CatalogEntry{{ID: "header-leak", CWE: "CWE-200", Class: ClassMisconfiguration, Title: "Header leak", Description: "A response reveals a server header.", Remediation: "Remove the header."}}
	checks := []Check{{ID: "header-leak", CWE: "CWE-200", Class: ClassMisconfiguration, BlastRadius: RadiusReadOnly, ProductionSafe: true, ProofClass: "response_header"}}
	if err := ValidateParity(catalog, checks); err != nil {
		t.Fatalf("ValidateParity: %v", err)
	}
	checks[0].Class = ClassInjection
	if err := ValidateParity(catalog, checks); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("drift = %v, want ErrValidation", err)
	}
}

func TestCheckRejectsUnsafeProductionMetadata(t *testing.T) {
	check := Check{ID: "state-change", CWE: "CWE-89", Class: ClassInjection, BlastRadius: RadiusStateChanging, ProductionSafe: true, ProofClass: "response_delta"}
	if err := check.Validate(); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("Validate() = %v, want ErrValidation", err)
	}
}

func TestActiveCatalogParityAndNeverProductionSafe(t *testing.T) {
	if err := ValidateActive(ActiveCatalog, ActiveChecks); err != nil {
		t.Fatalf("ValidateActive: %v", err)
	}
	unsafe := append([]Check(nil), ActiveChecks...)
	unsafe[0].ProductionSafe = true
	if err := ValidateActive(ActiveCatalog, unsafe); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("production-safe active check = %v, want ErrValidation", err)
	}
	for _, entry := range ActiveCatalog {
		for _, passive := range Checks {
			if passive.ID == entry.ID {
				t.Fatalf("active check %q collides with a passive check", entry.ID)
			}
		}
	}
}

func TestActiveFingerprintIsStableAndBounded(t *testing.T) {
	a := ActiveFingerprint(ActiveSQLiError, "get", "https://app.example/items", "query", "id")
	b := ActiveFingerprint(ActiveSQLiError, "GET", "https://app.example/items", "query", "id")
	c := ActiveFingerprint(ActiveSQLiError, "GET", "https://app.example/items", "query", "name")
	if a != b || a == c || len(a) != len("active_")+64 {
		t.Fatalf("fingerprints a=%s b=%s c=%s", a, b, c)
	}
}
