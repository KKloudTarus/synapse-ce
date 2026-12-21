package postgres

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestRowSecurityRefusalIsRecognisedBySQLState: the refusal is told by its SQLSTATE, not by the
// message text, which PostgreSQL localises through lc_messages.
func TestRowSecurityRefusalIsRecognisedBySQLState(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"localised refusal", fmt.Errorf("save: %w", &pgconn.PgError{Code: "42501",
			Message: "la nueva fila viola la política de seguridad de registros (expresión USING) para la tabla «recon_runs»"}), true},
		{"english refusal", &pgconn.PgError{Code: "42501",
			Message: `new row violates row-level security policy (USING expression) for table "recon_runs"`}, true},
		{"another SQLSTATE", &pgconn.PgError{Code: "23505", Message: "row-level security"}, false},
		{"not a PostgreSQL error", errors.New("row-level security"), false},
	} {
		if got := isRowSecurityRefusal(c.err); got != c.want {
			t.Errorf("%s: isRowSecurityRefusal = %v, want %v", c.name, got, c.want)
		}
	}
}
