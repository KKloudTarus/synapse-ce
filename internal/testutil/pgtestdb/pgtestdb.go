// Package pgtestdb holds helpers for tests that create and drop throwaway PostgreSQL databases
// beside the shared SYNAPSE_TEST_DB_DSN database.
//
// CREATE DATABASE and DROP DATABASE can run for several seconds while they wait for a checkpoint.
// A connection to the shared database counts as an open transaction in that database for the whole
// statement, and CREATE INDEX CONCURRENTLY in a migration of the shared database waits for every such
// transaction under the migration's lock_timeout. Migration 0179 sets lock_timeout to 5s, so a
// slow DROP DATABASE issued from a connection to the shared database fails another package's first
// migration with SQLSTATE 55P03 (issue #1812). Issue those statements from the maintenance database.
package pgtestdb

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// MaintenanceDatabase is the database administrative connections use. initdb always creates it.
const MaintenanceDatabase = "postgres"

// MaintenanceDSN returns sharedDSN pointed at MaintenanceDatabase, keeping the credentials, host and
// query parameters, and fails the test when sharedDSN cannot be rewritten. Tests open their
// CREATE DATABASE, DROP DATABASE and role administration connections with it so those statements
// never hold a transaction in the shared database.
func MaintenanceDSN(t testing.TB, sharedDSN string) string {
	t.Helper()
	dsn, err := maintenanceDSN(sharedDSN)
	if err != nil {
		t.Fatalf("administrative PostgreSQL connection: %v", err)
	}
	return dsn
}

func maintenanceDSN(sharedDSN string) (string, error) {
	parsed, err := url.Parse(sharedDSN)
	if err != nil {
		// url.Error quotes the raw URL, password included. Report a fixed message instead.
		return "", errors.New("parse PostgreSQL test DSN: not a valid postgres:// URL")
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return "", fmt.Errorf("parse PostgreSQL test DSN: want a postgres:// URL, got scheme %q", parsed.Scheme)
	}
	query := parsed.Query()
	shared := strings.TrimPrefix(parsed.Path, "/")
	// pgx lets a dbname or database query parameter override the path; drop both so the path decides.
	for _, key := range []string{"dbname", "database"} {
		if value := query.Get(key); value != "" {
			shared = value
		}
		query.Del(key)
	}
	if shared == "" {
		// libpq and pgx default the database to the user name.
		shared = parsed.User.Username()
		if user := query.Get("user"); user != "" {
			shared = user
		}
	}
	if shared == MaintenanceDatabase {
		return "", fmt.Errorf("PostgreSQL test DSN names the maintenance database %q; point it at a dedicated test database", MaintenanceDatabase)
	}
	parsed.Path = "/" + MaintenanceDatabase
	parsed.RawPath = ""
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}
