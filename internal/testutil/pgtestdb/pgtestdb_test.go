package pgtestdb

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestMaintenanceDSN(t *testing.T) {
	for _, tc := range []struct {
		name, shared, want, wantErr string
	}{
		{name: "replaces the database and keeps credentials and parameters", shared: "postgres://synapse:secret@db.internal:5433/synapse?sslmode=disable", want: "postgres://synapse:secret@db.internal:5433/postgres?sslmode=disable"},
		{name: "accepts the postgresql scheme", shared: "postgresql://u@localhost/app", want: "postgresql://u@localhost/postgres"},
		{name: "fills in a DSN without a database", shared: "postgres://u@localhost", want: "postgres://u@localhost/postgres"},
		{name: "rejects a shared database that is the maintenance database", shared: "postgres://u@localhost/postgres", wantErr: "maintenance database"},
		{name: "rejects an implicit maintenance database", shared: "postgres://postgres@localhost", wantErr: "maintenance database"},
		{name: "rejects a keyword DSN", shared: "host=localhost dbname=synapse", wantErr: "postgres:// URL"},
		{name: "drops a dbname parameter that would override the path", shared: "postgres://u@localhost/app?dbname=app&sslmode=disable", want: "postgres://u@localhost/postgres?sslmode=disable"},
		{name: "drops a database parameter that would override the path", shared: "postgres://u@localhost/app?database=app", want: "postgres://u@localhost/postgres"},
		{name: "keeps a multi-host list", shared: "postgres://u@h1:5432,h2:5432/app", want: "postgres://u@h1:5432,h2:5432/postgres"},
		{name: "rejects a dbname parameter naming the maintenance database", shared: "postgres://u@localhost/app?dbname=postgres", wantErr: "maintenance database"},
		{name: "rejects a user parameter that implies the maintenance database", shared: "postgres://localhost?user=postgres", wantErr: "maintenance database"},
		{name: "rejects a password the URL parser refuses without echoing it", shared: "postgres://u:pa^s3cr3t@localhost/app", wantErr: "not a valid postgres:// URL"},
		{name: "rejects an unparsable URL without echoing the password", shared: "postgres://u:s3cr3t@h:abc/db", wantErr: "not a valid postgres:// URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := maintenanceDSN(tc.shared)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("maintenanceDSN(%q) = %q, %v; want error containing %q", tc.shared, got, err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "s3cr3t") {
					t.Fatalf("error leaks the DSN password: %v", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("maintenanceDSN(%q) = %q, %v; want %q", tc.shared, got, err, tc.want)
			}
		})
	}
}

// TestMaintenanceConnectionDoesNotBlockConcurrentIndexBuilds reproduces issue #1812 on a throwaway
// database. CREATE INDEX CONCURRENTLY waits for every older snapshot in its own database under
// lock_timeout. A snapshot held on a connection opened with MaintenanceDSN must not delay it, while
// the same snapshot held inside the database must, which proves the test can see the failure.
func TestMaintenanceConnectionDoesNotBlockConcurrentIndexBuilds(t *testing.T) {
	sharedDSN := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if sharedDSN == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the PostgreSQL maintenance connection test")
	}
	ctx := context.Background()
	admin := open(t, MaintenanceDSN(t, sharedDSN))
	var current string
	if err := admin.QueryRowContext(ctx, "SELECT current_database()").Scan(&current); err != nil {
		t.Fatal(err)
	}
	if current != MaintenanceDatabase {
		t.Fatalf("administrative connection is in database %q, want %q", current, MaintenanceDatabase)
	}

	name := fmt.Sprintf("pgtestdb_cic_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)"); err != nil {
			t.Errorf("drop throwaway database: %v", err)
		}
	})
	parsed, err := url.Parse(sharedDSN)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path, parsed.RawPath = "/"+name, ""
	target := open(t, parsed.String())
	if _, err := target.ExecContext(ctx, "CREATE TABLE cic_probe (id int)"); err != nil {
		t.Fatal(err)
	}

	buildIndex := func(index string) error {
		conn, err := target.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, "SET lock_timeout = '1s'"); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, "CREATE INDEX CONCURRENTLY "+index+" ON cic_probe (id)")
		return err
	}
	holdSnapshot := func(db *sql.DB) func() {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
			t.Fatal(err)
		}
		return func() { _ = tx.Rollback() }
	}

	release := holdSnapshot(admin)
	err = buildIndex("cic_probe_beside_maintenance")
	release()
	if err != nil {
		t.Fatalf("a snapshot on the maintenance connection blocked CREATE INDEX CONCURRENTLY: %v", err)
	}

	release = holdSnapshot(open(t, parsed.String()))
	err = buildIndex("cic_probe_beside_local_snapshot")
	release()
	if err == nil || !strings.Contains(err.Error(), "55P03") {
		t.Fatalf("a snapshot in the same database should time out CREATE INDEX CONCURRENTLY with 55P03, got %v", err)
	}
}

func open(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
