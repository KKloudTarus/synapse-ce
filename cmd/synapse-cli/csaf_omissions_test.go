package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

func TestCSAFEmptyRevisionAcrossCLIImports(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	dsn := offlineScanDSN(t)
	bin := buildCLI(t)
	ctx := context.Background()
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := postgres.NewAdvisoryRepository(pool)
	const header = `{"document":{"publisher":{"namespace":"https://a.example"},"tracking":{"id":"A","current_release_date":"2019-01-01T00:00:00Z"}},
    "product_tree":{"full_product_names":[{"product_id":"P","product_identification_helper":{"cpe":"cpe:2.3:a:x:flask:1.0:*:*:*:*:python:*:*"}}]},
    "vulnerabilities":`
	const first = header + `[{"cve":"CVE-2099-0001","product_status":{"known_affected":["P"]}}]}`
	// Earlier imports kept the spelling supplied by the vendor. A conflicting
	// revision using uppercase must leave the lower-case record in place.
	writer, err := postgres.NewMaterializingAdvisoryWriter(ctx, pool, "cli-csaf-bulk", "CLI CSAF bulk ingest", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Upsert(ctx, advisory.Advisory{
		ID: "cve-2099-0001", Document: `"https://a.example" "A"`,
		Affected: []advisory.AffectedPackage{{Ecosystem: "PyPI", Package: "flask", Versions: []string{"1.0"}}},
	}); err != nil {
		t.Fatal(err)
	}
	conflicting := strings.Replace(first, `"product_status"`, `"ids":[{"text":"CVE-2099-0002"}],"product_status"`, 1)
	for i, step := range []struct {
		data, summary string
		want          int
	}{
		{conflicting, "skipped 1 as conflicting", 1},
		{first, "status: complete", 1},
		{header + "[]}", "status: complete", 0},
		{first, "status: complete", 1},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(strings.Replace(step.data, "2019-01-01", fmt.Sprintf("2019-01-%02d", i+1), 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, _ := runWithheldCLI(t, bin, t.TempDir(), dsn, 0, "sync-advisories", "--csaf", dir)
		if !strings.Contains(stdout, step.summary) {
			t.Fatalf("import %d: %s", i, stdout)
		}
		items, err := repo.ByPackage(ctx, "PyPI", "flask")
		if err != nil || len(items) != step.want {
			t.Fatalf("import %d: advisories %v, err %v", i, items, err)
		}
	}
}
