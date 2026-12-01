package deploy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type jenkinsComposeFile struct {
	Services map[string]struct {
		Environment map[string]string `yaml:"environment"`
		Entrypoint  []string          `yaml:"entrypoint"`
	} `yaml:"services"`
}

// composeDSNUser reads the user from a DSN that still carries Compose ${VAR} interpolation, which
// net/url refuses.
var composeDSNUser = regexp.MustCompile(`^postgres://([A-Za-z0-9_]+)[:@]`)

func dsnUser(t *testing.T, name, dsn string) string {
	t.Helper()
	m := composeDSNUser.FindStringSubmatch(dsn)
	if m == nil {
		t.Fatalf("%s %q names no database user", name, dsn)
	}
	return m[1]
}

// TestJenkinsIntegrationStackGivesTheAPIAHaltWriter guards the Jenkins harness against the startup
// exit #1805 found: synapse-api opens the halt-writer pool whenever it has a database and exits with
// "halt-writer database connect failed" without SYNAPSE_DB_HALT_WRITER_DSN. The migrator needs the same
// DSN to grant that role, the role must exist, and the worker must not hold it.
func TestJenkinsIntegrationStackGivesTheAPIAHaltWriter(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("jenkins-integration", "compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var compose jenkinsComposeFile
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatalf("parse compose.yml: %v", err)
	}
	api, migrate, worker := compose.Services["synapse-api"], compose.Services["migrate"], compose.Services["synapse-worker"]
	halt := api.Environment["SYNAPSE_DB_HALT_WRITER_DSN"]
	if halt == "" {
		t.Fatal("synapse-api has no SYNAPSE_DB_HALT_WRITER_DSN and exits at startup")
	}
	if got := migrate.Environment["SYNAPSE_DB_HALT_WRITER_DSN"]; got != halt {
		t.Fatalf("migrate must grant the API's halt writer: got %q, want %q", got, halt)
	}
	if _, ok := worker.Environment["SYNAPSE_DB_HALT_WRITER_DSN"]; ok {
		t.Fatal("synapse-worker must not receive the halt-writer DSN")
	}
	haltUser := dsnUser(t, "SYNAPSE_DB_HALT_WRITER_DSN", halt)
	for name, dsn := range map[string]string{
		"SYNAPSE_DB_DSN":           api.Environment["SYNAPSE_DB_DSN"],
		"SYNAPSE_DB_MIGRATION_DSN": migrate.Environment["SYNAPSE_DB_MIGRATION_DSN"],
	} {
		if dsnUser(t, name, dsn) == haltUser {
			t.Fatalf("the halt writer %q shares its user with %s", haltUser, name)
		}
	}
	initScript := strings.Join(compose.Services["postgres-init"].Entrypoint, "\n")
	if !strings.Contains(initScript, "halt_role="+haltUser) || !strings.Contains(initScript, `ALTER ROLE :"halt_role" NOSUPERUSER NOBYPASSRLS`) {
		t.Fatalf("postgres-init must create %s as a NOSUPERUSER NOBYPASSRLS login role", haltUser)
	}
	smoke, err := os.ReadFile(filepath.Join("jenkins-integration", "smoke.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(smoke), "DB_HALT_PASSWORD=$(openssl rand -hex 24)") {
		t.Fatal("smoke.sh must generate DB_HALT_PASSWORD, which compose.yml requires")
	}
}
