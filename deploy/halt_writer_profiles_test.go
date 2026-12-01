package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// composeFile is the part of a Compose file these checks read.
type composeFile struct {
	Services map[string]struct {
		Environment map[string]string `yaml:"environment"`
		Entrypoint  []string          `yaml:"entrypoint"`
	} `yaml:"services"`
}

func readCompose(t *testing.T, name string) composeFile {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var c composeFile
	if err := yaml.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return c
}

// synapse-api opens a halt-writer pool whenever SYNAPSE_DB_DSN is set and exits with
// "halt-writer database connect failed" without one (#1805). Every local profile that gives the API
// a database must also create that role and hand the API its DSN.
func TestLocalProfilesProvisionTheHaltWriter(t *testing.T) {
	for _, name := range []string{"docker-compose.yml", "docker-compose.full.yml"} {
		t.Run(name, func(t *testing.T) {
			c := readCompose(t, name)
			init, ok := c.Services["postgres-init"]
			if !ok {
				t.Fatal("no postgres-init service")
			}
			script := strings.Join(init.Entrypoint, "\n")
			for _, want := range []string{`halt_role="${DB_HALT_USER:-synapse_halt}"`, `\getenv halt_password DB_HALT_PASSWORD`, `CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD %L', :'halt_role'`} {
				if !strings.Contains(script, want) {
					t.Errorf("postgres-init does not create the halt-writer role: missing %q", want)
				}
			}
			if init.Environment["DB_HALT_PASSWORD"] == "" {
				t.Error("postgres-init does not receive DB_HALT_PASSWORD")
			}
		})
	}
	full := readCompose(t, "docker-compose.full.yml")
	dsn := full.Services["synapse-api"].Environment["SYNAPSE_DB_HALT_WRITER_DSN"]
	if !strings.HasPrefix(dsn, "${SYNAPSE_DB_HALT_WRITER_DSN:?") {
		t.Errorf("docker-compose.full.yml synapse-api SYNAPSE_DB_HALT_WRITER_DSN = %q; want a required ${SYNAPSE_DB_HALT_WRITER_DSN:?...}", dsn)
	}

	deps, err := os.ReadFile(filepath.Join("kind", "deps.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(deps), "CREATE ROLE synapse_halt LOGIN NOSUPERUSER NOBYPASSRLS") {
		t.Error("kind/deps.yaml pg-init does not create synapse_halt")
	}
	smoke, err := os.ReadFile(filepath.Join("kind", "kind-smoke.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(smoke), "create secret generic synapse-db-halt-writer --from-literal=dsn=\"${HALT_WRITER_DSN}\"") ||
		!strings.Contains(string(smoke), "postgres://synapse_halt:") {
		t.Error("kind/kind-smoke.sh does not create the synapse-db-halt-writer Secret for synapse_halt")
	}
}
