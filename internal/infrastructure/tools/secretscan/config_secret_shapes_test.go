package secretscan

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// generated returns a deterministic random value drawn from alphabet, standing in for a generated key.
func generated(seed int64, n int, alphabet string) string {
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const (
	genAlnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	// Django's get_random_secret_key alphabet and WordPress's salt alphabet (without quotes and backslash).
	djangoChars    = "abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)"
	wordpressChars = genAlnum + "!@#$%^&*()-_ []{}<>~`+=,.;:/?|"
)

func findingsByRule(fs []ports.SecretRawFinding, rule string) []ports.SecretRawFinding {
	var out []ports.SecretRawFinding
	for _, f := range fs {
		if f.RuleID == rule {
			out = append(out, f)
		}
	}
	return out
}

func assertMasked(t *testing.T, f ports.SecretRawFinding, value string) {
	t.Helper()
	if strings.Contains(f.Match, value) || len(value) > 8 && strings.Contains(f.Match, value[3:len(value)-2]) {
		t.Errorf("finding %s at line %d leaks the value: %q", f.RuleID, f.Line, f.Match)
	}
}

// TestSymbolSecretsInConfigFiles pins #2384: a long random value with symbols, assigned to a credential
// name, is reported and masked; placeholders, templates, env lookups and prose are not.
func TestSymbolSecretsInConfigFiles(t *testing.T) {
	django := generated(1, 50, djangoChars)
	dbPassword := generated(2, 32, djangoChars)
	var wp strings.Builder
	wpNames := []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"}
	wpValues := map[int]string{}
	wp.WriteString("<?php\ndefine( 'DB_NAME', 'wordpress' );\n")
	for i, name := range wpNames {
		v := generated(int64(10+i), 64, wordpressChars)
		wpValues[i+3] = v
		fmt.Fprintf(&wp, "define( '%s', '%s' );\n", name, v)
	}

	t.Run("django settings", func(t *testing.T) {
		src := "import os\nSECRET_KEY = '" + django + "'\nDB_PASSWORD = \"" + dbPassword + "\"\nDEBUG = False\n"
		got := findingsByRule(scanOneFileFindings(t, "settings.py", src), "generic-secret")
		lines := map[int]bool{}
		for _, f := range got {
			lines[f.Line] = true
			assertMasked(t, f, django)
			assertMasked(t, f, dbPassword)
		}
		if !lines[2] || !lines[3] || len(got) != 2 {
			t.Fatalf("generic-secret findings = %+v, want one each on lines 2 and 3", got)
		}
	})
	t.Run("wordpress keys and salts", func(t *testing.T) {
		got := findingsByRule(scanOneFileFindings(t, "wp-config.php", wp.String()), "generic-secret")
		lines := map[int]bool{}
		for _, f := range got {
			lines[f.Line] = true
			assertMasked(t, f, wpValues[f.Line])
		}
		if len(got) != len(wpNames) {
			t.Fatalf("got %d generic-secret findings on lines %v, want %d (lines 3-10)", len(got), lines, len(wpNames))
		}
		for line := 3; line <= 10; line++ {
			if !lines[line] {
				t.Errorf("no finding on line %d", line)
			}
		}
	})
	for name, src := range map[string]string{
		"wordpress placeholder":      "<?php\ndefine( 'AUTH_KEY', 'put your unique phrase here' );\ndefine( 'NONCE_SALT', 'put your unique phrase here' );\n",
		"env lookup":                 "import os\nSECRET_KEY = os.environ['DJANGO_SECRET_KEY']\nDB_PASSWORD = os.getenv(\"DB_PASSWORD\")\n",
		"template":                   "SECRET_KEY = '{{ django_secret_key }}'\nDB_PASSWORD = '${DB_PASSWORD:-changeme}'\nAUTH_KEY = '%(auth_key)s-and-more'\n",
		"embedded template":          "SECRET_KEY = 'prod-${SECRET_SUFFIX}-v2!x9'\nDB_PASSWORD = 'replica-%(password)s-01!#'\nAPI_TOKEN = 'tok_#{vault.token}_live!'\n",
		"identifier without symbols": "SECRET_KEY_SETTING = 'MyApplicationSecretKeyNameHolder'\n",
		"prose":                      "password_hint = 'Use at least twelve characters, please!'\nsecret_message = 'Hello, world! This is fine.'\n",
	} {
		t.Run(name, func(t *testing.T) {
			if got := findingsByRule(scanOneFileFindings(t, "config.py", src), "generic-secret"); len(got) != 0 {
				t.Fatalf("unexpected generic-secret findings: %+v", got)
			}
		})
	}
}

// TestDockerRegistryAuth pins #2385: an auth value under auths is a registry credential whatever its
// length, in config.json, .dockercfg and Kubernetes pull secrets; empty or placeholder values are not.
func TestDockerRegistryAuth(t *testing.T) {
	short := base64.StdEncoding.EncodeToString([]byte("bob:" + generated(3, 8, genAlnum)))
	long := base64.StdEncoding.EncodeToString([]byte("deploy-bot:" + generated(4, 60, genAlnum)))
	configJSON := func(auth string) string {
		return "{\n  \"auths\": {\n    \"registry.example.com\": {\n      \"auth\": \"" + auth + "\"\n    }\n  }\n}"
	}
	dockercfg := "{\n  \"registry.example.com\": {\n    \"auth\": \"" + long + "\",\n    \"email\": \"bot@example.com\"\n  }\n}"
	pullSecret := "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/dockerconfigjson\ndata:\n  .dockerconfigjson: " +
		base64.StdEncoding.EncodeToString([]byte(configJSON(short))) + "\n"
	for name, tc := range map[string]struct {
		file, src, value string
		line             int
	}{
		"config.json short": {"config.json", configJSON(short), short, 4},
		"config.json long":  {".docker/config.json", configJSON(long), long, 4},
		".dockercfg":        {".dockercfg", dockercfg, long, 3},
		"k8s pull secret":   {"pull-secret.yaml", pullSecret, "", 5},
	} {
		t.Run(name, func(t *testing.T) {
			got := findingsByRule(scanOneFileFindings(t, tc.file, tc.src), "docker-registry-auth")
			if len(got) != 1 || got[0].Line != tc.line {
				t.Fatalf("docker-registry-auth findings = %+v, want one on line %d", got, tc.line)
			}
			if tc.value != "" {
				assertMasked(t, got[0], tc.value)
			}
		})
	}
	for name, auth := range map[string]string{
		"empty":         "",
		"placeholder":   "<base64-encoded-user:password>",
		"no password":   base64.StdEncoding.EncodeToString([]byte("user:")),
		"template":      "${REGISTRY_AUTH}",
		"not user:pass": base64.StdEncoding.EncodeToString([]byte(generated(5, 30, genAlnum))),
	} {
		auth := auth
		t.Run(name+" in a pull secret", func(t *testing.T) {
			src := "apiVersion: v1\nkind: Secret\ndata:\n  .dockerconfigjson: " + base64.StdEncoding.EncodeToString([]byte(configJSON(auth))) + "\n"
			if got := findingsByRule(scanOneFileFindings(t, "pull-secret.yaml", src), "docker-registry-auth"); len(got) != 0 {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
		t.Run(name, func(t *testing.T) {
			if got := findingsByRule(scanOneFileFindings(t, "config.json", configJSON(auth)), "docker-registry-auth"); len(got) != 0 {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
	}
}

// TestAdjacentHighEntropyLines pins #2387: six random tokens on six adjacent lines are six findings on
// their own lines.
func TestAdjacentHighEntropyLines(t *testing.T) {
	var src strings.Builder
	for i := 0; i < 6; i++ {
		src.WriteString(generated(int64(20+i), 40, genAlnum) + "\n")
	}
	got := findingsByRule(scanOneFileFindings(t, "tokens.txt", src.String()), "generic-high-entropy")
	lines := map[int]bool{}
	for _, f := range got {
		lines[f.Line] = true
	}
	if len(got) != 6 {
		t.Fatalf("got %d findings on lines %v, want 6", len(got), lines)
	}
	for line := 1; line <= 6; line++ {
		if !lines[line] {
			t.Errorf("no finding on line %d", line)
		}
	}
}

// TestPuTTYKeyReportedOnce pins #2387: a PuTTY private key file gives one finding, and its public half
// gives none.
func TestPuTTYKeyReportedOnce(t *testing.T) {
	b64 := genAlnum + "+/"
	ppk := "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: deploy@example\nPublic-Lines: 2\n" +
		generated(30, 64, b64) + "\n" + generated(31, 4, b64) + "==\n" +
		"Private-Lines: 1\n" + generated(32, 44, b64) + "\n" +
		"Private-MAC: " + generated(33, 64, "0123456789abcdef") + "\n"
	got := scanOneFileFindings(t, "deploy.ppk", ppk)
	if len(got) != 1 || got[0].RuleID != "putty-private-key" || got[0].Line != 1 {
		t.Fatalf("findings = %+v, want one putty-private-key on line 1", got)
	}
	pub := "ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAI" + generated(34, 43, b64) + " deploy@example"
	if got := scanOneFileFindings(t, "deploy.pub", pub); len(got) != 0 {
		t.Fatalf("public half findings = %+v, want none", got)
	}
}
