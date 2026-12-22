package secretscan

import (
	"encoding/base64"
	"strings"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func registryLogin(seed string) (password, auth string) {
	password = synthBody(seed, 32, alnum)
	return password, b64("builder:" + password)
}

func TestDockerRegistryAuthFormats(t *testing.T) {
	_, auth := registryLogin("formats")
	config := "{\n  \"auths\": {\n    \"https://index.docker.io/v1/\": {\n      \"auth\": \"" + auth + "\"\n    }\n  }\n}\n"
	legacy := "{\n  \"https://index.docker.io/v1/\": {\n    \"auth\": \"" + auth + "\",\n    \"email\": \"ci@corp.invalid\"\n  }\n}\n"
	wrap := func(s string, width int, indent string) string {
		var lines []string
		for ; len(s) > width; s = s[width:] {
			lines = append(lines, indent+s[:width])
		}
		return strings.Join(append(lines, indent+s), "\n") + "\n"
	}
	manifest := func(key, value string) string {
		return "apiVersion: v1\nkind: Secret\nmetadata:\n  name: pull\ndata:\n  " + key + ": " + value + "\ntype: kubernetes.io/x\n"
	}
	indented := func(s string) string { return "|\n    " + strings.ReplaceAll(strings.TrimSpace(s), "\n", "\n    ") }
	for _, tc := range []struct {
		name, file, body string
		line             int
	}{
		{"config.json", ".docker/config.json", config, 4},
		{"config.json with CRLF", ".docker/config.json", strings.ReplaceAll(config, "\n", "\r\n"), 4},
		{"compact config", "ci/config.json", `{"auths":{"registry.corp.invalid":{"auth":"` + auth + `"}}}`, 1},
		{"escaped slash", "config.json", strings.ReplaceAll(config, auth, strings.ReplaceAll(auth, "/", `\/`)), 4},
		{"broken json", ".docker/config.json", strings.Replace(config, "{\n", "{\n  // edited by hand\n", 1), 5},
		{"dockercfg", ".dockercfg", legacy, 3},
		{"pull secret", "pull.yaml", manifest(".dockerconfigjson", b64(config)), 6},
		{"quoted pull secret", "pull.yaml", manifest(".dockerconfigjson", `"`+b64(config)+`"`), 6},
		{"legacy pull secret", "pull.yaml", manifest(".dockercfg", b64(legacy)), 6},
		{"wrapped pull secret", "pull.yaml", manifest(".dockerconfigjson", "|\n"+strings.TrimSuffix(wrap(b64(config), 64, "    "), "\n")), 7},
		{"json manifest", "pull.json", `{"kind":"Secret","data":{".dockerconfigjson":"` + b64(config) + `"}}`, 1},
		{"stringData", "pull.yaml", manifest(".dockerconfigjson", indented(config)), 10},
		{"legacy stringData", "pull.yaml", manifest(".dockercfg", indented(legacy)), 9},
		{"json inside a json string", "state.json", `{"config":"{\"auths\":{\"registry.corp.invalid\":{\"auth\":\"` + auth + `\"}}}"}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scanText(t, tc.file, tc.body)
			if len(got) != 1 {
				t.Fatalf("want one finding for one login, got %+v", got)
			}
			value := auth
			if tc.name == "escaped slash" {
				value = strings.ReplaceAll(auth, "/", `\/`)
			}
			requireWholeValue(t, got, dockerRegistryAuthRule, value, tc.line)
		})
	}
}

func TestDockerRegistryAuthAnyLength(t *testing.T) {
	for _, n := range []int{1, 4, 12, 24, 40, 80, 400} {
		auth := b64("u:" + synthBody("length", n, passwordAlphabet))
		body := "{\"auths\": {\n\"registry.corp.invalid\": {\"auth\": \"" + auth + "\"}}}"
		got := scanText(t, "config.json", body)
		if len(got) != 1 {
			t.Fatalf("password of %d characters: want one finding, got %+v", n, got)
		}
		requireWholeValue(t, got, dockerRegistryAuthRule, auth, 2)
	}
}

// kubectl writes the password twice: in a password member and inside auth. That is one credential.
func TestDockerRegistryAuthIsReportedOnce(t *testing.T) {
	password, auth := registryLogin("once")
	other, _ := registryLogin("other")
	token := "ghp_" + synthBody("registry-token", 36, alnum)
	login := func(password, auth string) string {
		return "{\n\"auths\": {\"registry.corp.invalid\": {\n\"username\": \"builder\",\n\"password\": \"" + password + "\",\n\"auth\": \"" + auth + "\"}}\n}"
	}
	escaped := password[:8] + `"\` + password[8:]
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"same password":            {login(password, auth), "[docker-registry-auth:5]"},
		"escaped password":         {login(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(escaped), b64("builder:"+escaped)), "[docker-registry-auth:5]"},
		"provider token as login":  {login(token, b64("builder:"+token)), "[docker-registry-auth:5]"},
		"encoded configuration":    {"data: " + b64(login(password, auth)), "[docker-registry-auth:1]"},
		"another password":         {login(other, auth), "[docker-registry-auth:5 generic-secret:4]"},
		"password outside as well": {login(password, auth) + "\npassword = \"" + password + "\"\n", "[docker-registry-auth:5 generic-secret:7]"},
	} {
		if got := findingKeys(scanText(t, "config.json", tc.body)); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

// A service-account key used as a registry password stays a private key finding.
func TestDockerRegistryAuthKeepsPrivateKeyInside(t *testing.T) {
	auth := b64("_json_key:" + serviceAccountKeyJSON())
	got := scanText(t, "config.json", `{"auths":{"gcr.io":{"auth":"`+auth+`"}}}`)
	if len(linesOf(got, dockerRegistryAuthRule)) != 1 || len(linesOf(got, "gcp-service-account-key")) != 1 {
		t.Errorf("want the registry login and the service account key, got %s", findingKeys(got))
	}
}

func TestDockerRegistryAuthNegatives(t *testing.T) {
	_, auth := registryLogin("negatives")
	for _, value := range []string{
		"", "changeme", "<base64 auth>", "${REGISTRY_AUTH}", "{{.Values.auth}}", "$DOCKER_AUTH", "****", "c3R...zE2", "base64string", "BASE64_ENCODED_AUTH",
		b64("user:password"), b64("username:password"), b64("builder:"), b64("builder:${REGISTRY_PASSWORD}"), b64("builder:<password>"), b64("builder:your-password"), b64("<token>:"),
	} {
		if got := scanText(t, "config.json", `{"auths":{"registry.corp.invalid":{"auth":"`+value+`"}}}`); len(got) != 0 {
			t.Errorf("auth %q must stay unreported, got %s", value, findingKeys(got))
		}
	}
	for name, body := range map[string]string{
		"no login":              `{"auths":{"registry.corp.invalid":{}},"credsStore":"secretservice"}`,
		"auth outside auths":    `{"http":{"auth":"` + b64("a:b1") + `"}}`,
		"auth is another word":  `{"auths":{"registry.corp.invalid":{"authority":"` + b64("a:b1") + `"}}}`,
		"plain word as a value": `{"service":{"auth":"required"}}`,
	} {
		if got := linesOf(scanText(t, "app.json", body), dockerRegistryAuthRule); len(got) != 0 {
			t.Errorf("%s: must stay unreported, got lines %v", name, got)
		}
	}
	if got := scanText(t, "config.json", `{"auths":{"registry.corp.invalid":{"auth":"`+auth+`"}},"note":"synapse:allow"}`); len(got) != 0 {
		t.Errorf("an inline allow must suppress the line, got %s", findingKeys(got))
	}
}
