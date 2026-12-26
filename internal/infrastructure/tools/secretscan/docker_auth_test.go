package secretscan

import (
	"encoding/base64"
	"fmt"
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
	login := func(password, auth string) string {
		return "{\n\"auths\": {\"registry.corp.invalid\": {\n\"username\": \"builder\",\n\"password\": \"" + password + "\",\n\"auth\": \"" + auth + "\"}}\n}"
	}
	escaped := password[:8] + `"\` + password[8:]
	for name, tc := range map[string]struct {
		body string
		want string
	}{
		"same password":             {login(password, auth), "[docker-registry-auth:5]"},
		"escaped password":          {login(strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(escaped), b64("builder:"+escaped)), "[docker-registry-auth:5]"},
		"credential-like user name": {login(password, b64("ci-secret:"+password)), "[docker-registry-auth:5]"},
		"encoded configuration":     {"data: " + b64(login(password, auth)), "[docker-registry-auth:1]"},
		"another password":          {login(other, auth), "[docker-registry-auth:5 generic-secret:4]"},
		"password outside as well":  {login(password, auth) + "\npassword = \"" + password + "\"\n", "[docker-registry-auth:5 generic-secret:7]"},
	} {
		if got := findingKeys(scanText(t, "config.json", tc.body)); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
}

// The login rule must not hide a token that another rule knows, whether the login itself is reported or not.
func TestDockerRegistryAuthKeepsKnownTokens(t *testing.T) {
	token := "ghp_" + synthBody("registry-token", 36, alnum)
	for name, tc := range map[string]struct{ members, want string }{
		"password":                 {`"auth":"` + b64("builder:"+token) + `"`, "[docker-registry-auth:1 github-token:1]"},
		"neighbouring password":    {`"password":"` + token + `","auth":"` + b64("builder:"+token) + `"`, "[docker-registry-auth:1 github-token:1 github-token:1]"},
		"user without a password":  {`"auth":"` + b64(token+":") + `"`, "[github-token:1]"},
		"user, template password":  {`"auth":"` + b64(token+":${X}") + `"`, "[github-token:1]"},
		"user, placeholder":        {`"auth":"` + b64(token+":placeholder") + `"`, "[github-token:1]"},
		"token that is not base64": {`"auth":"` + token + `"`, "[docker-registry-auth:1 github-token:1]"},
	} {
		got := findingKeys(scanText(t, "config.json", `{"auths":{"registry.corp.invalid":{`+tc.members+`}}}`))
		// A token as the user name also leaves the encoded value to the entropy rule, as before.
		if got = strings.Replace(got, "generic-high-entropy:1 ", "", 1); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
	}
	// A token of no known format stays with the entropy rule.
	got := scanText(t, "config.json", `{"auths":{"registry.corp.invalid":{"auth":"`+b64(synthBody("opaque", 40, alnum)+":")+`"}}}`)
	if findingKeys(got) != "[generic-high-entropy:1]" {
		t.Errorf("opaque token as the user name: got %s", findingKeys(got))
	}
}

// A pull secret that is too large to decode keeps the findings on its lines.
func TestDockerRegistryAuthLargeWrappedPullSecret(t *testing.T) {
	config := `{"auths":{`
	for i := 0; len(config) < maxEncodedTokenLen; i++ {
		_, auth := registryLogin(fmt.Sprint("large", i))
		config += fmt.Sprintf(`"r%d.corp.invalid":{"auth":"%s"},`, i, auth)
	}
	body := "data:\n  .dockerconfigjson: |\n"
	for encoded := b64(strings.TrimSuffix(config, ",") + "}}"); encoded != ""; {
		n := min(64, len(encoded))
		body += "    " + encoded[:n] + "\n"
		encoded = encoded[n:]
	}
	if got := linesOf(scanText(t, "pull.yaml", body), "generic-high-entropy"); len(got) < 100 {
		t.Errorf("only %d lines of the pull secret are reported", len(got))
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
