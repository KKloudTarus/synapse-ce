package secretscan

import (
	"fmt"
	"strings"
	"testing"
)

const (
	djangoAlphabet    = "abcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*(-_=+)"
	wordpressAlphabet = alnum + "!@#$%^&*()-_ []{}<>~`+=,.;:/?|"
	passwordAlphabet  = alnum + "!@#%^&*?~"
)

func TestGenericSecretDjangoSecretKey(t *testing.T) {
	for i := 0; i < 40; i++ {
		key := synthBody(fmt.Sprintf("django-%d", i), 50, djangoAlphabet)
		for _, value := range []string{key, "django-insecure-" + key} {
			body := "DEBUG = True\n# SECURITY WARNING: keep the secret key used in production secret!\nSECRET_KEY = '" + value + "'\n"
			requireWholeValue(t, scanText(t, "site/settings.py", body), "generic-secret", value, 3)
		}
	}
}

func TestGenericSecretWordPressConfig(t *testing.T) {
	names := []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"}
	config := func(value func(name string) string) string {
		body := "<?php\ndefine( 'DB_PASSWORD', '" + value("DB_PASSWORD") + "' );\n"
		for _, name := range names {
			body += fmt.Sprintf("define('%s',%s'%s');\n", name, strings.Repeat(" ", 18-len(name)), value(name))
		}
		return body
	}
	for i := 0; i < 10; i++ {
		body := config(func(name string) string {
			if name == "DB_PASSWORD" {
				return synthBody(fmt.Sprint(name, i), 24, alnum)
			}
			return synthBody(fmt.Sprint(name, i), 64, wordpressAlphabet)
		})
		if got := fmt.Sprint(linesOf(scanText(t, "wp-config.php", body), "generic-secret")); got != "[2 3 4 5 6 7 8 9 10]" {
			t.Errorf("round %d: lines = %s, want the password and all eight keys", i, got)
		}
	}
	plain := config(func(name string) string { return synthBody(name, 64, alnum) })
	if got := scanText(t, "wp-config.php", plain); len(got) != 9 || len(linesOf(got, "generic-secret")) != 9 {
		t.Errorf("keys without symbols: want one generic-secret finding per line, got %s", findingKeys(got))
	}
	sample := config(func(string) string { return "put your unique phrase here" })
	if got := scanText(t, "wp-config-sample.php", sample); len(got) != 0 {
		t.Errorf("the sample configuration must stay unreported, got %+v", got)
	}
}

// Every way of writing the value must capture all of it, including a quote character inside.
func TestGenericSecretSymbolValueForms(t *testing.T) {
	v := synthBody("forms", 32, passwordAlphabet)
	head, tail := v[:12], v[12:]
	for _, tc := range []struct{ name, file, before, value, after string }{
		{"double quotes", "a.go", `password := "`, v, `"`},
		{"single quotes", "a.py", `DB_PASSWORD = '`, v, `'`},
		{"json", "a.json", `{"client_secret": "`, v, `", "id": 1}`},
		{"json string in a notebook", "a.ipynb", `{"cells":[{"source":["api_key = \"`, v, `\"\n"]}]}`},
		{"env file", "app.env", "DB_PASSWORD=", v, ""},
		{"yaml scalar", "values.yaml", "db:\n  password: ", v, "  # rotated"},
		{"properties file", "app.properties", "db.password=", v, ""},
		{"shell profile", ".bash_profile", "export RDS_PASSWORD=", v, ""},
		{"dockerfile", "Dockerfile", "ENV API_TOKEN=", v, ""},
		{"value on the next line", "a.json", "{\"password\":\n  \"", v, `"}`},
		{"other quote inside", "a.py", `password = "`, head + `'` + tail, `"`},
		{"escaped quote inside", "a.js", `const password = "`, head + `\"` + tail, `";`},
		{"doubled quote inside", "a.yaml", `password: '`, head + `''` + tail, `'`},
		{"quotes inside an unquoted value", "b.env", "DB_PASSWORD=", head + `"'` + tail, ""},
		{"second setting on a line", "Dockerfile", "ENV API_USER=app API_TOKEN=", v, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.before + tc.value + tc.after
			line := 1 + strings.Count(tc.before, "\n")
			requireWholeValue(t, scanText(t, tc.file, body), "generic-secret", tc.value, line)
			requireWholeValue(t, scanText(t, tc.file, strings.ReplaceAll(body, "\n", "\r\n")+"\r\n"), "generic-secret", tc.value, line)
		})
	}
	t.Run("commented setting", func(t *testing.T) {
		requireWholeValue(t, scanText(t, "app.env", "# DB_PASSWORD="+v+"\n"), "commented-credential", v, 1)
	})
}

// A rejected literal must not hide a credential that is written inside it.
func TestGenericSecretInsideLongerLiteral(t *testing.T) {
	body := `token_source = "Server=db;User=app;Password=` + highEnt + `;Encrypt=true"` + "\n"
	if got := linesOf(scanText(t, "a.cs", body), "generic-secret"); len(got) != 1 {
		t.Errorf("lines = %v, want one finding", got)
	}
}

func TestGenericSecretSymbolValueNegatives(t *testing.T) {
	hex := syntheticHex(64)
	b64 := synthBody("cipher", 43, alnum) + "="
	for name, tc := range map[string]struct{ file, line string }{
		"sentence":              {"a.js", `password_hint: "Use 8+ characters, 1 number & 1 symbol (e.g. #)!"`},
		"error message":         {"a.py", `token_error = "Token #42 isn't valid: expected 'Bearer', got 'Basic'!"`},
		"prose":                 {"notes.txt", `The password: it must have 12+ characters, 1 digit & 1 symbol.`},
		"shell variable":        {"a.sh", `TOKEN="${CI_JOB_TOKEN_V2:-$FALLBACK_1}"`},
		"variables in a string": {"a.sh", `SECRET="$user1:$pass2@$host3:$port4"`},
		"command substitution":  {"a.sh", `TOKEN=$(get-token@v2--id=1,2)`},
		"helm template":         {"a.yaml", `password: "{{ .Values.db1.password | b64enc }}"`},
		"actions expression":    {"a.yml", `token: ${{secrets.DEPLOY_TOKEN_V2}}`},
		"erb template":          {"a.yml", `secret: "<%= ENV['K1'] || SecureRandom.hex(64) %>"`},
		"ruby interpolation":    {"a.rb", `token = "#{ENV['K1']}:#{ENV['K2']}@v1"`},
		"python format":         {"a.py", `token = "%(user1)s:%(pw2)s@%(host3)s"`},
		"printf format":         {"a.go", `token := "%s:%d@%v/%x?a=%q&b=%02d"`},
		"brace format":          {"a.py", `token = "{0}:{1}@{2}/{3}?x={4}"`},
		"environment lookup":    {"a.py", `SECRET_KEY = os.environ["DJANGO_SECRET_KEY_1"]`},
		"lookup in config":      {"a.tf", `password = data.vault["kv/db#1"].value`},
		"function call":         {"a.conf", `secret_key=env("K1",default="x#2")`},
		"url":                   {"a.py", `token_url = "https://id1.corp.invalid:8443/oauth2/v2.0/token?a=1&b=2"`},
		"regular expression":    {"a.js", `password_pattern = "^(?=.*[A-Z])(?=.*\\d)[A-Za-z\\d@$!%*?&]{8,}$"`},
		"bcrypt hash":           {"a.yaml", `password: "$2b$12$` + synthBody("bcrypt", 53, alnum+"./") + `"`},
		"django password hash":  {"a.py", `password = "pbkdf2_sha256$260000$` + synthBody("salt", 22, alnum) + "$" + b64 + `"`},
		"argon2 hash":           {"a.yaml", `password: "$argon2id$v=19$m=65536,t=3,p=4$` + synthBody("a", 22, alnum) + "$" + synthBody("b", 43, alnum) + `"`},
		"digest":                {"a.yaml", `token_image: "app@sha256:` + hex + `"`},
		"fingerprint":           {"a.yaml", `token_cert: "AB:1C:D2:3E:F4:5A:B6:7C:D8:9E:F0:1A:B2:3C:D4:5E"`},
		"sops ciphertext":       {"a.yaml", `password: ENC[AES256_GCM,data:` + b64 + `,iv:` + b64 + `,tag:x==,type:str]`},
		"vault reference":       {"a.yaml", `password: vault:secret/data/db1#PASS_2!v3`},
		"timestamp":             {"a.yaml", `token_expires: "2026-01-02T03:04:05.678+07:00"`},
		"secret arn":            {"a.yaml", `secret: "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db1-a1B2c3"`},
		"unquoted secret arn":   {"a.yaml", `role: arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db1-a1B2c3`},
		"package alias":         {"package.json", `"js-tokens": "npm:@acme/js-tokens-v9@9.0.1",`},
		"token type":            {"a.json", `"subject_token_type": "urn:ietf:params:oauth:token-type:saml2"`},
		"home path":             {"a.sh", `directories.tokendir=$HOME/.local/hsm2/tokens/v1.a/`},
		"interpolated path":     {"a.ini", `password_file=%(here)s/secrets/db1.txt`},
		"windows path":          {"a.json", `"tokenPath": "C:\\Users\\Svc1\\AppData\\Local\\App-2\\tok.dat"`},
		"date format":           {"a.js", `const tokenDateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSS1Z";`},
		"strftime format":       {"a.py", `token_time_format = "%Y-%m-%dT%H:%M:%S.%f1%z"`},
		"dotted reference":      {"a.tf", `secret_key = module.db1.outputs.key2`},
		"minified source":       {"a.js", `var a=1,token=e.t[0],n=r(5)&&s!==u?t[1]:o(2);`},
		"low variety":           {"a.env", `PASSWORD=1!1!1!1!1!1!1!1!1a`},
		"empty value":           {"a.env", "DB_PASSWORD=\nDB_OPTS=a1!b2@c3#d4$e5%f6"},
	} {
		if got := scanText(t, tc.file, tc.line+"\n"); len(got) != 0 {
			t.Errorf("%s: %q must stay unreported, got %s %q", name, tc.line, got[0].RuleID, got[0].Match)
		}
	}
}
