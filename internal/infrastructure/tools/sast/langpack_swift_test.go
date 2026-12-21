package sast

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// swiftPackHits scans one file holding src and returns the swift- rule IDs that fired, sorted.
func swiftPackHits(t *testing.T, name, src string) []string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, name), []byte(src+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, f := range findings {
		if strings.HasPrefix(f.RuleID, "swift-") {
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	return ids
}

// TestSwiftPackPrecision pins what each Swift pack rule reports on realistic lines, and what it must
// not report: comments, string literals that only name an API, and the safe form of each sink.
func TestSwiftPackPrecision(t *testing.T) {
	cases := []struct {
		name string
		line string
		want []string
	}{
		// Positives, one per rule.
		{"sql interpolation", `let query = "SELECT * FROM users WHERE name = '\(name)'"`, []string{"swift-sql-interpolation"}},
		{"sql interpolation before from", `let q = "SELECT \(columns) FROM orders"`, []string{"swift-sql-interpolation"}},
		{"sql delete", `sqlite3_exec(db, "DELETE FROM sessions WHERE id = \(id)", nil, nil, nil)`, []string{"swift-sql-interpolation"}},
		{"predicate interpolation", `let p = NSPredicate(format: "name == '\(input)'")`, []string{"swift-nspredicate-interpolation"}},
		{"cryptokit md5", `let digest = Insecure.MD5.hash(data: data)`, []string{"swift-cryptokit-insecure-hash"}},
		{"cryptokit sha1", `let digest = Insecure.SHA1.hash(data: data)`, []string{"swift-cryptokit-insecure-hash"}},
		{"commoncrypto md5", `CC_MD5(bytes, CC_LONG(bytes.count), &out)`, []string{"swift-commoncrypto-weak-hash"}},
		{"commoncrypto des", `let status = CCCrypt(op, CCAlgorithm(kCCAlgorithmDES), opts, key, kl, nil, inp, il, &out, ol, &moved)`, []string{"swift-commoncrypto-weak-cipher"}},
		{"commoncrypto ecb", `let options = CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding)`, []string{"swift-commoncrypto-ecb"}},
		{"server trust", `completionHandler(.useCredential, URLCredential(trust: trust))`, []string{"swift-server-trust-credential"}},
		{"cleartext url", `let base = URL(string: "http://api.example.com")!`, []string{"swift-cleartext-url"}},
		{"userdefaults token", `UserDefaults.standard.set(token, forKey: "authToken")`, []string{"swift-userdefaults-credential"}},
		{"appstorage password", `@AppStorage("userPassword") var password = ""`, []string{"swift-userdefaults-credential"}},
		{"webview file access", `config.preferences.setValue(true, forKey: "allowUniversalAccessFromFileURLs")`, []string{"swift-webview-file-access"}},
		{"webview js", `webView.evaluateJavaScript("show('\(message)')")`, []string{"swift-webview-js-interpolation"}},
		{"sensitive log", `NSLog("refresh \(self.refreshToken)")`, []string{"swift-sensitive-log"}},
		{"keychain always", `attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAlwaysThisDeviceOnly`, []string{"swift-keychain-accessible-always"}},
		{"process shell", `task.arguments = ["-c", "rm -rf \(path)"]`, []string{"swift-process-shell-interpolation"}},

		// Comments never count.
		{"line comment sql", `// let q = "SELECT * FROM t WHERE a = '\(x)'"`, nil},
		{"doc comment md5", `/// Uses CC_MD5( for the legacy cache key.`, nil},
		{"block comment body", ` * kCCAlgorithmDES is not allowed here`, nil},
		{"trailing comment", `let digest = SHA256.hash(data: data) // was Insecure.MD5`, nil},
		{"inline block comment", `let digest = SHA256.hash(data: data) /* Insecure.MD5 removed */`, nil},
		{"trailing comment url", `let base = URL(string: "https://api.example.com")! // not URL(string: "http://`, nil},

		// A string literal that only names the API is not a call.
		{"literal names md5", `let note = "Replace CC_MD5( and Insecure.MD5 with SHA256"`, nil},
		{"literal names keychain", `label.text = "kSecAttrAccessibleAlways is deprecated"`, nil},
		{"literal names cipher", `throw CryptoError.unsupported("kCCAlgorithmRC4 and kCCOptionECBMode are rejected")`, nil},
		{"literal names trust", `log.debug("never return URLCredential(trust: ...) blindly")`, nil},

		// The safe form of each sink.
		{"prepared sql", `sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, nil)`, nil},
		{"prose not sql", `label.text = "Select \(item) from the list"`, nil},
		{"update count", `print("Updated \(count) rows")`, nil},
		{"predicate argument", `let p = NSPredicate(format: "name == %@", input)`, nil},
		{"sha256", `let digest = SHA256.hash(data: data)`, nil},
		{"digest length constant", `var out = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))`, nil},
		{"aes", `let status = CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), opts, key, kl, iv, inp, il, &out, ol, &moved)`, nil},
		{"default handling", `completionHandler(.performDefaultHandling, nil)`, nil},
		{"https url", `let base = URL(string: "https://api.example.com")!`, nil},
		{"preference flag", `UserDefaults.standard.set(true, forKey: "hasSeenOnboarding")`, nil},
		{"credential-named flag", `UserDefaults.standard.set(true, forKey: "didShowPasswordHint")`, nil},
		{"credential-named appstorage flag", `@AppStorage("passwordHintShown") var shown = false`, nil},
		{"credential-named typed appstorage flag", `@AppStorage("tokenRefreshEnabled") private var enabled: Bool = true`, nil},
		{"appstorage credential string", `@AppStorage("apiKey") var key = "true"`, []string{"swift-userdefaults-credential"}},
		{"file access off", `config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")`, nil},
		{"js arguments", `webView.callAsyncJavaScript("show(m)", arguments: ["m": message], in: nil, in: .page)`, nil},
		{"log username", `print("login succeeded for \(username)")`, nil},
		{"log token count", `print("cached \(tokens.count) tokens")`, nil},
		{"log token counter", `print("Token count: \(tokenCount)")`, nil},
		{"log token expiry flag", `print("isTokenExpired: \(isTokenExpired)")`, nil},
		{"log tokenizer", `debugPrint("tokenizer \(tokenizer)")`, nil},
		{"log password check", `print("password field empty: \(passwordIsEmpty)")`, nil},
		{"log plain password", `print("password \(password)")`, []string{"swift-sensitive-log"}},
		{"log api key", `debugPrint("key \(apiKey)")`, []string{"swift-sensitive-log"}},
		{"log client secret", `NSLog("secret \(clientSecret)")`, []string{"swift-sensitive-log"}},
		{"log tokens", `print("all \(tokens)")`, []string{"swift-sensitive-log"}},
		{"private logger", `logger.info("token \(authToken, privacy: .private)")`, nil},
		{"keychain unlocked", `attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, nil},
		{"process argv", `task.arguments = ["-xf", archive]`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := swiftPackHits(t, "Main.swift", tc.line)
			want := tc.want
			if want == nil {
				want = []string{}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("line %q: swift pack hits = %v, want %v", tc.line, got, want)
			}
		})
	}
}

// TestSwiftPackOnlyRunsOnSwift keeps the pack off other languages that share the same API names in
// comments or bridging code: the identical lines in a Kotlin or Objective-C file produce no swift- hit.
func TestSwiftPackOnlyRunsOnSwift(t *testing.T) {
	src := strings.Join([]string{
		`let digest = Insecure.MD5.hash(data: data)`,
		`CC_MD5(bytes, CC_LONG(bytes.count), &out)`,
		`let query = "SELECT * FROM users WHERE name = '\(name)'"`,
	}, "\n")
	for _, name := range []string{"Main.kt", "Bridge.m", "notes.txt"} {
		if got := swiftPackHits(t, name, src); len(got) != 0 {
			t.Errorf("%s: swift pack fired outside .swift: %v", name, got)
		}
	}
	if got := swiftPackHits(t, "Main.swift", src); len(got) != 3 {
		t.Errorf("Main.swift: swift pack hits = %v, want 3", got)
	}
}

func TestSwiftLineViews(t *testing.T) {
	cases := []struct {
		line, code, blanked string
	}{
		{`a() // b`, `a() `, `a() `},
		{`x = "a // b" // c`, `x = "a // b" `, `x = "      " `},
		{`x = "q\"r" + y`, `x = "q\"r" + y`, `x = "    " + y`},
		{`a /* b */ c`, `a         c`, `a         c`},
		{`a /* open`, `a `, `a `},
		{`s = "\(v)"`, `s = "\(v)"`, `s = "    "`},
	}
	for _, tc := range cases {
		code, blanked := swiftLineViews(tc.line)
		if code != tc.code || blanked != tc.blanked {
			t.Errorf("swiftLineViews(%q) = (%q, %q), want (%q, %q)", tc.line, code, blanked, tc.code, tc.blanked)
		}
	}
}
