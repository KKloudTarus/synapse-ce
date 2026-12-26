package sast

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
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

		// SQL and predicate text built other ways than an interpolated one-line literal.
		{"sql concat quoted", `let q = "SELECT * FROM users WHERE name = '" + name + "'"`, []string{"swift-sql-interpolation"}},
		{"sql concat unquoted", `run("DELETE FROM sessions WHERE id = " + self.sessionID)`, []string{"swift-sql-interpolation"}},
		{"sql concat over lines", "let q = \"SELECT * FROM users \" +\n    \"WHERE name = '\"\n    + name + \"'\"", []string{"swift-sql-interpolation"}},
		{"sql concat like", `let q = "SELECT * FROM notes WHERE body LIKE '%" + term + "%'"`, []string{"swift-sql-interpolation"}},
		{"sql format", `let q = String(format: "SELECT * FROM users WHERE name = '%@'", name)`, []string{"swift-sql-interpolation"}},
		{"sql format insert", `let q = NSString(format: "INSERT INTO users (id, name) VALUES (?, '%1$@')", name)`, []string{"swift-sql-interpolation"}},
		{"sql lower case", `let q = "select * from users where name = '\(name)'"`, []string{"swift-sql-interpolation"}},
		{"sql lower case update", `let q = "update users set name = '\(name)' where id = 1"`, []string{"swift-sql-interpolation"}},
		{"sql multi-line literal", "let q = \"\"\"\n    SELECT * FROM users\n    WHERE name = '\\(name)'\n    \"\"\"", []string{"swift-sql-interpolation"}},
		{"predicate concat", `let p = NSPredicate(format: "name == '" + name + "'")`, []string{"swift-nspredicate-interpolation"}},
		{"predicate concat escaped quote", `let p = NSPredicate(format: "name CONTAINS[cd] \"" + term + "\"")`, []string{"swift-nspredicate-interpolation"}},
		{"predicate nested format", `let p = NSPredicate(format: String(format: "name == '%@'", name))`, []string{"swift-nspredicate-interpolation"}},
		{"predicate format below call", "let p = NSPredicate(\n    format: \"name == '\\(input)'\"\n)", []string{"swift-nspredicate-interpolation"}},
		{"sql multi-line column constant", "let q = \"\"\"\n    SELECT \\(Column.id) FROM \\(table)\n    WHERE \\(Column.name) = ?\n    \"\"\"", nil},
		{"sql builder binding", `let q = db.raw("select * from users where name = \(bind: name)")`, nil},
		{"sql after nested literal", "let q = \"\"\"\n    WHERE a = 0 \\(open ? \")\" : \"\")\n    SELECT b FROM \\(table)\n    \"\"\"", nil},
		{"sql multi-line enum constant", "let q = \"\"\"\n    SELECT * FROM episode\n    WHERE status = \\(Status.done.rawValue)\n    \"\"\"", nil},
		{"predicate key path below call", "let p = NSPredicate(\n    format: \"\\(#keyPath(Blog.id)) == %@\",\n    id\n)", nil},
		{"sql literals joined", `let q = "SELECT * FROM users " + "WHERE name = ?"`, nil},
		{"sql placeholders joined", `let q = "INSERT INTO t (" + columns + ") VALUES (" + placeholders + ")"`, nil},
		{"sql concat table", `let q = "SELECT * FROM " + table + " WHERE id = ?"`, nil},
		{"sql concat constant", `let q = "SELECT * FROM t WHERE kind = " + Kind.active`, nil},
		{"sql concat escaped", `let q = "SELECT * FROM t WHERE name = " + quoted(name)`, nil},
		{"sql format integer", `let q = String(format: "SELECT * FROM users WHERE id = %d", id)`, nil},
		{"sql format table", `let q = String(format: "SELECT * FROM %@ WHERE id = ?", table)`, nil},
		{"sql multi-line bound", "let q = \"\"\"\n    SELECT * FROM users\n    WHERE name = ?\n    \"\"\"\nprint(\"\\(q)\")", nil},
		{"prose with sql words", `label.text = "select an item from the list where \(name) is shown"`, nil},
		{"predicate literals joined", `let p = NSPredicate(format: "a == %@ " + "AND b == %@", a, b)`, nil},
		{"predicate key path", `let p = NSPredicate(format: keyPath + " == %@", value)`, nil},
		{"predicate nested key path", `let p = NSPredicate(format: String(format: "%@ == %%@", keyPath), value)`, nil},
		{"predicate argument below call", "let p = NSPredicate(\n    format: \"name == %@\",\n    \"\\(input)\"\n)", nil},

		// UserDefaults writes through setValue or a variable.
		{"userdefaults setValue", `UserDefaults.standard.setValue(token, forKey: "authToken")`, []string{"swift-userdefaults-credential"}},
		{"userdefaults variable", "let defaults = UserDefaults.standard\ndefaults.set(token, forKey: \"authToken\")", []string{"swift-userdefaults-credential"}},
		{"userdefaults property", `self.userDefaults?.setValue(password, forKey: "password")`, []string{"swift-userdefaults-credential"}},
		{"userdefaults setValue flag", `UserDefaults.standard.setValue(false, forKey: "didShowPasswordHint")`, nil},
		{"userdefaults setValue clears", `UserDefaults.standard.setValue(nil, forKey: "authToken")`, nil},
		{"userdefaults variable clears", `defaults.set(nil, forKey: "authToken")`, nil},
		{"encrypted defaults", `secureDefaults.set(token, forKey: "authToken")`, nil},
		{"keychain setter", `keychain.set(token, forKey: "authToken")`, nil},

		// Script message handlers.
		{"script bridge", `config.userContentController.add(self, name: "native")`, []string{"swift-webview-script-bridge"}},
		{"script bridge variable", `controller.add(WeakHandler(self), name: Self.handlerName)`, []string{"swift-webview-script-bridge"}},
		{"script bridge page world", `contentController.add(self, contentWorld: .page, name: "native")`, []string{"swift-webview-script-bridge"}},
		{"script bridge with reply", `contentController.addScriptMessageHandler(self, contentWorld: .page, name: "native")`, []string{"swift-webview-script-bridge"}},
		{"script bridge isolated world", `contentController.add(self, contentWorld: .defaultClient, name: "native")`, nil},
		{"script bridge removed", `contentController.removeScriptMessageHandler(forName: "native")`, nil},
		{"named add elsewhere", `graph.add(node, name: "native")`, nil},
		{"literal names bridge", `log("call userContentController.add(self, name: x) first")`, nil},

		// Code inside an interpolation is code; text around it is not.
		{"md5 in interpolation", `print("digest \(Insecure.MD5.hash(data: data))")`, []string{"swift-cryptokit-insecure-hash"}},
		{"md5 in nested literal", `print("a \(note("Insecure.MD5")) b")`, nil},
		{"md5 in raw string", `let s = #"\(Insecure.MD5.hash(data: d)) "quoted" "#`, nil},
		{"md5 in raw interpolation", `let s = #"\#(Insecure.MD5.hash(data: d))"#`, []string{"swift-cryptokit-insecure-hash"}},

		// Comments and literals that span lines.
		{"block comment over lines", "/*\n  let d = Insecure.MD5.hash(data: x)\n  /* nested */\n  CC_MD5(a, b, c)\n*/", nil},
		{"code after block comment", "/* one\n two */ let d = Insecure.MD5.hash(data: x)", []string{"swift-cryptokit-insecure-hash"}},
		{"multi-line text", "let help = \"\"\"\n  kCCAlgorithmDES is \"weak\"\n  URL(string: \"http://example.com\")\n  /* not a comment\n  \"\"\"", nil},
		{"code after multi-line text", "let help = \"\"\"\n  it's /* text\n  \"\"\"\nlet a = kCCAlgorithmDES", []string{"swift-commoncrypto-weak-cipher"}},
		{"multi-line interpolation", "let s = \"\"\"\n  \\(hex(\n    Insecure.MD5.hash(data: d)\n  ))\n  Insecure.SHA1\n  \"\"\"", []string{"swift-cryptokit-insecure-hash"}},
		{"unclosed quote ends with line", "let r = /\"/\nlet d = Insecure.MD5.hash(data: x)", []string{"swift-cryptokit-insecure-hash"}},

		// Quotes and comment signs in raw strings and regex literals open nothing that outlives the line.
		{"raw string of one quote", "let q = #\"\"\"#\nlet d = Insecure.MD5.hash(data: x)\nlet s = \"SELECT * FROM t WHERE a = '\\(b)'\"", []string{"swift-cryptokit-insecure-hash", "swift-sql-interpolation"}},
		{"raw string of two quotes", "let q = #\"\"\"\"#\nlet d = Insecure.MD5.hash(data: x)\nlet s = \"SELECT * FROM t WHERE a = '\\(b)'\"", []string{"swift-cryptokit-insecure-hash", "swift-sql-interpolation"}},
		{"regex escaped slash star", "let r = /a\\/*b/\nlet d = Insecure.MD5.hash(data: x)", []string{"swift-cryptokit-insecure-hash"}},
		{"regex of quotes", "let r = /\"\"\"/\nlet d = Insecure.MD5.hash(data: x)", []string{"swift-cryptokit-insecure-hash"}},
		{"extended regex of quotes", "let r = #/\"\"\"/#\nlet d = Insecure.MD5.hash(data: x)", []string{"swift-cryptokit-insecure-hash"}},
		{"raw multi-line text", "let s = #\"\"\"\n  \"\"\" Insecure.MD5\n  \"\"\"#\nlet a = kCCAlgorithmDES", []string{"swift-commoncrypto-weak-cipher"}},

		// SQL that a test only compares is not run; SQL inside an assertion can be.
		{"expected sql", `XCTAssertEqual(lastSQLQuery, "SELECT * FROM \"t\" WHERE \"id\" = \(record.id)")`, nil},
		{"sql run in assertion", `XCTAssertNoThrow(try db.execute("DELETE FROM t WHERE id = '\(id)'"))`, []string{"swift-sql-interpolation"}},
		{"sql run in compared call", `XCTAssertEqual(try db.scalar("SELECT a FROM t WHERE id = '\(id)'"), 1)`, []string{"swift-sql-interpolation"}},
		{"sql run after assertion", `XCTAssertEqual(name, "a"); try db.execute("DELETE FROM t WHERE id = '\(id)'")`, []string{"swift-sql-interpolation"}},
		{"sql run in expected text", `XCTAssertEqual(name, "a \(try db.scalar("SELECT a FROM t WHERE id = '\(id)'"))")`, []string{"swift-sql-interpolation"}},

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
		{`s = "a \(v) b"`, `s = "a \(v) b"`, `s = "  \(v)  "`},
		{`s = """`, `s = """`, `s = """`},
	}
	for _, tc := range cases {
		v := swiftLineViews([]string{tc.line})[0]
		if v.code != tc.code || v.blanked != tc.blanked {
			t.Errorf("swiftLineViews(%q) = (%q, %q), want (%q, %q)", tc.line, v.code, v.blanked, tc.code, tc.blanked)
		}
	}
}

// Text that looks like a comment or a quote inside a literal hides nothing that follows it.
func TestSwiftLiteralsHideNoLaterCode(t *testing.T) {
	const hash, query = "swift-cryptokit-insecure-hash", "swift-sql-interpolation"
	const weak = "\nlet d = Insecure.MD5.hash(data: x)"
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"comment start in a regex", `let r = #/a/*b/#` + weak, []string{hash}},
		{"comment start in a regex with more #", `let r = ##/a/#/*b/##` + weak, []string{hash}},
		{"line comment and quote in a regex", `let r = #/https?://"x/#; let d = Insecure.MD5.hash(data: x)`, []string{hash}},
		{"regex that does not close, then one that does", `f(##/a, #/b/*c/#)` + weak, []string{hash}},
		{"comment start in a regex over several lines", "let r = #/\n  src/*.swift  # \"\"\"\n  /#" + weak, []string{hash}},
		{"regex over several lines with more #", "let r = ##/\n  /# a/*\n  /##" + weak, []string{hash}},
		{"plain regex that ends in #", "let r = /^##/" + weak, []string{hash}},
		{"plain regex that ends in a space and #", "let r = /a #/" + weak, []string{hash}},
		{"code between two plain regexes that end in #", "f(/#/, Insecure.MD5.hash(), /#/)", []string{hash}},
		{"text of a regex", "let r = #/Insecure.MD5.hash()/#\nlet s = #/\n  Insecure.MD5.hash()\n  /#", []string{}},
		{"block comment behind a regex", `let r = #/a/# /* open` + weak, []string{}},
		{"query in an interpolation of a multi-line literal", "let s = \"\"\"\n  \\(run(\"SELECT * FROM t WHERE a = '\\(b)'\"))\n  \"\"\"", []string{query}},
		{"query with a placeholder in such an interpolation", "let s = \"\"\"\n  \\(run(\"SELECT * FROM t WHERE a = ?\"))\n  \"\"\"", []string{}},
	} {
		if got := swiftPackHits(t, "Main.swift", tc.src); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: hits = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A regex literal is read as the compiler reads it, and where the source is not valid or can be read in
// two ways, the code stays visible.
func TestSwiftRegexLiteralsHideNoCode(t *testing.T) {
	const hash = "swift-cryptokit-insecure-hash"
	const weak = "\nlet d = Insecure.MD5.hash(data: x)"
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"mid-line multiline end is invalid", "let r = #/\n  Insecure.MD5.hash() a/# b\n  /#", []string{hash}},
		{"code after invalid mid-line end", "let r = #/\n  a/#; Insecure.MD5.hash()\n  /#" + weak, []string{hash, hash}},
		{"escaped mid-line end stays pattern", "let r = #/\n  Insecure.MD5.hash() a\\/# b\n  /#" + weak, []string{hash}},
		{"extra hashes at invalid mid-line end", "let r = #/\n  a/##; Insecure.MD5.hash()\n  /#" + weak, []string{hash, hash}},
		{"indented end keeps following code", "let r = #/\n  Insecure.MD5.hash()\n \t /#; Insecure.MD5.hash()" + weak, []string{hash, hash}},
		{"directly behind ?", `let r = flag ?#/a/*b/# : other` + weak, []string{hash}},
		{"directly behind |", `let r = x|#/a/*b/#` + weak, []string{hash}},
		{"text directly behind an operator", `let r = x|#/Insecure.MD5.hash()/#`, []string{}},
		{"several lines behind a comment", "/* c */ let r = #/\n  src/*.swift\n  /#" + weak, []string{hash}},
		{"several lines behind a division", "f(a / b, #/\n  src/*.swift\n  /#)" + weak, []string{hash}},
		{"several lines behind a URL", "f(\"https://example.com\", #/\n  src/*.swift\n  /#)" + weak, []string{hash}},
		{"text over several lines behind a division", "f(a / b, #/\n  Insecure.MD5.hash()\n  /#)", []string{}},
		{"code behind the end of several lines", "f(a / b, #/\n  a\n  /#, Insecure.MD5.hash())", []string{hash}},
		{"division behind the end of several lines", "f(#/\n  a\n  /#, Insecure.MD5.hash(), b/ 2)", []string{hash}},
		{"shorter regex behind the end of several lines", "f(##/\n  a/*\n  /##, #/b/#)" + weak, []string{hash}},
		{"escaped end", `let r = #/a\/#b/*c/#` + weak, []string{hash}},
		{"text behind an escaped end", `let r = #/a\/#Insecure.MD5.hash()/#`, []string{}},
		{"escaped backslash before the end", `f(#/a\\/#, Insecure.MD5.hash(), #/b/#)`, []string{hash}},
		{"escaped end on a line of its own", "let r = #/\n  \\/# a/*\n  /#" + weak, []string{hash}},
		{"end with more # than the start", `f(#/a/##/2, Insecure.MD5.hash(), #/b/#)`, []string{hash}},

		{"code between plain regexes", `f(/a #/, Insecure.MD5.hash(), /#/)`, []string{hash}},
		{"code between plain regexes with groups", `f(/(a) #/, Insecure.MD5.hash(), /#/)`, []string{hash}},
		{"code between plain regexes with a bracket in a class", `f(/[)] #/, Insecure.MD5.hash(), /#/)`, []string{hash}},
		{"code between plain regexes with an escaped slash", `f(/a\/ #/, Insecure.MD5.hash(), /#/)`, []string{hash}},
		{"code between plain regexes behind an operator", `f(!/a #/, Insecure.MD5.hash(), !/#/)`, []string{hash}},
		{"plain regex that ends in # before a later end", "let r = /a #/\nlet d = Insecure.MD5.hash()\n/#", []string{hash}},
		{"quote in a plain regex", `f(/"/, Insecure.MD5.hash())`, []string{hash}},
		{"plain regex before adjacent block comment", `let r = /a//* c */; let d = Insecure.MD5.hash(data: x)`, []string{hash}},
		{"quote before adjacent block comment", `f(/a"//* c */, Insecure.MD5.hash())`, []string{hash}},
		{"plain regex before adjacent line comment", "/a/// c" + weak, []string{hash}},
		{"quote before adjacent line comment", "/a\"/// c" + weak, []string{hash}},
		{"call inside adjacent block comment", `let r = /a//* Insecure.MD5.hash() */`, []string{}},
		{"call inside adjacent line comment", `/a/// Insecure.MD5.hash()`, []string{}},
		{"quote before addition", `f(/a"/+Insecure.MD5.hash())`, []string{hash}},
		{"quote before subscript", `f(/a"/[Insecure.MD5.hash()])`, []string{hash}},
		{"text of a plain regex", `let r = /Insecure.MD5.hash()/`, []string{}},
		{"text of a plain regex that ends in an escaped space", `let r = /Insecure.MD5.hash()\ /`, []string{}},

		{"division", `let n = a / Insecure.MD5.hash().count/ b`, []string{hash}},
		{"division with uneven spaces", `let n = a /Insecure.MD5.hash().count / b`, []string{hash}},
		{"division without spaces", `let n = a/Insecure.MD5.hash().count/ b`, []string{hash}},
		{"prefix operators", `f(/A.b,Insecure.MD5.hash(),/C.d)`, []string{hash}},
		{"operator as an argument", `g(xs.reduce(1, /), Insecure.MD5.hash().count/ 2)`, []string{hash}},
		{"parenthesis that only a class opens", `g(/[(]), Insecure.MD5.hash().count/ 2)`, []string{hash}},
		{"operator declaration", `postfix func /(x: Data) { Insecure.MD5.hash(data: x)/ }`, []string{hash}},

		{"unterminated", `let r = #/a/*b` + weak, []string{hash}},
		{"unterminated before quotes", `let r = #/a"""` + weak, []string{hash}},
		{"unterminated in an interpolation", "let s = \"\"\"\n  \\(f(#/a))\n  \"\"\"" + weak, []string{hash}},
		{"unterminated over several lines", "let r = #/" + weak, []string{hash}},
		{"unterminated before a line with a shorter end", "let r = ##/" + weak + "\n  /#", []string{hash}},
		{"unterminated before a complete regex", "let r = #/" + weak + "\nlet s = #/b/#\nlet t = #/\n  c\n  /#", []string{hash}},
	} {
		for _, end := range []string{"\n", "\r\n"} {
			src := strings.ReplaceAll(tc.src, "\n", end)
			if got := swiftPackHits(t, "Main.swift", src); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s (line end %q): hits = %v, want %v", tc.name, end, got, tc.want)
			}
		}
	}
}

// Overlapping comment starts recover at the end that leaves the following code visible.
func TestSwiftPlainRegexSuffixes(t *testing.T) {
	for _, suffix := range []string{"/* c */", "// c", "+x", "-x", "=x", "<x", ">x", "%x", "&x", "|x", "^x", "~x", "(x)", "[x]"} {
		if got := swiftPlainRegex(`/a/`+suffix, 0); got != 3 {
			t.Errorf("suffix %q: width = %d, want 3", suffix, got)
		}
	}
	for _, src := range []string{`/a/* c */`, `/a// c`, `/a/b`, `/a/2`} {
		if got := swiftPlainRegex(src, 0); got != 0 {
			t.Errorf("ambiguous %q: width = %d, want 0", src, got)
		}
	}
}

// Code behind regex literals keeps its line, and a literal closes at the first end with enough #.
func TestSwiftRegexLiteralsKeepLines(t *testing.T) {
	src := "f(a / b, ##/\n  Insecure.MD5\n  /#\n  /# /#\n  /*\n  /##, Insecure.MD5.hash())\nlet r = x|#/a/*b/#\nlet d = Insecure.MD5.hash()\nf(/a\"//* c */, Insecure.MD5.hash())\n/a/// c\nlet d = Insecure.MD5.hash()"
	for _, end := range []string{"\n", "\r\n"} {
		var got []int
		for i, v := range swiftLineViews(strings.Split(strings.ReplaceAll(src, "\n", end), "\n")) {
			if strings.Contains(v.blanked, "Insecure.MD5") {
				got = append(got, i+1)
			}
		}
		if want := []int{6, 8, 9, 11}; !reflect.DeepEqual(got, want) {
			t.Errorf("line end %q: lines = %v, want %v", end, got, want)
		}
	}
}

// A quote in a regex inside an interpolation does not read as the end of the multi-line literal around it.
func TestSwiftRegexQuotesInMultiLineLiteral(t *testing.T) {
	for _, regex := range []string{`#/a"b/#`, `/a"b/`} {
		views := swiftLineViews([]string{`s = """`, `  \(f(` + regex + `)) c`, `  """`})
		if want := `  \(f(` + strings.ReplaceAll(regex, `"`, `'`) + `)) c`; views[1].text != want {
			t.Errorf("text = %q, want %q", views[1].text, want)
		}
	}
}

// Literals that never end are not searched again and again. The limit is far above what a linear scan of
// 1 MB needs and far below what a quadratic one takes.
func TestSwiftRegexScanIsLinear(t *testing.T) {
	// A comment can contain many possible ends behind the same indentation.
	lines := strings.Split(strings.Repeat("// short\n", 20)+strings.Repeat(" ", 12000)+"//"+strings.Repeat("/# ", 12000), "\n")
	start := time.Now()
	for range 100 {
		swiftLineViews(lines)
	}
	took := time.Since(start)
	t.Logf("indented candidates, 100 scans: %v", took)
	if took > time.Second {
		t.Errorf("indented candidates: %v, want at most 1s", took)
	}
	for _, part := range []string{"#/ a ", "#/\n", " /a) "} {
		lines := strings.Split(strings.Repeat(part, 1<<20/len(part)), "\n")
		start := time.Now()
		swiftLineViews(lines)
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%q repeated: %v", part, took)
		}
	}
}

// A statement split over lines is reported once, on the line that opens its literal or call.
func TestSwiftStatementReportsItsFirstLine(t *testing.T) {
	src := "func f() {\n  run(\n    sql: \"\"\"\n      SELECT * FROM users\n      WHERE name = '\\(name)'\n    \"\"\")\n  let p = NSPredicate(\n    format: \"name == '\\(name)'\")\n  run(\n    \"DELETE FROM users WHERE name = '\\(name)'\")\n  run(\"SELECT a FROM t \" +\n    \"WHERE id IN (SELECT b FROM u WHERE c = \\(c))\")\n}"
	hits, _, err := New().scanLines(context.Background(), "Main.swift", ".swift", strings.Split(src, "\n"), projectContext{}, map[string]bool{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]int{}
	for _, h := range hits {
		if strings.HasPrefix(h.RuleID, "swift-") {
			got[h.RuleID] = append(got[h.RuleID], h.Line)
		}
	}
	want := map[string][]int{"swift-sql-interpolation": {3, 10, 11}, "swift-nspredicate-interpolation": {7}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("lines = %v, want %v", got, want)
	}
}

// An unclosed literal or a run of + keeps every later line open; one statement stays capped, and the
// statements together cover each line once.
func TestSwiftStatementIsBounded(t *testing.T) {
	for _, line := range []string{`s = """`, `x = "" +`, `f(`} {
		lines := make([]string, 5000)
		for i := range lines {
			lines[i] = line
		}
		views := swiftLineViews(lines)
		covered := 0
		for covered < len(views) {
			statement, starts := swiftStatement(views, covered)
			if len(statement) > swiftStatementBytes+maxLineBytes {
				t.Fatalf("%q: statement of %d bytes", line, len(statement))
			}
			covered += len(starts)
		}
		if covered != len(views) {
			t.Errorf("%q: statements cover %d lines, want %d", line, covered, len(views))
		}
	}
}
