# Swift language-pack rule specs. Clean-room, line-detectable security rules for Swift on
# iOS and macOS, written from Apple's platform security documentation and CWE: our own wording,
# examples, and detection. Before this pack the pattern SAST engine had no Swift-specific rule, so a
# Swift tree was admitted, reported complete, and produced only language-agnostic findings.
#
# Hard-coded secrets (CWE-798) are deliberately not repeated here: the language-agnostic credential
# rule and the secret scanner already report `let apiKey = "..."` in .swift files, and a Swift copy
# would report the same line twice.
CC = "commentOnlyLine"

APPLE_SEC = "https://developer.apple.com/documentation/security"

# Fragments of the statement rules. The analyzer hands those rules a whole statement.
# TEXT: literal text, across literals that are joined with +.
TEXT = r'''(?:[^"\\\n]|\\.|"\s*\+\s*")*'''
# SQL: a statement in any letter case that has got as far as the clause holding its values.
SQL = (r'''(?i:\bselect\s''' + TEXT + r'''\bfrom\b''' + TEXT + r'''\bwhere|\binsert\s+into\s''' + TEXT +
       r'''\bvalues|\bupdate\s+\w+\s+set|\bdelete\s+from\s''' + TEXT + r'''\bwhere)\b''' + TEXT)
# SQL_VALUE and PREDICATE_VALUE: the text right before a value, as opposed to a table, column or key path.
SQL_VALUE = r'''(?:[=<>(,]\s*'%*|[=<>]\s*|(?i:\blike)\s+'?%*)'''
PREDICATE_VALUE = r'''(?:[=<>]|(?i:\b(?:contains|like|matches|beginswith|endswith))(?:\[\w+\])?)\s*(?:'|\\")?\*?'''
# INTERPOLATION: \( ) of a variable or property. A label, as in \(bind: name), is a query builder's own
# binding, and a type member, as in \(Status.done.rawValue), is nearly always a constant.
INTERPOLATION = r'''\\\(\s*[a-z_]\w*(?:\s*[^\w\s:]|\s+\w)'''
# OPERAND: + and a variable or property. A call or a type member may escape the value or be a constant.
OPERAND = r'''"\s*\+\s*(?:self\.)?[a-z_][\w.!?]*\s*(?:[+,;)\]}]|$)'''
FORMAT = r'''\b(?:NS)?String\s*\(\s*format:\s*"'''
FORMAT_VALUE = r'''%(?:\d+\$)?@'''


def r(**k):
    k.setdefault("lang", "swift")
    k.setdefault("owasp", "")
    k.setdefault("effort", 15)
    k.setdefault("tags", ["sast", "swift", "ios"])
    k.setdefault("cat_desc", k["desc"])
    k.setdefault("skip", CC)
    return k


RULES = [
    r(id="swift-sql-interpolation", type="vuln", qual="sec", sev="high", cwe="CWE-89", owasp="A03:2021",
      title="SQL statement built with a value in its text",
      desc="A string literal that holds a SQL statement takes a value through \\( ), + or String(format:), so the value becomes part of the SQL text.",
      rationale="When a value is placed in the SQL text, a quote or keyword inside it changes the statement that SQLite compiles, which lets the value read or modify rows the query was never meant to touch (CWE-89). A prepared statement with ? placeholders and sqlite3_bind_* keeps the value out of the SQL text entirely.",
      remediation="Prepare the statement with ? placeholders and bind each value with sqlite3_bind_text / sqlite3_bind_int (or the equivalent in your SQLite wrapper).",
      source="https://cwe.mitre.org/data/definitions/89.html",
      # The first form is for one-line literals: a multi-line one usually interpolates column and table
      # constants, so it counts only when a value follows a comparison or an opening quote.
      re=r'''(?:^|[^"])"[^"\n]*(?:\b(?:SELECT\s[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"\n]*\\\(|\b(?:SELECT|INSERT|UPDATE|DELETE)\s[^"\n]*\\\([^"\n]*\b(?:FROM|INTO|SET|WHERE)\b)''' +
         r'''|"\s*''' + SQL + SQL_VALUE + INTERPOLATION +
         r'''|"''' + TEXT + SQL + SQL_VALUE + OPERAND +
         "|" + FORMAT + TEXT + SQL + SQL_VALUE + FORMAT_VALUE,
      nc="let query = \"SELECT * FROM users WHERE name = '\\(name)'\"",
      c="sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &stmt, nil)\nprint(\"Updated \\(count) rows\")",
      effort=30, skip="skipSwiftExpectedSQL"),
    r(id="swift-nspredicate-interpolation", type="vuln", qual="sec", sev="high", cwe="CWE-943", owasp="A03:2021",
      title="NSPredicate format string built with interpolation",
      desc="NSPredicate(format:) receives a format string that already holds a value, added with \\( ), + or String(format:), so the value is parsed as predicate syntax.",
      rationale="The predicate parser treats the added text as part of the query language, so a value containing quotes, operators or keypaths changes which objects the fetch returns, and with a Core Data SQLite store it changes the generated SQL (CWE-943). Format arguments such as %@ and %K are substituted as values and keypaths after parsing.",
      remediation="Pass the value as a format argument: NSPredicate(format: \"name == %@\", name). Use %K for a keypath that comes from code.",
      source="https://developer.apple.com/documentation/foundation/nspredicate",
      # The first form is for a call on one line. Over lines a key path is as likely as a value, so
      # only a value counts.
      re=r'''\bNSPredicate(?:[ \t]*\([ \t]*format:[ \t]*"[^"\n]*\\\(''' +
         r'''|\s*\(\s*format:\s*(?:"''' + TEXT + PREDICATE_VALUE + "(?:" + INTERPOLATION + "|" + OPERAND + ")" +
         "|" + FORMAT + TEXT + PREDICATE_VALUE + FORMAT_VALUE + "))",
      nc="return NSPredicate(format: \"name == '\\(predicateName)'\")",
      c="return NSPredicate(format: \"name == %@\", predicateName)",
      effort=15),
    r(id="swift-cryptokit-insecure-hash", type="hotspot", qual="sec", sev="medium", cwe="CWE-328", owasp="A02:2021",
      title="CryptoKit Insecure hash used",
      desc="A digest is computed with CryptoKit's Insecure.MD5 or Insecure.SHA1.",
      rationale="MD5 and SHA-1 have practical collision attacks, and CryptoKit places them under the Insecure namespace for that reason (CWE-328). They remain acceptable only for compatibility with an external format that requires them, never for integrity, signatures or password storage.",
      remediation="Use SHA256, SHA384 or SHA512 from CryptoKit. Keep Insecure.* only where an external protocol mandates it, and say so next to the call.",
      source="https://developer.apple.com/documentation/cryptokit/insecure",
      re=r'''\bInsecure\.(?:MD5|SHA1)\b''',
      nc="return Insecure.MD5.hash(data: data)",
      c="return SHA256.hash(data: data)"),
    r(id="swift-commoncrypto-weak-hash", type="hotspot", qual="sec", sev="medium", cwe="CWE-328", owasp="A02:2021",
      title="CommonCrypto weak hash function called",
      desc="A CommonCrypto digest function for MD2, MD4, MD5 or SHA-1 is called.",
      rationale="CC_MD2, CC_MD4, CC_MD5 and CC_SHA1 produce digests that an attacker can collide, and Apple has deprecated the MD functions in CommonCrypto (CWE-328). A digest used for integrity or identity must come from the SHA-2 family.",
      remediation="Call CC_SHA256 (or CryptoKit's SHA256) instead, unless an external format requires the legacy digest.",
      source=APPLE_SEC,
      re=r'''\bCC_(?:MD2|MD4|MD5|SHA1)\s*\(''',
      nc="CC_MD5(data, CC_LONG(data.count), &out)",
      c="CC_SHA256(data, CC_LONG(data.count), &out)\nvar out = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))"),
    r(id="swift-commoncrypto-weak-cipher", type="vuln", qual="sec", sev="high", cwe="CWE-327", owasp="A02:2021",
      title="CommonCrypto weak cipher algorithm",
      desc="A CommonCrypto operation selects DES, 3DES, RC2, RC4, Blowfish or CAST.",
      rationale="These algorithms have small keys or blocks, or known practical attacks, so data encrypted with them can be recovered or forged (CWE-327). AES with an authenticated mode is the supported choice on Apple platforms.",
      remediation="Use AES-GCM from CryptoKit (AES.GCM.seal) or kCCAlgorithmAES with an authenticated construction.",
      source="https://cwe.mitre.org/data/definitions/327.html",
      re=r'''\bkCCAlgorithm(?:DES|3DES|RC2|RC4|Blowfish|CAST)\b''',
      nc="CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), options, key, keyLength, nil, input, inputLength, &output, outputLength, &moved)",
      c="CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), options, key, keyLength, iv, input, inputLength, &output, outputLength, &moved)",
      effort=30),
    r(id="swift-commoncrypto-ecb", type="vuln", qual="sec", sev="medium", cwe="CWE-327", owasp="A02:2021",
      title="CommonCrypto ECB mode selected",
      desc="A CommonCrypto operation sets kCCOptionECBMode, so every block is encrypted independently.",
      rationale="ECB encrypts identical plaintext blocks to identical ciphertext blocks, so patterns in the data stay visible and blocks can be reordered or replayed without detection (CWE-327). An authenticated mode with a fresh nonce hides patterns and detects tampering.",
      remediation="Use AES-GCM (CryptoKit AES.GCM) or CBC with a random IV plus a MAC; never kCCOptionECBMode.",
      source="https://cwe.mitre.org/data/definitions/327.html",
      re=r'''\bkCCOptionECBMode\b''',
      nc="let options = CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding)",
      c="let options = CCOptions(kCCOptionPKCS7Padding)"),
    r(id="swift-server-trust-credential", type="hotspot", qual="sec", sev="medium", cwe="CWE-295", owasp="A07:2021",
      title="Server trust accepted in an authentication challenge",
      desc="A URLCredential is created from the challenge's server trust, which tells URLSession to accept the presented certificate chain.",
      rationale="Returning URLCredential(trust:) with .useCredential overrides the system's decision about the server certificate. If the code does not first evaluate the trust (SecTrustEvaluateWithError) and, where intended, compare it with a pinned key, any certificate is accepted, including one presented by an interceptor (CWE-295). This line marks the place to confirm that evaluation happens.",
      remediation="Evaluate the trust with SecTrustEvaluateWithError and check the pinned key before returning .useCredential; otherwise call completionHandler(.performDefaultHandling, nil).",
      source="https://developer.apple.com/documentation/foundation/url_loading_system/handling_an_authentication_challenge/performing_manual_server_trust_authentication",
      re=r'''\bURLCredential\s*\(\s*trust:''',
      nc="completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))",
      c="completionHandler(.performDefaultHandling, nil)",
      effort=30),
    r(id="swift-cleartext-url", type="hotspot", qual="sec", sev="medium", cwe="CWE-319", owasp="A02:2021",
      title="URL constructed from an http:// literal",
      desc="A URL is constructed from an http:// string literal, so requests to it are sent unencrypted.",
      rationale="An http:// request crosses the network in cleartext and can be read or altered in transit (CWE-319). App Transport Security blocks it by default, so the code either fails at runtime or relies on an ATS exception that weakens the whole app.",
      remediation="Use an https:// URL. If a cleartext endpoint is unavoidable, scope an ATS exception to that one domain and document why.",
      source="https://cwe.mitre.org/data/definitions/319.html",
      re=r'''\bURL\s*\(\s*string:\s*"http://''',
      nc="let endpoint = URL(string: \"http://api.example.com/v1\")!",
      c="let endpoint = URL(string: \"https://api.example.com/v1\")!"),
    r(id="swift-userdefaults-credential", type="vuln", qual="sec", sev="medium", cwe="CWE-312", owasp="A04:2021",
      title="Credential stored in UserDefaults",
      desc="A value is written to UserDefaults (or @AppStorage) under a key named like a password, token, API key, secret or credential.",
      rationale="UserDefaults is an unencrypted property list in the app container: it is included in device backups and readable by anyone with file access to the container, so a credential stored there is exposed in cleartext (CWE-312). The Keychain encrypts items and ties them to the device's protection classes.",
      remediation="Store the credential in the Keychain (SecItemAdd with an appropriate kSecAttrAccessible class) and keep only non-sensitive preferences in UserDefaults.",
      source="https://developer.apple.com/documentation/security/keychain_services",
      re=r'''(?:(?:\bUserDefaults\b[^\n]*|\b(?:defaults|userDefaults|sharedDefaults|groupDefaults|appDefaults)[!?]?)\.set(?:Value)?\s*\([^\n]*forKey:\s*|@AppStorage\s*\(\s*)"[^"\n]*(?i:password|passwd|passcode|auth_?token|access_?token|refresh_?token|api_?key|secret|credential)[^"\n]*"''',
      nc="UserDefaults.standard.set(token, forKey: \"authToken\")",
      c="UserDefaults.standard.set(true, forKey: \"hasSeenOnboarding\")\ntry keychain.set(token, for: \"authToken\")",
      skip="skipSwiftBooleanPreference"),
    r(id="swift-webview-file-access", type="vuln", qual="sec", sev="medium", cwe="CWE-552", owasp="A01:2021",
      title="Web view allows file URL access across origins",
      desc="A WKWebView preference enables allowFileAccessFromFileURLs or allowUniversalAccessFromFileURLs.",
      rationale="With these private preferences set, script running in a file:// page can read other local files and send them to any origin, so a single injected or downloaded HTML file can exfiltrate the app's data (CWE-552). WKWebView keeps them off because the same-origin policy is what contains local content.",
      remediation="Remove the setValue call. Load local content with loadFileURL(_:allowingReadAccessTo:) scoped to the directory it needs.",
      source="https://developer.apple.com/documentation/webkit/wkwebview",
      re=r'''\bsetValue\s*\(\s*true\s*,\s*forKey:\s*"allow(?:File|Universal)AccessFromFileURLs"''',
      nc="view.configuration.preferences.setValue(true, forKey: \"allowFileAccessFromFileURLs\")",
      c="view.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())"),
    r(id="swift-webview-script-bridge", type="hotspot", qual="sec", sev="medium", cwe="CWE-749", owasp="A03:2021",
      title="Native message handler exposed to web content",
      desc="A script message handler is registered on a WKUserContentController, so script in the page can call native code.",
      rationale="Any script that runs in the web view's page world, including script injected into the page or loaded by a frame, can post a message to the handler. If the handler acts on the message without checking where it came from and what it holds, web content reaches functions the app meant to keep to itself (CWE-749). This line marks the place to confirm those checks.",
      remediation="Load only trusted pages in the web view. In the handler, check message.frameInfo.securityOrigin and isMainFrame, validate message.body, and expose the narrowest action. Register handlers for the app's own scripts in an isolated WKContentWorld.",
      source="https://developer.apple.com/documentation/webkit/wkscriptmessagehandler",
      re=r'''(?:[cC]ontroller[!?]?\.add|\.addScriptMessageHandler)\s*\(\s*[^,\n]+,\s*(?:contentWorld:\s*(?:WKContentWorld)?\.page\s*,\s*)?name:''',
      nc="configuration.userContentController.add(self, name: \"native\")",
      c="configuration.userContentController.add(self, contentWorld: .defaultClient, name: \"native\")\nconfiguration.userContentController.removeScriptMessageHandler(forName: \"native\")",
      effort=30),
    r(id="swift-webview-js-interpolation", type="vuln", qual="sec", sev="medium", cwe="CWE-94", owasp="A03:2021",
      title="JavaScript evaluated from an interpolated string",
      desc="evaluateJavaScript receives a string literal that interpolates a value with \\( ), so the value becomes script source.",
      rationale="A quote or bracket inside the interpolated value ends the intended JavaScript expression and runs the rest as code in the page, with access to its DOM, cookies and message handlers (CWE-94). callAsyncJavaScript(_:arguments:) passes values as arguments instead of source text.",
      remediation="Use callAsyncJavaScript(_:arguments:in:in:) with the value in arguments, or JSON-encode the value before it reaches the script.",
      source="https://developer.apple.com/documentation/webkit/wkwebview/3656441-callasyncjavascript",
      re=r'''\bevaluateJavaScript\s*\(\s*"[^"\n]*\\\(''',
      nc="webView.evaluateJavaScript(\"render('\\(title)')\")",
      c="webView.callAsyncJavaScript(\"render(title)\", arguments: [\"title\": title], in: nil, in: .page)"),
    r(id="swift-sensitive-log", type="vuln", qual="sec", sev="medium", cwe="CWE-532", owasp="A09:2021",
      title="Credential interpolated into a log message",
      desc="print, debugPrint, NSLog or os_log interpolates a value whose name marks it as a password, token, secret, API key or credential.",
      rationale="Log output from print and NSLog goes to the unified log and device console, where other tools, crash reporters and sysdiagnose archives collect it, so a credential written there outlives the session it belonged to (CWE-532). Logger with privacy: .private redacts the value outside a debugger.",
      remediation="Do not log the credential. If a trace is needed, log a non-reversible marker, or use Logger with privacy: .private.",
      source="https://developer.apple.com/documentation/os/logging/generating_log_messages_from_your_code",
      re=r'''\b(?:print|debugPrint|NSLog|os_log)\s*\([^\n]*\\\(\s*(?:self\.)?\w*(?i:password|passwd|passcode|token|secret|api_?key|credential)s?\s*\)''',
      nc="print(\"login token: \\(authToken)\")",
      c="print(\"login succeeded for \\(username)\")\nlogger.info(\"token \\(authToken, privacy: .private)\")"),
    r(id="swift-keychain-accessible-always", type="hotspot", qual="sec", sev="medium", cwe="CWE-922", owasp="A01:2021",
      title="Keychain item readable while the device is locked",
      desc="A Keychain item uses kSecAttrAccessibleAlways or kSecAttrAccessibleAlwaysThisDeviceOnly.",
      rationale="These protection classes leave the item decryptable at all times, including when the device is locked, so the data protection that the passcode provides does not apply to it (CWE-922). Apple deprecated both classes.",
      remediation="Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly for items a background task must read.",
      source="https://developer.apple.com/documentation/security/ksecattraccessiblealways",
      re=r'''\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b''',
      nc="query[kSecAttrAccessible as String] = kSecAttrAccessibleAlways",
      c="query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly"),
    r(id="swift-process-shell-interpolation", type="vuln", qual="sec", sev="high", cwe="CWE-78", owasp="A03:2021",
      title="Shell command built with interpolation",
      desc="A Process is given [\"-c\", ...] arguments whose command string interpolates a value with \\( ).",
      rationale="With -c the shell parses the whole string, so a value containing ;, |, $( ) or quotes runs additional commands with the app's privileges (CWE-78). Setting executableURL to the program and passing each value as its own argument avoids the shell.",
      remediation="Set executableURL to the program itself and pass values as separate elements of arguments; do not route them through sh -c.",
      source="https://cwe.mitre.org/data/definitions/78.html",
      re=r'''\barguments\s*=\s*\[\s*"-c"\s*,\s*"[^"\n]*\\\(''',
      nc="task.arguments = [\"-c\", \"tar -xf \\(archive)\"]",
      c="task.executableURL = URL(fileURLWithPath: \"/usr/bin/tar\")\ntask.arguments = [\"-xf\", archive]",
      effort=30),
]
