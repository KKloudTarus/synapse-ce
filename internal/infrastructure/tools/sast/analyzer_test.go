package sast

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzerFindsAndSkips(t *testing.T) {
	root := t.TempDir()
	// Test secrets are ASSEMBLED at runtime so no secret pattern appears literally in this source.
	awsKey := "AKIA" + strings.Repeat("Z", 16) // AKIA-format access key id
	pw := "hunter2" + "supersecret"            // a non-placeholder credential literal

	writeFile(t, root, "crypto.go", "package x\nimport \"crypto/md5\"\n")
	writeFile(t, root, "creds.txt", "aws_key = "+awsKey+"\npassword = \""+pw+"\"\n")
	writeFile(t, root, "ok.py", "password = os.environ[\"DB_PASS\"]\napi_key = \"${VAULT_TOKEN}\"\n") // env/placeholder → not flagged
	writeFile(t, root, "node_modules/dep/x.go", "import \"crypto/md5\"\n")                            // vendored → skipped
	// binary file (NUL byte) → skipped even though "MD5" appears
	if err := os.WriteFile(filepath.Join(root, "blob.bin"), []byte{'M', 'D', '5', 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}

	hits, err := New().AnalyzeSource(context.Background(), root)
	got := hits
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}

	byRule := map[string][]ports.SASTRawFinding{}
	for _, f := range got {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
		if strings.HasPrefix(filepath.ToSlash(f.File), "node_modules") {
			t.Errorf("vendored dir must be skipped, got %+v", f)
		}
	}
	if n := len(byRule["weak-hash-md5"]); n != 1 { // crypto.go only (node_modules + binary skipped)
		t.Errorf("weak-hash-md5: want 1, got %d (%+v)", n, byRule["weak-hash-md5"])
	}
	if n := len(byRule["hardcoded-aws-access-key"]); n != 1 {
		t.Errorf("hardcoded-aws-access-key: want 1, got %d", n)
	}
	if n := len(byRule["hardcoded-credential"]); n != 1 { // the assembled pw only; env + ${...} placeholders skipped
		t.Errorf("hardcoded-credential: want 1 (placeholders skipped), got %d (%+v)", n, byRule["hardcoded-credential"])
	}
	a := byRule["hardcoded-aws-access-key"][0]
	if a.CWE != "CWE-798" || a.Severity != shared.SeverityCritical || filepath.ToSlash(a.File) != "creds.txt" || a.Line != 1 {
		t.Errorf("aws finding metadata wrong: %+v", a)
	}
}

func TestDebugModeDetection(t *testing.T) {
	root := t.TempDir()
	// positives – a literal debug=true (Django/generic), Flask app.run(debug=True), Gin debug mode.
	writeFile(t, root, "settings.py", "DEBUG = True\n")
	writeFile(t, root, "app.py", "app.run(host=\"0.0.0.0\", debug=True)\n")
	writeFile(t, root, "main.go", "func main() { gin.SetMode(gin.DebugMode) }\n")
	// negatives – env-derived (RHS not a literal true) and an explicit false.
	writeFile(t, root, "env.py", "DEBUG = os.environ.get(\"DEBUG\", False)\n")
	writeFile(t, root, "off.go", "cfg.Debug = false\n")

	hits := findingsByRule(t, root)["debug-mode-enabled"]
	if len(hits) != 3 {
		t.Fatalf("debug-mode-enabled: want 3, got %d (%+v)", len(hits), hits)
	}
	for _, h := range hits {
		if h.CWE != "CWE-489" || h.Severity != shared.SeverityMedium {
			t.Errorf("debug finding metadata wrong: %+v", h)
		}
	}
}

func TestPermissiveCORSDetection(t *testing.T) {
	root := t.TempDir()
	// positives – Go header Set form, a raw header (no colon), and a Go AllowedOrigins config.
	writeFile(t, root, "headers.go", "w.Header().Set(\"Access-Control-Allow-Origin\", \"*\")\n")
	writeFile(t, root, "site.conf", "add_header Access-Control-Allow-Origin *;\n")
	writeFile(t, root, "cors.go", "opts := cors.Options{AllowedOrigins: []string{\"*\"}}\n")
	// negatives – a specific origin is fine.
	writeFile(t, root, "ok.go", "w.Header().Set(\"Access-Control-Allow-Origin\", \"https://app.example.com\")\n")
	writeFile(t, root, "ok2.go", "AllowedOrigins: []string{\"https://trusted.com\"}\n")

	hits := findingsByRule(t, root)["permissive-cors-wildcard"]
	if len(hits) != 3 {
		t.Fatalf("permissive-cors-wildcard: want 3, got %d (%+v)", len(hits), hits)
	}
	for _, h := range hits {
		if h.CWE != "CWE-942" || h.Severity != shared.SeverityMedium {
			t.Errorf("cors finding metadata wrong: %+v", h)
		}
	}
}

// TestRuleCorpus is the per-rule true/false-positive regression corpus: for every built-in
// rule, each true-positive line MUST be flagged by that rule and each false-positive line MUST NOT be.
// It guards precision (SAST findings publish ungated) and catches drift when a pattern is edited.
// Secret-rule samples are ASSEMBLED at runtime so no real-looking secret literal sits in this source.
func TestRuleCorpus(t *testing.T) {
	awsKey := "AKIA" + strings.Repeat("Q", 16)                    // AKIA-format key id
	pemHeader := "-----BEGIN RSA PRIVATE" + " KEY-----"           // a PEM header, not a contiguous literal
	credLine := "password = \"" + "Hunter2" + "Str0ngPass" + "\"" // a non-placeholder credential literal

	corpus := []struct {
		rule string
		tp   []string // must be flagged by `rule`
		fp   []string // must NOT be flagged by `rule`
		file string   // fixture filename (default case.go); set for language-gated rules
	}{
		{
			rule: "weak-hash-md5",
			tp:   []string{`import "crypto/md5"`, `h := hashlib.md5(data)`},
			fp:   []string{`import "crypto/sha256"`, `// md5 usage is forbidden`},
		},
		{
			rule: "weak-hash-sha1",
			tp:   []string{`import "crypto/sha1"`, `d := sha1.new()`},
			fp:   []string{`import "crypto/sha512"`},
		},
		{
			rule: "weak-cipher",
			tp:   []string{`import "crypto/des"`, `Cipher.getInstance("RC4")`},
			fp:   []string{`import "crypto/aes"`},
		},
		{
			rule: "insecure-tls-verify-disabled",
			tp:   []string{`tls.Config{InsecureSkipVerify: true}`, `{ rejectUnauthorized: false }`},
			fp:   []string{`tls.Config{InsecureSkipVerify: false}`},
		},
		{
			rule: "debug-mode-enabled",
			tp:   []string{`DEBUG = True`, `app.run(host="0.0.0.0", debug=True)`, `gin.SetMode(gin.DebugMode)`},
			fp:   []string{`cfg.Debug = false`, `DEBUG = os.environ.get("DEBUG", False)`, `is_debug := true`},
		},
		{
			rule: "permissive-cors-wildcard",
			tp:   []string{`Access-Control-Allow-Origin: *`, `AllowedOrigins: []string{"*"}`},
			fp:   []string{`Access-Control-Allow-Origin: https://app.example.com`, `AllowedOrigins: []string{"https://x.com"}`},
		},
		{
			rule: "hardcoded-aws-access-key",
			tp:   []string{`awsKey := "` + awsKey + `"`},
			fp:   []string{`// rotate all AKIA keys regularly`},
		},
		{
			rule: "private-key-material",
			tp:   []string{pemHeader},
			fp:   []string{`// no private key is stored here`},
		},
		{
			rule: "hardcoded-credential",
			tp:   []string{credLine},
			fp:   []string{`password = os.environ["DB_PASS"]`, `api_key = "${VAULT_TOKEN}"`},
		},
		{
			rule: "password-md5-hash",
			tp:   []string{`const hashed = md5(password)`, `password: md5("admin123")`, `const h = md5(req.body.password)`},
			fp:   []string{`const checksum = md5(fileBytes)`, `// password md5 is forbidden`},
		},
		{
			rule: "prisma-raw-sql-unsafe",
			tp:   []string{`await prisma.$queryRawUnsafe(`},
			fp:   []string{`await prisma.$queryRaw` + "`SELECT * FROM users WHERE id = ${id}`"},
			file: "case.ts",
		},
		{
			rule: "template-sql-interpolation",
			tp:   []string{"`SELECT * FROM services WHERE name LIKE '%${search}%'`"},
			fp:   []string{"`SELECT * FROM services WHERE id = ?`"},
		},
		{
			rule: "generic-sql-dynamic-execute",
			tp: []string{
				`cursor.execute("SELECT * FROM users WHERE id=" + request.args["id"])`,
				`mysqli_query($db, "SELECT * FROM users WHERE id=".$_GET["id"])`,
				`stmt.executeQuery("SELECT * FROM users WHERE id=" + id)`,          // JDBC bare-execute TP survives the fix
				`mysqli_query($db, "SELECT * FROM users WHERE n='" . $name . "'")`, // PHP indirect concat via `.$`
				`cursor.execute("SELECT * FROM users WHERE n='{}'".format(name))`,  // Python str.format
				`cursor.execute(f"SELECT * FROM users WHERE id={uid}")`,            // Python f-string
			},
			fp: []string{
				`cursor.execute("SELECT * FROM users WHERE id=?", [id])`,
				// java.util.concurrent Executor / worker dispatch – NOT SQL. Used to match on the bare `.`.
				`taskExecutor.execute(decorator.decorate(command))`,
				`worker.execute(new KycContext(lookup(id)))`,
				`pool.execute(() -> counter.add(delta + 1))`,
				`cursor.execute("SELECT * FROM t WHERE x LIKE '%admin%'")`, // constant LIKE, not injection (guards the dropped `%`)
			},
		},
		{
			rule: "child-process-exec-template",
			tp:   []string{"exec(`file \"${savedPath}\"`)"},
			fp:   []string{`execFile("file", [savedPath])`},
			file: "case.js",
		},
		{
			rule: "generic-command-injection-sink",
			tp:   []string{`subprocess.run("convert " + request.args["file"], shell=True)`, `system($_GET["cmd"])`},
			fp:   []string{`subprocess.run(["convert", safe_file], check=True)`},
		},
		{
			rule: "unsafe-deserialization-node-serialize",
			tp:   []string{`const obj = unserialize(req.body.data)`},
			fp:   []string{`// unserialize user data would be unsafe`},
			file: "case.js",
		},
		{
			rule: "unsafe-deserialization-generic",
			tp:   []string{`pickle.loads(request.data)`, `yaml.load(body, Loader=yaml.Loader)`, `unserialize($_POST["payload"])`},
			fp:   []string{`json.loads(request.data)`, `yaml.safe_load(body)`},
		},
		{
			rule: "ssrf-fetch-user-url",
			tp:   []string{`const response = await fetch(url)`, `await axios.get(req.body.url)`},
			fp:   []string{`await fetch("https://api.example.com/health")`},
		},
		{
			rule: "generic-ssrf-request-url",
			tp:   []string{`requests.get(request.args["url"])`, `http.Get(r.URL.Query().Get("url"))`, `file_get_contents($_GET["url"])`},
			fp:   []string{`requests.get("https://api.example.com/health")`},
		},
		{
			rule: "react-dangerous-html",
			tp:   []string{`<div dangerouslySetInnerHTML={{ __html: note }} />`},
			fp:   []string{`// dangerouslySetInnerHTML would be unsafe for comments`},
			file: "case.tsx",
		},
		{
			rule: "server-template-injection",
			tp:   []string{`return render_template_string(request.args["tpl"])`, `tmpl = jinja2.Template("${name}")`},
			fp:   []string{`return render_template("profile.html", name=name)`},
		},
		{
			rule: "password-reset-token-disclosure",
			tp:   []string{`return { sent: false, debugToken: token }`, "`console.log(`Token   : ${token}`)`"},
			fp:   []string{`// debugToken should never be returned`, `token = process.env.RESET_TOKEN`},
		},
		{
			rule: "sensitive-data-logging",
			tp:   []string{`logger.info("Login attempt", { email, password, ip: req.ip })`},
			fp:   []string{`logger.info("Login attempt", { email, ip: req.ip })`},
		},
		{
			rule: "insecure-cookie-flags",
			tp:   []string{`res.cookie("sid", token, { httpOnly: false })`, `secure: false`, `sameSite: 'none'`},
			fp:   []string{`res.cookie("sid", token, { httpOnly: true, secure: true, sameSite: "lax" })`},
		},
		{
			rule: "jwt-hardcoded-secret-or-none",
			tp:   []string{`jwt.sign(payload, "secret")`, `algorithm = "none"`},
			fp:   []string{`jwt.sign(payload, process.env.JWT_SECRET)`, `algorithm = "RS256"`},
		},
		{
			rule: "path-traversal-file-access",
			tp:   []string{`fs.readFile(req.query.path, cb)`, `send_file(params[:path])`, `os.Open(r.URL.Query().Get("path"))`},
			fp:   []string{`fs.readFile(path.join(baseDir, safeName), cb)`},
		},
		{
			rule: "possible-idor-prisma-id-only",
			tp:   []string{`await prisma.pet.update({ where: { id: petId }, data: body })`},
			fp:   []string{`await prisma.pet.update({ where: { id_ownerId: { id: petId, ownerId } }, data })`},
			file: "case.ts",
		},
		{
			rule: "mass-assignment-request-body",
			tp:   []string{`await prisma.user.update({ where: { id }, data: req.body })`, `User.create(params)`},
			fp:   []string{`await prisma.user.update({ where: { id }, data: { name, phone } })`},
		},
		{
			rule: "xxe-insecure-xml-parsing",
			tp:   []string{`parser = etree.XMLParser(resolve_entities=True)`, `libxml_disable_entity_loader(false);`, `dbf.setExpandEntityReferences(true);`},
			fp:   []string{`parser = etree.XMLParser(resolve_entities=False)`, `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`},
		},
		{
			rule: "dynamic-code-eval",
			tp:   []string{`result = eval("run_" + req.body.cmd)`, `eval($_GET["code"])`, `value = eval(input("expr: "))`},
			fp:   []string{`const total = eval("2 + 2")`, `// eval of user input is dangerous`},
		},
		{
			rule: "dom-xss-inner-html",
			tp:   []string{"el.innerHTML = `<h1>${req.query.name}</h1>`", `container.innerHTML = location.hash`, `document.write(location.search)`, `list.innerHTML += req.body.html`},
			fp:   []string{`el.innerHTML = ""`, `el.innerHTML = sanitize(userInput)`, "el.innerHTML = `<b>${count}</b>`"},
			file: "case.js",
		},
		{
			rule: "nosql-injection-request",
			tp:   []string{`db.users.find(req.body)`, `User.findOne({ $where: "this.n == 1" })`, `col.find({ user: req.query.user })`},
			fp:   []string{`db.users.find({ _id: ObjectId(id) })`, `User.findOne({ email: safeEmail })`},
		},
		{
			rule: "ldap-injection",
			tp: []string{
				`search(base, "(uid=" + user + ")")`,
				`conn.search(base, f"(uid={request.args['user']})")`,
				"ldap.search(base, `(&(objectClass=person)(uid=${req.query.user}))`)",
			},
			fp: []string{
				`ldap.search(base, "(uid=service-account)")`,
				`conn.search(base, f"(uid={escape_filter_chars(user)})")`,
				`ctx.search(base, "(uid={0})", new Object[]{user}, controls)`,
				`search(index, "uid=" + req.query.user)`,
				`logger.info(f"(uid={request.args['user']})")`,
				`// ldap.search(base, "(uid=" + req.query.user + ")")`,
			},
		},
		{
			rule: "open-redirect-user-url",
			tp:   []string{`res.redirect(req.query.next)`, `response.sendRedirect(request.getParameter("url"))`, `http.Redirect(w, r, r.URL.Query().Get("next"), 302)`},
			fp:   []string{`res.redirect("/login")`, `res.redirect(302, "/dashboard")`, "res.redirect(`${req.protocol}://${req.hostname}/dashboard`)"},
		},
		{
			rule: "insecure-randomness-security-context",
			tp:   []string{`const token = Math.random().toString(36)`, `otp = random.randint(1000, 9999)`, `$salt = mt_rand();`},
			fp:   []string{`const offset = Math.random() * width`, `jitter = random.random() * 0.5`},
		},
		{
			rule: "weak-rsa-key-size",
			tp:   []string{`rsa.GenerateKey(rand.Reader, 1024)`, `new RSAKeyGenParameterSpec(512, RSAKeyGenParameterSpec.F4)`},
			fp:   []string{`rsa.GenerateKey(rand.Reader, 2048)`, `new RSAKeyGenParameterSpec(2048, F4)`, `bufferPool.initialize(1024)`},
		},
		{
			rule: "world-writable-permissions",
			tp:   []string{`os.Chmod(path, 0777)`, `os.WriteFile(p, data, 0o777)`, `os.chmod(path, 0777)`},
			fp:   []string{`os.Chmod(path, 0644)`, `os.WriteFile(p, data, 0600)`, `os.WriteFile(p, data, 0644) // was 0777`},
		},
		{
			rule: "unsafe-c-string-function",
			file: "case.c",
			tp:   []string{`gets(buf);`, `strcpy(dest, src);`, `strcat(path, suffix);`},
			fp:   []string{`strncpy(dest, src, sizeof(dest));`, `snprintf(buf, sizeof(buf), "%s", s);`, `// strcpy is unsafe`},
		},
		{
			// The same C names in a non-C file (e.g. Ruby gets, PHP vsprintf) must NOT be flagged (ext gate).
			rule: "unsafe-c-string-function",
			file: "case.rb",
			fp:   []string{`line = gets(chomp: true)`, `out = vsprintf(fmt, args)`},
		},
		{
			rule: "xpath-injection",
			tp: []string{
				`nodes := xpath.evaluate("//user[name='" + name + "']")`,
				`doc.selectNodes("//account[@id=" + id + "]")`,
				`hits = tree.xpath(f"//user[@name='{name}']")`,
			},
			fp: []string{
				`nodes := xpath.evaluate("//user[name='admin']")`,
				`expr := xpath.compile(userQueryConst)`,
				`if doc.selectNodes("//user") { render() }`,
				`result = evaluate("total // count + 1")`,  // // inside a constant string, no string-concat
				`page.evaluate(expr) // TODO: fix + later`, // first arg is not a string literal
				`out := preEvaluate("//x[@id=" + id)`,      // preEvaluate is not the evaluate sink
			},
		},
		{
			rule: "redos-vulnerable-regex",
			tp: []string{
				`re := regexp.MustCompile("(a+)+$")`,
				`pat = re.compile(r"(.*)*")`,
				`const rx = new RegExp("(\\d+)*")`,
			},
			fp: []string{
				`re := regexp.MustCompile("(abc)+")`,
				`total := (base + tax) * qty`,
				`pat = re.compile("^[a-z]+$")`,
			},
		},
		{
			rule: "insecure-temp-file",
			tp: []string{
				`f, _ := os.Create("/tmp/app.log")`,
				`path := "/tmp/session_" + id`,
				`char *p = tmpnam(buf);`,
			},
			fp: []string{
				`d, _ := os.MkdirTemp("", "synapse")`,
				`f, _ := os.CreateTemp(dir, "prefix-")`,
				`tf = tempfile.NamedTemporaryFile()`,
			},
		},
	}

	for _, c := range corpus {
		fname := c.file
		if fname == "" {
			fname = "case.go"
		}
		for _, tp := range c.tp {
			root := t.TempDir()
			writeFile(t, root, fname, tp+"\n")
			if len(findingsByRule(t, root)[c.rule]) == 0 {
				t.Errorf("%s: true-positive %q was NOT flagged", c.rule, tp)
			}
		}
		for _, fp := range c.fp {
			root := t.TempDir()
			writeFile(t, root, fname, fp+"\n")
			if n := len(findingsByRule(t, root)[c.rule]); n > 0 {
				t.Errorf("%s: false-positive %q was wrongly flagged (%d hits)", c.rule, fp, n)
			}
		}
	}
}

// TestLanguageGatedRulesRespectExtensions locks the fix for the language-scoping bug: a rule whose
// idiom belongs to one ecosystem (Python SQLAlchemy, Prisma, React/DOM, node-serialize) must fire on
// its own file type and stay silent on a foreign one, so it can never mislabel e.g. a .java file.
func TestKotlinSpecializedRulesOwnGenericMatches(t *testing.T) {
	a := New()
	for _, tc := range []struct {
		line string
		want string
	}{
		{`val digest = MessageDigest.getInstance("MD5")`, "kotlin-weak-hash"},
		{`statement.execute("SELECT * FROM users WHERE id=" + id)`, "kotlin-sql-concat"},
	} {
		hits, _, err := a.scanLines(context.Background(), "Main.kt", ".kt", []string{tc.line}, projectContext{}, map[string]bool{}, maxFindings)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, hit := range hits {
			seen[hit.RuleID] = true
		}
		if !seen[tc.want] {
			t.Fatalf("%q missing specialized rule %q: %+v", tc.line, tc.want, hits)
		}
		for _, generic := range []string{"weak-hash-md5", "weak-hash-sha1", "generic-sql-dynamic-execute"} {
			if seen[generic] {
				t.Fatalf("%q emitted duplicate generic rule %q: %+v", tc.line, generic, hits)
			}
		}
	}
}

func TestLanguageGatedRulesRespectExtensions(t *testing.T) {
	cases := []struct {
		rule    string
		snippet string
		firesIn string // extension where the rule should fire
		quietIn string // foreign extension where the rule must stay silent
	}{
		{"sqlalchemy-raw-sql-dynamic", `db.session.execute(f"SELECT * FROM users WHERE n = '{q}'")`, "svc.py", "Svc.java"},
		{"sqlalchemy-raw-sql-dynamic", `db.session.execute("SELECT * FROM users WHERE id={}".format(userID))`, "svc.py", "Svc.java"},
		{"prisma-raw-sql-unsafe", `await prisma.$queryRawUnsafe(sql)`, "db.ts", "db.go"},
		{"react-dangerous-html", `<div dangerouslySetInnerHTML={{ __html: note }} />`, "View.tsx", "view.py"},
		{"unsafe-deserialization-node-serialize", `const o = unserialize(req.body.data)`, "d.js", "d.go"},
		// exercises the contextual (multi-line block) path in findingFromRule, not just scanLines
		{"possible-idor-prisma-id-only", `await prisma.pet.update({ where: { id: petId }, data: body })`, "svc.ts", "svc.go"},
		// .mts/.cts (TS ESM/CJS) and single-file components must still be scanned by the JS/TS rules
		{"prisma-raw-sql-unsafe", `await prisma.$queryRawUnsafe(sql)`, "handlers.mts", "handlers.go"},
		{"dom-xss-inner-html", `el.innerHTML = location.hash`, "App.vue", "app.py"},
	}
	for _, c := range cases {
		fires := t.TempDir()
		writeFile(t, fires, c.firesIn, c.snippet+"\n")
		if len(findingsByRule(t, fires)[c.rule]) == 0 {
			t.Errorf("%s: expected a finding in %s", c.rule, c.firesIn)
		}
		quiet := t.TempDir()
		writeFile(t, quiet, c.quietIn, c.snippet+"\n")
		if n := len(findingsByRule(t, quiet)[c.rule]); n > 0 {
			t.Errorf("%s: must not fire in foreign file %s (%d hits)", c.rule, c.quietIn, n)
		}
	}
}

// findingsByRule runs the analyzer over root and groups the hits by rule id.
func findingsByRule(t *testing.T, root string) map[string][]ports.SASTRawFinding {
	t.Helper()
	hits, err := New().AnalyzeSource(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	byRule := map[string][]ports.SASTRawFinding{}
	for _, f := range hits {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	return byRule
}

func TestFindingLimitCountsUniqueIdentities(t *testing.T) {
	a := New()
	lines := make([]string, maxFindings*2)
	for i := range lines {
		lines[i] = `import "crypto/md5"`
	}
	hits, status, err := a.scanLines(context.Background(), "main.go", ".go", lines, projectContext{}, map[string]bool{}, maxFindings)
	if err != nil || !status.findingsTruncated || len(hits) != maxFindings {
		t.Fatalf("scanLines: hits=%d status=%+v err=%v", len(hits), status, err)
	}
}

func TestFindingIdentityDeduplicatesLineAndMultilinePasses(t *testing.T) {
	a := New()
	hits, status, err := a.scanLines(context.Background(), "main.php", ".php", []string{`eval($_GET['code']);`}, projectContext{}, map[string]bool{}, maxFindings)
	if err != nil || status.findingsTruncated {
		t.Fatalf("scanLines: status=%+v err=%v", status, err)
	}
	var evals int
	for _, hit := range hits {
		if hit.RuleID == "php:eval-usage" {
			evals++
		}
	}
	if evals != 1 {
		t.Fatalf("line/multiline passes emitted %d eval findings: %+v", evals, hits)
	}
}

func TestFindingIdentityKeepsDistinctLines(t *testing.T) {
	a := New()
	hits, _, err := a.scanLines(context.Background(), "main.php", ".php", []string{"eval($_GET['a']);", "eval($_GET['b']);"}, projectContext{}, map[string]bool{}, maxFindings)
	if err != nil {
		t.Fatal(err)
	}
	var evals []ports.SASTRawFinding
	for _, hit := range hits {
		if hit.RuleID == "php:eval-usage" {
			evals = append(evals, hit)
		}
	}
	if len(evals) != 2 || evals[0].Line != 1 || evals[1].Line != 2 {
		t.Fatalf("eval findings = %+v, want lines 1 and 2", evals)
	}
}

func TestPHPContextSuperglobalsAreCaseSensitive(t *testing.T) {
	for _, tc := range []struct {
		name, superglobal, wantSource string
	}{
		{"lowercase", "$_post", "unknown"},
		{"canonical", "$_POST", "HTTP form body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, "user.php", "<?php\nnew UserData("+tc.superglobal+");\n")
			hits := findingsByRule(t, root)["mass-assignment-request-body"]
			if len(hits) != 1 || hits[0].Source != tc.wantSource {
				t.Fatalf("%s contextual findings = %+v, want source %q", tc.superglobal, hits, tc.wantSource)
			}
		})
	}
}

func TestAnalyzerNormalizesNestedFindingPaths(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/main.php", "<?php\neval($input);\n")
	hits := findingsByRule(t, root)["php:eval-usage"]
	if len(hits) != 1 || hits[0].File != "src/main.php" || hits[0].Line != 2 {
		t.Fatalf("nested PHP findings = %+v, want src/main.php:2", hits)
	}
}

func TestPHPContextIgnoresTemplateLookalike(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "view.phtml", `<div data-example="new User(req.body)"></div>
<?php new User(req.body); ?>`)
	byRule := findingsByRule(t, root)
	if hits := byRule["mass-assignment-request-body"]; len(hits) != 1 || hits[0].Line != 2 {
		t.Fatalf("contextual findings = %+v, want PHP line 2 only", hits)
	}
}

func TestAnalyzerRespectsAggregateLimits(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.go", "import \"crypto/md5\"\n")
	writeFile(t, root, "b.go", "import \"crypto/sha1\"\n")

	report, err := New().analyzeSource(context.Background(), root, 1, maxWalkEntries, minSourceBudget)
	if err != nil || len(report.Findings) != 1 || !report.Truncated {
		t.Fatalf("file-limited scan = %+v, err=%v", report, err)
	}
	report, err = New().analyzeSource(context.Background(), root, maxSourceFiles, maxWalkEntries, 24)
	if err != nil || len(report.Findings) != 1 || !report.Truncated {
		t.Fatalf("byte-limited scan = %+v, err=%v", report, err)
	}
}

func TestAnalyzerHonorsContextCancel(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.go", "import \"crypto/md5\"\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().AnalyzeSource(ctx, root); err == nil {
		t.Error("want context error on a cancelled scan")
	}
}

func TestAnalyzerEmptyRoot(t *testing.T) {
	got, err := New().AnalyzeSource(context.Background(), "")
	if err != nil || len(got) != 0 {
		t.Errorf("empty root: want no findings; got %+v, %v", got, err)
	}
}

func TestAnalyzerEnrichesAppSecProofContext(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/users.js", `
router.post("/doctors/search", async (req, res) => {
  const search = req.query.search
  const rows = await prisma.$queryRawUnsafe(`+"`SELECT * FROM doctors WHERE name LIKE '%${search}%'`"+`)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one prisma raw sql hit, got %+v", hits)
	}
	h := hits[0]
	if h.Route != "POST /doctors/search" {
		t.Fatalf("route context not captured: %+v", h)
	}
	if h.AuthScope != "unauthenticated-or-public" {
		t.Fatalf("auth scope not calibrated: %+v", h)
	}
	if h.Exposure != "public-or-unauthenticated application route" || !strings.Contains(h.AuthEvidence, "no auth middleware cue") {
		t.Fatalf("public exposure/auth evidence not calibrated: %+v", h)
	}
	if !strings.Contains(h.DataFlow, "HTTP query parameter -> SQL execution sink") {
		t.Fatalf("dataflow summary missing source/sink: %q", h.DataFlow)
	}
	if h.OWASP2025 != "A05:2025 Injection" || h.EntryPoint != "POST /doctors/search" || h.Source != "HTTP query parameter" || h.Sink != "SQL execution sink" {
		t.Fatalf("static-analysis-grade proof tuple not enriched: %+v", h)
	}
	if !strings.Contains(h.SourceEvidence, "HTTP query parameter cue") || !strings.Contains(h.SinkEvidence, "line 4") || !strings.Contains(h.ControlEvidence, "route POST /doctors/search") {
		t.Fatalf("bounded evidence labels not captured: %+v", h)
	}
	if h.TrustBoundary == "" || h.Impact == "" || !strings.Contains(h.ValidationRubric, "source=present") || !strings.Contains(h.ValidationRubric, "control=present") || !strings.Contains(h.ValidationRubric, "sink=present") {
		t.Fatalf("validation closure tuple not captured: %+v", h)
	}
	if h.DataFlowConfidence != "propagated" || !strings.Contains(h.DataFlowEvidence, "search assigned from request/source") || !strings.Contains(h.ValidationRubric, "dataflow=propagated") {
		t.Fatalf("taint-lite propagated proof not captured: %+v", h)
	}
	if h.ValidationMethod != "static-code-understanding" || h.ValidationDisposition != "needs-runtime-proof" {
		t.Fatalf("validation receipt not calibrated: %+v", h)
	}
	if h.Preconditions == "" || h.CounterEvidence != "none observed in bounded local context" || h.SeverityRationale == "" {
		t.Fatalf("proof gaps/counterevidence/severity rationale not captured: %+v", h)
	}
	if h.Exploitability == "" || h.AttackPath == "" || h.Confidence != "high" {
		t.Fatalf("exploitability/attack path/confidence not enriched: %+v", h)
	}
}

func TestAnalyzerCapturesCounterEvidence(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/pets.js", `
router.get("/pets/:id", requireAuth, async (req, res) => {
  const ownerId = req.user.id
  const pet = await prisma.pet.update({ where: { id: req.params.id }, data: req.body })
  res.json(pet)
})
`)
	hits := findingsByRule(t, root)["possible-idor-prisma-id-only"]
	if len(hits) != 1 {
		t.Fatalf("want one IDOR candidate, got %+v", hits)
	}
	h := hits[0]
	if h.AuthScope != "authenticated" || !strings.Contains(h.AuthEvidence, "route-level authenticated middleware cue") || h.RouteMiddleware == "" {
		t.Fatalf("route-level auth middleware evidence missing: %+v", h)
	}
	if h.ValidationDisposition != "needs-review-counterevidence" {
		t.Fatalf("counterevidence should force review disposition: %+v", h)
	}
	if !strings.Contains(h.CounterEvidence, "owner/tenant predicate") {
		t.Fatalf("owner/tenant counterevidence missing: %+v", h)
	}
	if h.Confidence == "high" {
		t.Fatalf("counterevidence should prevent high confidence without verifier proof: %+v", h)
	}
}

func TestAnalyzerCapturesInheritedMiddleware(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/admin.js", `
router.use(requireAuth)
router.post("/admin/search", async (req, res) => {
  const q = req.query.q
  const rows = await prisma.$queryRawUnsafe(`+"`SELECT * FROM users WHERE name = '${q}'`"+`)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.Route != "POST /admin/search" {
		t.Fatalf("route not captured: %+v", h)
	}
	if h.AuthScope != "authenticated" {
		t.Fatalf("inherited auth scope not captured: %+v", h)
	}
	if !strings.Contains(h.AuthEvidence, "inherited authenticated middleware cue") || h.RouteMiddleware == "" {
		t.Fatalf("inherited middleware evidence missing: %+v", h)
	}
	if h.Exposure != "authenticated application route" {
		t.Fatalf("authenticated exposure not calibrated: %+v", h)
	}
}

func TestAnalyzerPropagatesMultiStepTaint(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
router.post("/search", async (req, res) => {
  const q = req.query.q
  const like = "%" + q + "%"
  const where = "name LIKE '" + like + "'"
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE " + where)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "propagated" {
		t.Fatalf("want propagated taint confidence, got %+v", h)
	}
	if !strings.Contains(h.DataFlowEvidence, "q<-source") || !strings.Contains(h.DataFlowEvidence, "where<-") {
		t.Fatalf("multi-step taint path not captured: %q", h.DataFlowEvidence)
	}
	if h.ValidationDisposition != "needs-runtime-proof" {
		t.Fatalf("propagated source-to-sink should survive static validation but require runtime proof before exploitability is claimed: %+v", h)
	}
}

func TestAnalyzerFlagsSanitizedFlowForReview(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
router.post("/search", async (req, res) => {
  const q = req.query.q
  const safe = sanitize(q)
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE name = '" + safe + "'")
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "sanitized" {
		t.Fatalf("want sanitized taint confidence, got %+v", h)
	}
	if h.ValidationDisposition != "needs-review-counterevidence" {
		t.Fatalf("sanitized path should require counterevidence review: %+v", h)
	}
	if !strings.Contains(h.Exploitability, "sanitizer/validator") || !strings.Contains(h.SeverityRationale, "sanitizer/validator") {
		t.Fatalf("sanitized proof should calibrate exploitability/severity: %+v", h)
	}
}

func TestAnalyzerCapturesHelperFunctionTaint(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
function buildWhere(term) {
  return "name LIKE '%" + term + "%'"
}

router.post("/search", async (req, res) => {
  const q = req.query.q
  const where = buildWhere(q)
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE " + where)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "propagated" {
		t.Fatalf("want helper-propagated taint confidence, got %+v", h)
	}
	if !strings.Contains(h.DataFlowEvidence, "helper:buildWhere") {
		t.Fatalf("helper summary missing from taint path: %q", h.DataFlowEvidence)
	}
}

func TestAnalyzerCapturesSinkWrapperTaint(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
async function runQuery(sql) {
  return prisma.$queryRawUnsafe(sql)
}

router.post("/search", async (req, res) => {
  const q = req.query.q
  const sql = "SELECT * FROM users WHERE name = '" + q + "'"
  const rows = await runQuery(sql)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "interprocedural" {
		t.Fatalf("want interprocedural wrapper confidence, got %+v", h)
	}
	if !strings.Contains(h.DataFlowEvidence, "sink wrapper runQuery") {
		t.Fatalf("sink wrapper evidence missing: %q", h.DataFlowEvidence)
	}
}

func TestAnalyzerCapturesCrossFileHelperTaint(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "lib/search.js", `
export function buildWhere(term) {
  return "name LIKE '%" + term + "%'"
}
`)
	writeFile(t, root, "routes/search.js", `
import { buildWhere } from "../lib/search"

router.post("/search", async (req, res) => {
  const q = req.query.q
  const where = buildWhere(q)
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE " + where)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "interprocedural" && h.DataFlowConfidence != "propagated" {
		t.Fatalf("want cross-file helper propagation, got %+v", h)
	}
	if !strings.Contains(h.DataFlowEvidence, "helper:buildWhere") || !strings.Contains(h.DataFlowEvidence, "lib") {
		t.Fatalf("cross-file helper summary missing from evidence: %q", h.DataFlowEvidence)
	}
}

func TestAnalyzerCapturesCrossFileSinkWrapperTaint(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "lib/db.js", `
export async function runQuery(sql) {
  return prisma.$queryRawUnsafe(sql)
}
`)
	writeFile(t, root, "routes/search.js", `
import { runQuery } from "../lib/db"

router.post("/search", async (req, res) => {
  const q = req.query.q
  const sql = "SELECT * FROM users WHERE name = '" + q + "'"
  const rows = await runQuery(sql)
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "cross-file" {
		t.Fatalf("want cross-file wrapper confidence, got %+v", h)
	}
	if h.Source != "HTTP request input via caller" || !strings.Contains(h.SourceEvidence, "cross-file") {
		t.Fatalf("cross-file source evidence not promoted into envelope: %+v", h)
	}
	if !strings.Contains(h.DataFlowEvidence, "cross-file") || !strings.Contains(h.DataFlowEvidence, "routes") || !strings.Contains(h.DataFlowEvidence, "lib") {
		t.Fatalf("cross-file wrapper evidence missing: %q", h.DataFlowEvidence)
	}
}

func TestAnalyzerCapturesNestControllerDecoratorSource(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "users.controller.ts", `
@Controller("users")
export class UsersController {
  @Get("search")
  async search(@Query("q") q: string) {
    return prisma.$queryRawUnsafe(`+"`SELECT * FROM users WHERE name LIKE '%${q}%'`"+`)
  }
}
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.Route != "GET /users/search" {
		t.Fatalf("Nest controller route not captured: %+v", h)
	}
	if h.Source != "framework query parameter" {
		t.Fatalf("decorated framework source not captured: %+v", h)
	}
	if h.DataFlowConfidence != "propagated" || !strings.Contains(h.DataFlowEvidence, "q<-decorated-source") {
		t.Fatalf("decorated parameter taint not propagated: %+v", h)
	}
}

func TestAnalyzerCapturesGraphQLResolverSource(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "users.resolver.ts", `
@Resolver()
export class UsersResolver {
  @Query("users")
  async users(@Args("name") name: string) {
    return prisma.$queryRawUnsafe(`+"`SELECT * FROM users WHERE name = '${name}'`"+`)
  }
}
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.Route != "GRAPHQL QUERY users" {
		t.Fatalf("GraphQL route not captured: %+v", h)
	}
	if h.Source != "GraphQL argument" {
		t.Fatalf("GraphQL source not captured: %+v", h)
	}
	if h.DataFlowConfidence != "propagated" || !strings.Contains(h.DataFlowEvidence, "name<-decorated-source") {
		t.Fatalf("GraphQL argument taint not propagated: %+v", h)
	}
}

func TestAnalyzerDefersContextOnlyDataflow(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "routes/search.js", `
router.post("/search", async (req, res) => {
  const search = req.query.search
  const rows = await prisma.$queryRawUnsafe("SELECT * FROM doctors")
  res.json(rows)
})
`)
	hits := findingsByRule(t, root)["prisma-raw-sql-unsafe"]
	if len(hits) != 1 {
		t.Fatalf("want one raw SQL candidate, got %+v", hits)
	}
	h := hits[0]
	if h.DataFlowConfidence != "context-only" {
		t.Fatalf("want context-only dataflow, got %+v", h)
	}
	if h.ValidationDisposition != "deferred-proof-gap" {
		t.Fatalf("context-only flow must be deferred, got %+v", h)
	}
	if !strings.Contains(h.SeverityRationale, "source-to-sink value flow") {
		t.Fatalf("severity rationale should name value-flow proof gap: %q", h.SeverityRationale)
	}
}

// TestAnalyzeSourceReportSurfacesTruncation pins the completeness flag: a tree that overruns the
// finding budget reports Truncated, a small clean tree does not.
func TestAnalyzeSourceReportSurfacesTruncation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines int
		want  bool
	}{
		{name: "within budget", lines: 3, want: false},
		{name: "over budget", lines: maxFindings * 3, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			var b strings.Builder
			b.WriteString("package x\n")
			for i := 0; i < tc.lines; i++ {
				b.WriteString("var _ = md5.New()\n")
			}
			writeFile(t, root, "hash.go", b.String())

			report, err := New().AnalyzeSourceReport(context.Background(), root)
			if err != nil {
				t.Fatalf("analyze: %v", err)
			}
			if report.Truncated != tc.want {
				t.Errorf("Truncated = %v, want %v (findings=%d)", report.Truncated, tc.want, len(report.Findings))
			}
			if len(report.Findings) == 0 {
				t.Error("want at least one finding")
			}
		})
	}
}

// TestPerFileFindingCapKeepsOtherFiles proves the per-file cap is applied before the tree-wide one:
// a single file matching far past the whole-tree budget must not starve the next file.
func TestPerFileFindingCapKeepsOtherFiles(t *testing.T) {
	root := t.TempDir()
	var noisy strings.Builder
	noisy.WriteString("package x\n")
	for i := 0; i < maxFindings+100; i++ { // 600 hits: more than the whole-tree budget on its own
		noisy.WriteString("var _ = md5.New()\n")
	}
	writeFile(t, root, "a_noisy.go", noisy.String())
	var quiet strings.Builder
	quiet.WriteString("package y\n")
	for i := 0; i < 10; i++ {
		quiet.WriteString("var _ = sha1.New()\n")
	}
	writeFile(t, root, "b_quiet.go", quiet.String())

	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	byFile := map[string]int{}
	sha1Hits := 0
	for _, f := range report.Findings {
		byFile[filepath.ToSlash(f.File)]++
		if f.RuleID == "weak-hash-sha1" {
			sha1Hits++
		}
	}
	if byFile["a_noisy.go"] != maxFindingsPerFile {
		t.Errorf("noisy file findings = %d, want the per-file cap %d", byFile["a_noisy.go"], maxFindingsPerFile)
	}
	if sha1Hits != 10 {
		t.Errorf("second file weak-hash-sha1 hits = %d, want 10 (the noisy file must not eat the budget)", sha1Hits)
	}
	if !report.Truncated {
		t.Error("a capped file must report Truncated")
	}
}

// TestSkipsVendoredMinifiedAndGeneratedFiles covers the walk-level skips: compound minified
// extensions, bundled content, generated banners, third-party trees, and web assets under the
// mixed-content asset directories.
//
// The asset-directory cases carry the important distinction. A .js under static/, assets/ or
// public/ is skipped only when something about the FILE says third-party: a distributed-library
// banner, a vendor or build directory in its path, or a line long enough to be build output. A
// hand-written script in the same tree is first-party code and must be scanned, which is where a
// Flask or Django application keeps its own JavaScript.
func TestSkipsVendoredMinifiedAndGeneratedFiles(t *testing.T) {
	longLine := strings.Repeat("a", 900) + ";"
	oneHugeLine := strings.Repeat("var x=1;", 8000) // > 50 KiB on a single line

	for _, tc := range []struct {
		name    string
		rel     string
		content string
		want    bool // want the file scanned
	}{
		{name: "min.js suffix", rel: "web/jquery.min.js", content: "var h = CryptoJS.MD5(x);\n", want: false},
		{name: "bundle.js suffix", rel: "web/app.bundle.js", content: "var h = CryptoJS.MD5(x);\n", want: false},
		{name: "single huge line", rel: "web/app.js", content: "var h = CryptoJS.MD5(x);\n" + oneHugeLine + "\n", want: false},
		{name: "high average line length", rel: "web/packed.js", content: "var h = CryptoJS.MD5(x);\n" + strings.Repeat(longLine+"\n", 12), want: false},
		{name: "short file with one long constant is not minified", rel: "web/config.js", content: "var h = CryptoJS.MD5(x);\n" + longLine + "\n", want: true},
		{name: "generated banner", rel: "zz_generated.go", content: "// Code generated by mockgen. DO NOT EDIT.\n\nimport \"crypto/md5\"\n", want: false},
		{name: "third_party tree", rel: "third_party/lib/x.go", content: "import \"crypto/md5\"\n", want: false},
		{name: "bower_components tree", rel: "bower_components/x/x.js", content: "var h = CryptoJS.MD5(x);\n", want: false},
		{name: "library banner under assets", rel: "app/assets/javascripts/jquery.plugin.js", content: "/*\n Fancy Plugin v2.1.0 | http://example.invalid | MIT Licensed\n*/\nvar h = CryptoJS.MD5(x);\n", want: false},
		{name: "copyright banner under assets", rel: "app/assets/javascripts/widget.js", content: "/*\n Widget v1.4.0\n Copyright 2013 Someone Else\n Released under the MIT license\n*/\nvar h = CryptoJS.MD5(x);\n", want: false},
		// A bare corporate header is the commonest header on FIRST-PARTY source. It names an owner
		// and nothing else, so it must not read as a distributed library.
		{name: "corporate copyright header is first-party", rel: "static/js/app.js", content: "/*\n * Copyright 2026 Acme Inc. All rights reserved.\n */\nvar h = CryptoJS.MD5(x);\n", want: true},
		{name: "corporate licence header is first-party", rel: "static/js/app.js", content: "/*\n * Copyright 2026 Acme Inc.\n * Licensed under the Apache License, Version 2.0\n */\nvar h = CryptoJS.MD5(x);\n", want: true},
		{name: "vendor directory under assets", rel: "app/assets/javascripts/vendor/thing.js", content: "var h = CryptoJS.MD5(x);\n", want: false},
		{name: "build output line under assets", rel: "public/js/loader.js", content: "var h = CryptoJS.MD5(x);\n" + strings.Repeat("z", 5000) + "\n", want: false},
		{name: "css under public with a banner", rel: "public/theme.css", content: "/* Theme v1.2.0 | MIT Licensed | example.invalid */\n/* CryptoJS.MD5 */\nbody { color: red }\n", want: false},
		{name: "first-party js under static is scanned", rel: "static/js/app.js", content: "var h = CryptoJS.MD5(x);\n", want: true},
		{name: "first-party js under assets is scanned", rel: "app/assets/javascripts/application.js", content: "var h = CryptoJS.MD5(x);\n", want: true},
		{name: "python under static", rel: "static/gen.py", content: "import hashlib\nh = hashlib.md5(x)\n", want: true},
		{name: "ruby under assets", rel: "app/assets/helper.rb", content: "h = Digest::MD5.new\nrequire 'hashlib.md5('\n", want: true},
		{name: "plain first-party js", rel: "src/app.js", content: "var h = CryptoJS.MD5(x);\n", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, root, tc.rel, tc.content)
			report, err := New().AnalyzeSourceReport(context.Background(), root)
			if err != nil {
				t.Fatalf("analyze: %v", err)
			}
			got := len(report.Findings) > 0
			if got != tc.want {
				t.Errorf("scanned = %v, want %v (findings=%+v)", got, tc.want, report.Findings)
			}
		})
	}
}

// TestReportSeparatesExclusionsFromTruncation pins the two halves of the completeness contract.
//
// A file excluded as vendored, minified or generated is a scope decision, so it is counted in
// SkippedFiles and does not set Truncated: folding it in would make Truncated true for every real
// repository, which tells a caller nothing. A cap that stops the scan short does set Truncated. The
// failure this guards against is the one that matters most in a scanner: dropping a file and still
// returning a report that looks complete, so a clean tree and an unscanned one read the same.
func TestReportSeparatesExclusionsFromTruncation(t *testing.T) {
	t.Run("an excluded file is counted, not called truncation", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "src/app.js", "var h = CryptoJS.MD5(x);\n")
		writeFile(t, root, "web/jquery.min.js", "var h = CryptoJS.MD5(x);\n")
		writeFile(t, root, "zz_generated.go", "// Code generated by mockgen. DO NOT EDIT.\n\nimport \"crypto/md5\"\n")

		report, err := New().AnalyzeSourceReport(context.Background(), root)
		if err != nil {
			t.Fatalf("analyze: %v", err)
		}
		// Both exclusions count: the .min.js dropped on its name and the generated file dropped on
		// its banner. A file dropped on its name is exactly as invisible to the reader as one
		// dropped on its content.
		if report.SkippedFiles != 2 {
			t.Errorf("SkippedFiles = %d, want 2 (the .min.js and the generated file)", report.SkippedFiles)
		}
		if report.SkippedFiles == 0 {
			t.Error("SkippedFiles = 0; an excluded file must be reported, else a dropped file is silent")
		}
		if report.Truncated {
			t.Error("Truncated = true for a scan that only excluded vendored and generated files")
		}
		if len(report.Findings) == 0 {
			t.Error("the first-party file must still be scanned")
		}
	})

	t.Run("a complete scan at exactly the budget is not truncated", func(t *testing.T) {
		// One line can match several rules, so measure the yield of a single line first and size
		// the corpus from it. Landing exactly on maxFindings with the last file fully read is the
		// case under test: nothing was dropped, so nothing may claim otherwise.
		probe := t.TempDir()
		writeFile(t, probe, "probe.go", "package x\nvar _ = md5.New()\n")
		probeReport, err := New().AnalyzeSourceReport(context.Background(), probe)
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		perLine := len(probeReport.Findings)
		if perLine == 0 || maxFindings%perLine != 0 {
			t.Skipf("one line yields %d findings, which does not divide the %d budget evenly", perLine, maxFindings)
		}
		linesPerFile := maxFindingsPerFile / perLine
		files := maxFindings / (linesPerFile * perLine)

		root := t.TempDir()
		for f := 0; f < files; f++ {
			var b strings.Builder
			b.WriteString("package x\n")
			for i := 0; i < linesPerFile; i++ {
				fmt.Fprintf(&b, "var _%d_%d = md5.New()\n", f, i)
			}
			writeFile(t, root, fmt.Sprintf("pkg%02d/hash.go", f), b.String())
		}
		report, err := New().AnalyzeSourceReport(context.Background(), root)
		if err != nil {
			t.Fatalf("analyze: %v", err)
		}
		if len(report.Findings) != maxFindings {
			t.Fatalf("findings = %d, want exactly %d so the boundary is the case under test", len(report.Findings), maxFindings)
		}
		if report.Truncated {
			t.Error("Truncated = true for a scan that ended exactly on the budget with every file read")
		}
	})
}

// A file the walk reaches but cannot retain, because the source budget is already full, is a different thing
// from one it deliberately skipped as vendored: no rule runs over it, so a clean-looking report is wrong. The
// count is what makes the truncation actionable. On a 2.1 GB monorepo holding 163 MiB of source against the
// 64 MiB budget, most of the tree is in this state and the report used to say only "lower bound".
func TestAnalyzeSourceCountsFilesTheBudgetCouldNotHold(t *testing.T) {
	root := t.TempDir()
	// Each file is comfortably larger than the tiny budget below, so only the first can be retained.
	body := "import hashlib\n" + strings.Repeat("x = 1  # padding\n", 200) + "h = hashlib.md5(data)\n"
	for _, name := range []string{"a.py", "b.py", "c.py", "d.py"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	report, err := New().analyzeSource(context.Background(), root, 100, maxWalkEntries, int64(len(body))+16)
	if err != nil {
		t.Fatalf("analyzeSource: %v", err)
	}
	if report.UnscannedFiles != 3 {
		t.Errorf("UnscannedFiles = %d, want the 3 files the budget could not hold", report.UnscannedFiles)
	}
	if !report.Truncated {
		t.Error("a report that left files unscanned must be marked truncated")
	}
	if report.SourceBudget == 0 {
		t.Error("the budget the count was measured against must be reported")
	}
	// The one file that WAS retained must still have been analysed, or the test proves nothing.
	if len(report.Findings) == 0 {
		t.Error("the retained file must still produce findings")
	}
}

// A tree that fits the budget reports nothing unscanned, so the warning never appears on an ordinary project.
func TestAnalyzeSourceReportsNothingUnscannedWhenItFits(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("import hashlib\nh = hashlib.md5(data)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	report, err := New().analyzeSource(context.Background(), root, 100, maxWalkEntries, 1<<20)
	if err != nil {
		t.Fatalf("analyzeSource: %v", err)
	}
	if report.UnscannedFiles != 0 {
		t.Errorf("UnscannedFiles = %d, want 0 for a tree that fits", report.UnscannedFiles)
	}
}

// The retained-source budget is configurable, because the default bounds memory on an untrusted tree but does
// bind on a monorepo, where the unretained part is scanned by no rule at all.
func TestWithSourceBudgetRaisesCoverage(t *testing.T) {
	root := t.TempDir()
	body := "import hashlib\n" + strings.Repeat("x = 1  # padding\n", 200) + "h = hashlib.md5(data)\n"
	for _, name := range []string{"a.py", "b.py", "c.py", "d.py"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tight := New().WithSourceBudget(int64(len(body)) + 16)
	tightReport, err := tight.AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if tightReport.UnscannedFiles == 0 {
		t.Fatal("a tight budget must leave files unscanned, or the test proves nothing")
	}

	roomy := New().WithSourceBudget(int64(len(body)) * 8)
	roomyReport, err := roomy.AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if roomyReport.UnscannedFiles != 0 {
		t.Errorf("a budget that fits the tree must leave nothing unscanned, got %d", roomyReport.UnscannedFiles)
	}
	if len(roomyReport.Findings) <= len(tightReport.Findings) {
		t.Errorf("raising the budget must find more: %d then %d", len(tightReport.Findings), len(roomyReport.Findings))
	}
}

// A zero or negative budget keeps the default, because a budget of nothing would silently scan nothing.
func TestWithSourceBudgetIgnoresNonPositive(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("import hashlib\nh = hashlib.md5(d)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, budget := range []int64{0, -1} {
		report, err := New().WithSourceBudget(budget).AnalyzeSourceReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.Findings) == 0 {
			t.Errorf("budget %d must fall back to the default and still scan, got no findings", budget)
		}
		if report.SourceBudget != defaultSourceBudget() {
			t.Errorf("budget %d must report the default, got %d", budget, report.SourceBudget)
		}
	}
}
