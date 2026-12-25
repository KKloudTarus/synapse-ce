package dastactive

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	xhtml "golang.org/x/net/html"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var nonceRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

type activeCheck struct {
	id      string
	applies func(Point) bool
	run     func(*prober, Point, *observed) (*ports.DASTActiveProof, error)
}

// orderedChecks runs the cheapest checks first so a small per-parameter budget still covers
// the most checks.
var orderedChecks = []activeCheck{
	{id: dastcheck.ActiveXSSReflected, applies: func(Point) bool { return true }, run: runXSS},
	{id: dastcheck.ActiveSQLiError, applies: func(Point) bool { return true }, run: runSQLiError},
	{id: dastcheck.ActiveOpenRedirect, applies: redirectLike, run: runOpenRedirect},
	{id: dastcheck.ActivePathTraversal, applies: fileLike, run: runPathTraversal},
	{id: dastcheck.ActiveSSTI, applies: func(Point) bool { return true }, run: runSSTI},
	{id: dastcheck.ActiveSQLiBoolean, applies: func(Point) bool { return true }, run: runSQLiBoolean},
}

// --- reflected XSS ---------------------------------------------------------------------------

// xssPayload closes a quoted attribute and the enclosing tag, then opens an element whose name
// is the marker. The element has no attributes and no script: it cannot execute.
func xssPayload(marker string) string { return `'"><sx` + marker + `>` }

func runXSS(p *prober, point Point, _ *observed) (*ports.DASTActiveProof, error) {
	marker := p.marker()
	o, err := p.fire(point, xssPayload(marker), RolePayload, true)
	if err != nil {
		return nil, err
	}
	if !isHTML(o.resp.Header) || !hasStartTag(o.resp.Body, "sx"+marker) {
		return nil, nil
	}
	excerpt := p.excerpt(o, "<sx"+marker+">")
	if excerpt == "" {
		excerpt = "<sx" + marker + " [REDACTED]>" // the page added text inside the tag
	}
	return p.proof(dastcheck.ActiveXSSReflected, point, marker, "html_element", p.exchange(o, excerpt, "")), nil
}

// hasStartTag reports whether the tokenizer, which tracks comments, raw-text elements such as
// textarea and title, and attribute values, emits tag as an element.
func hasStartTag(body []byte, tag string) bool {
	z := xhtml.NewTokenizer(bytes.NewReader(body))
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			return false
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			name, _ := z.TagName()
			if string(name) == tag {
				return true
			}
		}
	}
}

// --- error-based SQL injection ------------------------------------------------------------------

// dbSignature pairs an engine's error regex with lowercase literals, at least one of which every
// match contains. The literals let a 256 KiB body skip the case-insensitive regex scan.
type dbSignature struct {
	engine   string
	literals []string
	re       *regexp.Regexp
}

var dbSignatures = []dbSignature{
	{"mysql", []string{"sql syntax", "server version", "mysql"}, regexp.MustCompile(`(?i)you have an error in your sql syntax|check the manual that corresponds to your (?:mysql|mariadb) server version|mysql_fetch_|MySqlException`)},
	{"postgresql", []string{"at or near", "pg_query", "pg::", "psqlexception"}, regexp.MustCompile(`(?i)unterminated quoted string at or near|syntax error at or near "|pg_query\(\)|PG::SyntaxError|org\.postgresql\.util\.PSQLException`)},
	{"mssql", []string{"quotation mark", "ole db", "syntax near"}, regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|incorrect syntax near '`)},
	{"oracle", []string{"ora-0", "not properly terminated"}, regexp.MustCompile(`\bORA-0[0-9]{4}\b|(?i)quoted string not properly terminated`)},
	{"sqlite", []string{"sqlite", "unrecognized token"}, regexp.MustCompile(`(?i)sqlite3?\.OperationalError|SQLITE_ERROR|unrecognized token: "|SQLite3::SQLException`)},
	{"generic", []string{"sqlstate["}, regexp.MustCompile(`SQLSTATE\[[0-9A-Z]{5}\]`)},
}

// sqlErrorSuffixes break a quoted string literal. Neither stacks a query nor reads data.
var sqlErrorSuffixes = []string{`'`, `"`}

func dbEngine(body []byte) (string, []int) {
	lower := bytes.ToLower(body)
	for _, sig := range dbSignatures {
		if !mentionsAny(lower, sig.literals) {
			continue
		}
		if loc := sig.re.FindIndex(body); loc != nil {
			return sig.engine, loc
		}
	}
	return "", nil
}

// hasDBSignature reports whether body carries engine's error signature.
func hasDBSignature(engine string, body []byte) bool {
	for _, sig := range dbSignatures {
		if sig.engine == engine {
			return mentionsAny(bytes.ToLower(body), sig.literals) && sig.re.Match(body)
		}
	}
	return false
}

func mentionsAny(lower []byte, literals []string) bool {
	for _, literal := range literals {
		if bytes.Contains(lower, []byte(literal)) {
			return true
		}
	}
	return false
}

func dbSignatureFor(engine string) *regexp.Regexp {
	for _, sig := range dbSignatures {
		if sig.engine == engine {
			return sig.re
		}
	}
	return nil
}

func runSQLiError(p *prober, point Point, baseline *observed) (*ports.DASTActiveProof, error) {
	for _, suffix := range sqlErrorSuffixes {
		o, err := p.fireOriginal(point, suffix, RolePayload, true)
		if err != nil {
			return nil, err
		}
		engine, loc := dbEngine(o.resp.Body)
		if engine == "" || hasDBSignature(engine, baseline.resp.Body) {
			continue
		}
		match := string(o.resp.Body[loc[0]:loc[1]])
		return p.proof(dastcheck.ActiveSQLiError, point, "", "database_error:"+engine,
			p.exchange(baseline, "", ""), p.exchange(o, match, "")), nil
	}
	return nil, nil
}

// --- boolean-differential SQL injection -----------------------------------------------------------

// booleanPair is a true and a false condition with the same shape. Each compares two constants
// and changes no state.
type booleanPair struct{ kind, truthy, falsy string }

var stringPairs = []booleanPair{
	{"string", `' AND '7'='7`, `' AND '7'='8`},
	{"string", `' AND 'x'='x`, `' AND 'x'='y`},
}

var numericPairs = []booleanPair{
	{"numeric", ` AND 7=7`, ` AND 7=8`},
	{"numeric", ` AND 3=3`, ` AND 3=4`},
}

var numericRE = regexp.MustCompile(`^-?[0-9]{1,18}$`)

func runSQLiBoolean(p *prober, point Point, baseline *observed) (*ports.DASTActiveProof, error) {
	original := point.Values.Get(point.Param)
	repeat, err := p.baselineRepeat(point)
	if err != nil {
		return nil, err
	}
	baseNorm := normalizedHash(baseline.resp.Body, original)
	// An unstable baseline cannot support a differential claim.
	if baseline.resp.Status != repeat.resp.Status || baseNorm != normalizedHash(repeat.resp.Body, original) {
		return nil, nil
	}
	families := [][]booleanPair{stringPairs}
	if numericRE.MatchString(original) {
		families = [][]booleanPair{numericPairs, stringPairs}
	}
	for _, pairs := range families {
		exchanges := []ports.DASTActiveExchange{p.exchange(baseline, "", baseNorm), p.exchange(repeat, "", baseNorm)}
		confirmed := true
		for _, pair := range pairs {
			t, err := p.fireOriginal(point, pair.truthy, RoleTrue, true)
			if err != nil {
				return nil, err
			}
			tNorm := normalizedHash(t.resp.Body, original+pair.truthy, original)
			if t.resp.Status != baseline.resp.Status || tNorm != baseNorm {
				confirmed = false
				break
			}
			f, err := p.fireOriginal(point, pair.falsy, RoleFalse, true)
			if err != nil {
				return nil, err
			}
			fNorm := normalizedHash(f.resp.Body, original+pair.falsy, original)
			if f.resp.Status == baseline.resp.Status && fNorm == baseNorm {
				confirmed = false
				break
			}
			exchanges = append(exchanges, p.exchange(t, "", tNorm), p.exchange(f, "", fNorm))
		}
		if confirmed {
			return p.proof(dastcheck.ActiveSQLiBoolean, point, "", "boolean_differential:"+pairs[0].kind, exchanges...), nil
		}
	}
	return nil, nil
}

// normalizedHash removes every reflected form of the injected values, longest first, so a page
// that echoes its input compares on structure rather than on the echo.
func normalizedHash(body []byte, values ...string) string {
	text := string(body)
	var forms []string
	for _, v := range values {
		forms = append(forms, reflectedForms(v)...)
	}
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	for _, form := range forms {
		text = strings.ReplaceAll(text, form, "")
	}
	return sha256Hex([]byte(text))
}

func reflectedForms(v string) []string {
	if v == "" {
		return nil
	}
	entity := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")
	apos := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	slashes := strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`)
	seen := map[string]bool{}
	var out []string
	for _, form := range []string{v, html.EscapeString(v), entity.Replace(v), apos.Replace(v), slashes.Replace(v), url.QueryEscape(v), url.PathEscape(v)} {
		if form != "" && !seen[form] {
			seen[form] = true
			out = append(out, form)
		}
	}
	return out
}

// --- path traversal ----------------------------------------------------------------------------

var (
	fileParamRE = regexp.MustCompile(`(?i)(file|path|page|doc|template|include|folder|dir|download|load|read|view|layout|lang|img|image|attachment)`)
	extRE       = regexp.MustCompile(`\.[A-Za-z0-9]{1,5}$`)
	osIDRE      = regexp.MustCompile(`(?m)^ID=["']?[A-Za-z0-9._-]{1,32}["']?\r?$`)
	osNameRE    = regexp.MustCompile(`(?m)^(?:NAME|PRETTY_NAME|VERSION_ID)=[^\r\n]{1,80}\r?$`)
	iniFontsRE  = regexp.MustCompile(`(?mi)^\[fonts\]\r?$`)
	iniExtRE    = regexp.MustCompile(`(?mi)^\[extensions\]\r?$`)
)

// traversalPayloads read only operating-system release metadata: /etc/os-release on Unix and
// win.ini on Windows. Evidence keeps the matched signature lines and nothing else.
var traversalPayloads = []struct{ payload, signature string }{
	{"../../../../../../../../etc/os-release", "os-release"},
	{"/etc/os-release", "os-release"},
	{`..\..\..\..\..\..\..\..\windows\win.ini`, "win-ini"},
}

func fileLike(point Point) bool {
	v := point.Values.Get(point.Param)
	return fileParamRE.MatchString(point.Param) || strings.ContainsAny(v, `/\`) || extRE.MatchString(v)
}

// fileSignature returns the matched signature lines for kind, or "" when the body lacks them.
func fileSignature(kind string, body []byte) string {
	var first, second *regexp.Regexp
	switch kind {
	case "os-release":
		first, second = osIDRE, osNameRE
	case "win-ini":
		first, second = iniFontsRE, iniExtRE
	default:
		return ""
	}
	a, b := first.Find(body), second.Find(body)
	if a == nil || b == nil {
		return ""
	}
	return strings.TrimRight(string(a), "\r") + "\n" + strings.TrimRight(string(b), "\r")
}

func runPathTraversal(p *prober, point Point, baseline *observed) (*ports.DASTActiveProof, error) {
	for _, candidate := range traversalPayloads {
		if fileSignature(candidate.signature, baseline.resp.Body) != "" {
			continue
		}
		o, err := p.fire(point, candidate.payload, RolePayload, true)
		if err != nil {
			return nil, err
		}
		lines := fileSignature(candidate.signature, o.resp.Body)
		if lines == "" {
			continue
		}
		return p.proof(dastcheck.ActivePathTraversal, point, "", "file_signature:"+candidate.signature,
			p.exchange(baseline, "", ""), p.exchange(o, lines, "")), nil
	}
	return nil, nil
}

// --- open redirect -----------------------------------------------------------------------------

var redirectParamRE = regexp.MustCompile(`(?i)(redirect|redir|return|next|url|uri|continue|dest|goto|target|forward|callback|back|^r$|^u$|^to$)`)

func redirectLike(point Point) bool {
	v := strings.ToLower(point.Values.Get(point.Param))
	return redirectParamRE.MatchString(point.Param) || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "http:") || strings.HasPrefix(v, "https:")
}

// redirectPayloads point at a host under the reserved .invalid TLD (RFC 6761), which never
// resolves. The helper never follows a redirect; it only reads the Location header.
func redirectPayloads(marker string) []string {
	host := marker + ".invalid"
	return []string{"https://" + host + "/", "//" + host + "/"}
}

func redirectHost(requestURL string, status int, location string) string {
	if status < 300 || status > 399 || location == "" {
		return ""
	}
	base, err := url.Parse(requestURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return ""
	}
	return strings.ToLower(base.ResolveReference(ref).Hostname())
}

func runOpenRedirect(p *prober, point Point, _ *observed) (*ports.DASTActiveProof, error) {
	marker := p.marker()
	for _, payload := range redirectPayloads(marker) {
		o, err := p.fire(point, payload, RolePayload, true)
		if err != nil {
			return nil, err
		}
		if redirectHost(o.request.URL, o.resp.Status, o.resp.Header.Get("Location")) != marker+".invalid" {
			continue
		}
		return p.proof(dastcheck.ActiveOpenRedirect, point, marker, "redirect_location", p.exchange(o, "", "")), nil
	}
	return nil, nil
}

// --- server-side template injection ------------------------------------------------------------

var sstiForms = []struct{ open, close string }{
	{"{{", "}}"},
	{"${", "}"},
	{"<%= ", " %>"},
	{"#{", "}"},
}

func sstiPayload(marker string, a, b, form int) string {
	f := sstiForms[form]
	return marker + f.open + strconv.Itoa(a) + "*" + strconv.Itoa(b) + f.close + marker
}

func runSSTI(p *prober, point Point, baseline *observed) (*ports.DASTActiveProof, error) {
	marker := p.marker()
	a, b := p.opts.Numbers()
	evaluated := marker + strconv.Itoa(a*b) + marker
	if bytes.Contains(baseline.resp.Body, []byte(evaluated)) {
		return nil, nil
	}
	for form := range sstiForms {
		o, err := p.fire(point, sstiPayload(marker, a, b, form), RolePayload, true)
		if err != nil {
			return nil, err
		}
		if !bytes.Contains(o.resp.Body, []byte(evaluated)) {
			continue
		}
		return p.proof(dastcheck.ActiveSSTI, point, marker, "arithmetic_marker",
			p.exchange(baseline, "", ""), p.exchange(o, evaluated, "")), nil
	}
	return nil, nil
}

// randomFactors returns two three-digit factors. crypto/rand.Read never fails on supported
// platforms (Go 1.24 and later abort the process instead of returning an error).
func randomFactors() (int, int) {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	n := binary.BigEndian.Uint32(raw[:])
	return 101 + int(n%899), 101 + int((n/899)%899)
}
