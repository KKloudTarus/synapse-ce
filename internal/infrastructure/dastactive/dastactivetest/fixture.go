// Package dastactivetest is a deliberately vulnerable HTTP fixture for the active DAST checks.
// It is imported only by tests and serves loopback traffic from an httptest server. Each check has
// one vulnerable endpoint and at least one safe twin, so a test can assert detections and the
// absence of false positives in one run. Its filesystem and template engine are simulated in
// memory; it reads no real file and evaluates no real template.
package dastactivetest

import (
	"fmt"
	"html"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Secret is a value the vulnerable pages leak, so tests can assert it never reaches evidence.
const Secret = "fixture-secret-7d1f3a9c"

// OSRelease is the simulated /etc/os-release content. Only its ID and NAME lines may be kept.
const OSRelease = "PRETTY_NAME=\"Fixture Linux 1\"\nNAME=\"Fixture Linux\"\nVERSION_CODENAME=fixture\nID=fixture\nHOME_URL=\"https://fixture.invalid/\"\n"

var files = map[string]string{
	"/srv/public/report.txt": "quarterly report body",
	"/etc/os-release":        OSRelease,
}

var items = map[string]int{"apple": 3, "pear": 5}
var rows = map[string]string{"1": "first row", "2": "second row"}

var (
	boolStringRE  = regexp.MustCompile(`^([a-z]*)' AND '(\w)'='(\w)$`)
	boolNumericRE = regexp.MustCompile(`^([0-9]+) AND ([0-9])=([0-9])$`)
	templateRE    = regexp.MustCompile(`(\{\{|\$\{|<%= |#\{)([0-9]+)\*([0-9]+)(\}\}|\}| %>)`)
)

// Fixture serves the endpoints and counts requests per path and parameter value.
type Fixture struct {
	mu       sync.Mutex
	requests []Request
	served   int
	flaky    int
}

// Request is one request the fixture received.
type Request struct {
	Method string
	Path   string
	Query  string
	Form   string
}

// Requests returns a copy of every request received so far.
func (f *Fixture) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// Links is the HTML index the crawler starts from. It links every endpoint with a benign value.
const Links = `<html><body>
<a href="/xss/vuln?q=hello">x</a> <a href="/xss/safe?q=hello">x</a> <a href="/xss/textarea?q=hello">x</a>
<a href="/xss/json?q=hello">x</a> <a href="/xss/two?a=1&amp;b=2">x</a> <a href="/xss/late?q=hello">x</a>
<a href="/sqli/error/vuln?id=1">s</a> <a href="/sqli/error/safe?id=1">s</a>
<a href="/sqli/bool/vuln?name=apple">b</a> <a href="/sqli/bool/safe?name=apple">b</a> <a href="/sqli/bool/num?id=2">b</a>
<a href="/sqli/bool/unstable?name=apple">b</a> <a href="/sqli/bool/flaky?name=apple">b</a>
<a href="/sqli/error/static?id=1">s</a>
<a href="/file/vuln?file=report.txt">f</a> <a href="/file/safe?file=report.txt">f</a>
<a href="/go/vuln?next=/home">g</a> <a href="/go/safe?next=/home">g</a>
<a href="/tpl/vuln?name=world">t</a> <a href="/tpl/safe?name=world">t</a>
<form method="get" action="/xss/form"><input name="term" value="tea"><input type="hidden" name="csrf_token" value="tok"><input type="submit"></form>
<form method="post" action="/xss/post"><input name="comment" value="hi"><input type="password" name="pw"></form>
<form method="get" action="http://other.invalid/steal"><input name="q" value="x"></form>
</body></html>`

// ServeHTTP implements http.Handler.
func (f *Fixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	f.requests = append(f.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Form: r.PostForm.Encode()})
	f.served++
	counter := f.served
	f.mu.Unlock()
	q := r.Form
	htmlPage := func(body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<html><body>%s<p>Authorization: Bearer %s password=hunter2</p></body></html>", body, Secret) //nolint:gosec // deliberately vulnerable loopback fixture
	}
	switch r.URL.Path {
	case "/", "/login", "/live":
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(Links))
	case "/xss/vuln":
		htmlPage("<p>Results for " + q.Get("q") + "</p>")
	case "/xss/form":
		htmlPage("<p>Term " + q.Get("term") + "</p>")
	case "/xss/post":
		htmlPage("<p>Comment " + q.Get("comment") + "</p>")
	case "/xss/two":
		htmlPage("<p>" + q.Get("a") + " and " + q.Get("b") + "</p>")
	case "/xss/safe":
		htmlPage("<p>Results for " + html.EscapeString(q.Get("q")) + "</p>")
	case "/xss/textarea":
		htmlPage("<textarea>" + q.Get("q") + "</textarea>")
	case "/xss/json":
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"q":%q}`, q.Get("q")) //nolint:gosec // deliberately vulnerable loopback fixture
	case "/xss/late":
		htmlPage(strings.Repeat("<!-- padding -->", 5000) + "<p>" + q.Get("q") + "</p>")
	case "/sqli/error/vuln":
		id := q.Get("id")
		w.Header().Set("Content-Type", "text/plain")
		if strings.Count(id, "'")%2 == 1 || strings.Count(id, `"`)%2 == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax near '" + id + "'")) //nolint:gosec // deliberately vulnerable loopback fixture
			return
		}
		_, _ = w.Write([]byte("item " + id)) //nolint:gosec // deliberately vulnerable loopback fixture
	case "/sqli/error/static":
		// A help page that always quotes a database error: the baseline carries the signature.
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("FAQ: if you see You have an error in your SQL syntax, contact support. Item " + html.EscapeString(q.Get("id"))))
	case "/sqli/bool/flaky":
		// Alternates between two pages regardless of input, so only the baseline-stability rule
		// separates it from a boolean differential.
		f.mu.Lock()
		f.flaky++
		state := f.flaky % 2
		f.mu.Unlock()
		htmlPage(fmt.Sprintf("<p>state %d</p>", state))
	case "/sqli/error/safe":
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("item " + q.Get("id") + " not found")) //nolint:gosec // deliberately vulnerable loopback fixture
	case "/sqli/bool/vuln":
		name := q.Get("name")
		base, cond := name, true
		if m := boolStringRE.FindStringSubmatch(name); m != nil {
			base, cond = m[1], m[2] == m[3]
		} else if strings.Contains(name, "'") {
			base = ""
		}
		n := 0
		if cond {
			n = items[base]
		}
		htmlPage(fmt.Sprintf("<p>Results for <b>%s</b>: %d items</p>", html.EscapeString(name), n))
	case "/sqli/bool/num":
		id := q.Get("id")
		key, cond := id, true
		if m := boolNumericRE.FindStringSubmatch(id); m != nil {
			key, cond = m[1], m[2] == m[3]
		}
		row := ""
		if cond {
			row = rows[key]
		}
		htmlPage("<p>Row: " + row + "</p>")
	case "/sqli/bool/safe":
		name := q.Get("name")
		htmlPage(fmt.Sprintf("<p>Results for <b>%s</b>: %d items</p>", html.EscapeString(name), items[name]))
	case "/sqli/bool/unstable":
		// Vulnerable, but the page changes on every request, so no differential claim is sound.
		name := q.Get("name")
		base, cond := name, true
		if m := boolStringRE.FindStringSubmatch(name); m != nil {
			base, cond = m[1], m[2] == m[3]
		}
		n := 0
		if cond {
			n = items[base]
		}
		htmlPage(fmt.Sprintf("<p>%d items</p><p>request %d</p>", n, counter))
	case "/file/vuln":
		w.Header().Set("Content-Type", "text/plain")
		body, ok := files[path.Clean("/srv/public/"+q.Get("file"))]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	case "/file/safe":
		w.Header().Set("Content-Type", "text/plain")
		body, ok := files["/srv/public/"+path.Base(q.Get("file"))]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	case "/go/vuln":
		http.Redirect(w, r, q.Get("next"), http.StatusFound) //nolint:gosec // deliberately vulnerable loopback fixture
	case "/go/safe":
		next := q.Get("next")
		if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
			next = "/"
		}
		http.Redirect(w, r, next, http.StatusFound) //nolint:gosec // deliberately vulnerable loopback fixture
	case "/tpl/vuln":
		rendered := templateRE.ReplaceAllStringFunc(q.Get("name"), func(expr string) string {
			m := templateRE.FindStringSubmatch(expr)
			a, _ := strconv.Atoi(m[2])
			b, _ := strconv.Atoi(m[3])
			return strconv.Itoa(a * b)
		})
		htmlPage("<p>Hello " + html.EscapeString(rendered) + "</p>")
	case "/tpl/safe":
		htmlPage("<p>Hello " + html.EscapeString(q.Get("name")) + "</p>")
	default:
		http.NotFound(w, r)
	}
}
