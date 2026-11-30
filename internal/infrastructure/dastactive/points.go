// Package dastactive runs the first-party active DAST checks inside synapse-dast-helper and
// re-verifies their sealed proofs.
//
// Every request goes through a caller-supplied Sender. The helper's Sender checks the crawl origin
// and the session deny list, asks the parent process to authorize the request against engagement
// scope and the authorization window, and applies the rate limit. This package never opens a
// network connection itself.
package dastactive

import (
	"net/url"
	"path"
	"sort"
	"strings"

	"golang.org/x/net/html"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Insertion point locations.
const (
	LocationQuery = "query"
	LocationForm  = "form"
)

// MaxInsertionPoints bounds the parameters one scan tests, independent of the request budget.
const MaxInsertionPoints = 256

// Point is one parameter of one discovered request. Values holds every field the request sends;
// a probe replaces only Param.
type Point struct {
	Method   string
	Endpoint string
	Location string
	Param    string
	Values   url.Values
	// Injectable is false for fields that are sent unchanged (CSRF tokens, passwords, session ids).
	injectable bool
}

func (p Point) key() string {
	return p.Method + " " + p.Endpoint + " " + p.Location + " " + p.Param
}

// endpointKey groups the points of one request shape, so a check stops after its first
// confirmation on that request.
func (p Point) endpointKey() string { return p.Method + " " + p.Endpoint + " " + p.Location }

// baselineKey identifies the unmodified request, shared by every parameter of the same request.
func (p Point) baselineKey() string { return p.endpointKey() + "?" + p.Values.Encode() }

// Discovery is the deterministic set of points derived from a crawl.
type Discovery struct {
	Points  []Point
	Skipped int
}

// Discover derives insertion points from GET query parameters in the crawl surface and from
// HTML forms in the crawl observations. Only same-origin requests outside the deny list are
// kept. POST forms are kept only when submitPost is true.
func Discover(base *url.URL, surface []dastsurface.Request, observations []ports.DASTObservation, submitPost bool, denies func(string) bool) Discovery {
	byKey := map[string]Point{}
	skipped := 0
	add := func(method, endpoint, location string, values url.Values, injectable map[string]bool) {
		u, err := url.Parse(endpoint)
		if err != nil || !sameOrigin(base, u) || (denies != nil && denies(cleanPath(u.Path))) || activeDenied(cleanPath(u.Path)) || len(values.Encode()) > MaxEncodedValues {
			skipped++
			return
		}
		for name := range values {
			if !injectable[name] || skipName(name) {
				continue
			}
			p := Point{Method: method, Endpoint: endpoint, Location: location, Param: name, Values: cloneValues(values), injectable: true}
			if _, exists := byKey[p.key()]; !exists {
				byKey[p.key()] = p
			}
		}
	}
	for _, request := range surface {
		if !strings.EqualFold(request.Method, "GET") {
			continue
		}
		raw := request.ExecutionURL
		if raw == "" {
			raw = request.URL
		}
		u, err := url.Parse(raw)
		if err != nil || u.RawQuery == "" {
			continue
		}
		values := u.Query()
		injectable := map[string]bool{}
		for name := range values {
			injectable[name] = true
		}
		add("GET", endpointOf(u), LocationQuery, values, injectable)
	}
	for _, observation := range observations {
		page, err := url.Parse(observation.URL)
		if err != nil || !sameOrigin(base, page) {
			continue
		}
		page.RawQuery, page.Fragment = "", ""
		for _, form := range parseForms(observation.BodyExcerpt) {
			action := page
			if strings.TrimSpace(form.action) != "" {
				ref, err := url.Parse(strings.TrimSpace(form.action))
				if err != nil {
					skipped++
					continue
				}
				action = page.ResolveReference(ref)
			}
			if action.Scheme != "http" && action.Scheme != "https" {
				skipped++
				continue
			}
			switch form.method {
			case "GET":
				values := cloneValues(form.values)
				for name, value := range action.Query() {
					if _, set := values[name]; !set {
						values[name] = value
					}
				}
				add("GET", endpointOf(action), LocationQuery, values, form.injectable)
			case "POST":
				if !submitPost {
					skipped++
					continue
				}
				add("POST", endpointOf(action), LocationForm, form.values, form.injectable)
			default:
				skipped++
			}
		}
	}
	points := make([]Point, 0, len(byKey))
	for _, p := range byKey {
		points = append(points, p)
	}
	sort.Slice(points, func(i, j int) bool { return points[i].key() < points[j].key() })
	if len(points) > MaxInsertionPoints {
		skipped += len(points) - MaxInsertionPoints
		points = points[:MaxInsertionPoints]
	}
	return Discovery{Points: points, Skipped: skipped}
}

type form struct {
	method     string
	action     string
	values     url.Values
	injectable map[string]bool
}

func parseForms(body string) []form {
	root, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var forms []form
	var walk func(*html.Node, *form)
	walk = func(n *html.Node, current *form) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "form":
				f := form{method: "GET", values: url.Values{}, injectable: map[string]bool{}}
				if m := strings.ToUpper(strings.TrimSpace(attr(n, "method"))); m != "" {
					f.method = m
				}
				f.action = attr(n, "action")
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c, &f)
				}
				forms = append(forms, f)
				return
			case "input":
				if current != nil {
					name := attr(n, "name")
					kind := strings.ToLower(attr(n, "type"))
					switch kind {
					case "submit", "button", "image", "reset", "file":
					default:
						if name != "" {
							current.values.Add(name, attr(n, "value"))
							current.injectable[name] = kind != "password"
						}
					}
				}
			case "textarea":
				if current != nil && attr(n, "name") != "" {
					text := ""
					if n.FirstChild != nil && n.FirstChild.Type == html.TextNode {
						text = n.FirstChild.Data
					}
					current.values.Add(attr(n, "name"), text)
					current.injectable[attr(n, "name")] = true
				}
			case "select":
				if current != nil && attr(n, "name") != "" {
					current.values.Add(attr(n, "name"), firstOption(n))
					current.injectable[attr(n, "name")] = true
				}
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, current)
		}
	}
	walk(root, nil)
	return forms
}

func firstOption(n *html.Node) string {
	var first string
	found := false
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if found {
			return
		}
		if n.Type == html.ElementNode && n.Data == "option" {
			first, found = attr(n, "value"), true
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return first
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

// skipName reports fields a probe must leave unchanged: anti-forgery tokens, session ids,
// credentials, signatures, and one-time codes. Their crawled values are sent as they were.
func skipName(name string) bool {
	lower := strings.ToLower(name)
	for _, part := range []string{"csrf", "xsrf", "token", "secret", "passw", "session", "auth", "signature", "apikey", "api_key", "nonce", "otp", "viewstate", "eventvalidation", "verification"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	if strings.HasSuffix(lower, "key") || strings.HasPrefix(lower, "key_") || strings.Contains(lower, "reset") {
		return true
	}
	switch lower {
	case "sid", "sig", "code", "state", "jsessionid", "phpsessid", "x-amz-credential":
		return true
	}
	return false
}

// MaxEncodedValues bounds the encoded field set of one request shape. A longer one is skipped,
// which keeps proofs small against the helper's output cap.
const MaxEncodedValues = 2048

// stateChangingSegments widens the session deny list for the active phase: replaying a request
// to one of these paths can change account or application state even with a benign payload.
var stateChangingSegments = map[string]bool{
	"deactivate": true, "disable": true, "unsubscribe": true, "cancel": true, "close": true, "clear": true, "reset": true,
	"revoke": true, "transfer": true, "pay": true, "payment": true, "checkout": true, "order": true, "invite": true,
	"send": true, "email": true, "password": true, "approve": true, "reject": true, "archive": true, "import": true, "upload": true,
}

func activeDenied(p string) bool {
	for _, segment := range strings.Split(strings.Trim(p, "/"), "/") {
		s, _, _ := strings.Cut(strings.ToLower(segment), ";")
		if stateChangingSegments[s] {
			return true
		}
	}
	return false
}

func cloneValues(values url.Values) url.Values {
	out := make(url.Values, len(values))
	for k, v := range values {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func endpointOf(u *url.URL) string {
	c := *u
	c.RawQuery, c.Fragment, c.ForceQuery, c.User = "", "", false, nil
	c.Scheme, c.Host = strings.ToLower(c.Scheme), strings.ToLower(c.Host)
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

func cleanPath(p string) string { return path.Clean("/" + strings.TrimPrefix(p, "/")) }

func sameOrigin(base, u *url.URL) bool {
	if base == nil || u == nil || u.User != nil {
		return false
	}
	return canonicalOrigin(base) == canonicalOrigin(u)
}

func canonicalOrigin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}
