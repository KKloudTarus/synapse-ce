package dastcheck

import (
	"net/url"
	"regexp"
	"strings"
)

// pathParameter matches the parameters of one path segment: everything after a ';' up to the next '/'.
// The ';' and '=' may be percent-encoded any number of times. An encoded ';' starts a parameter only
// when a '=' follows it before any raw ';'; otherwise it is part of a name such as "report%3Bv2.js.map".
var pathParameter = regexp.MustCompile(`(?i)(?:;|%(?:25)*3b[^/;]*?(?:=|%(?:25)*3d))[^/]*`)

// DropPathParameters removes the path parameters of u, such as ";jsessionid=...", which carry
// session ids. The escaped form is cut, so an encoded '/' inside a value cannot keep its tail.
func DropPathParameters(u *url.URL) {
	escaped := pathParameter.ReplaceAllString(u.EscapedPath(), "")
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		escaped, decoded = "", ""
	}
	u.Path, u.RawPath = decoded, escaped
}

// EvidenceURL returns the form of a requested URL that may be sealed: the path without parameters and
// the query names with redacted values. User info and the fragment are dropped. A URL that does not
// parse or is opaque gives "", because none of its parts can be told apart.
func EvidenceURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return ""
	}
	query := u.Query()
	for name := range query {
		query[name] = []string{"[REDACTED]"}
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, query.Encode(), false, "", ""
	DropPathParameters(u)
	return u.String()
}

// RedactPathParameters replaces each path parameter of a URL with ";[REDACTED]" and keeps every other byte.
// The marker shows that the request had a parameter, which can decide whether it was in scope. It works on
// the text, so a URL that does not parse is redacted too. An encoded ';' without a '=' counts as part of a
// name, and a ';' in the host stays.
func RedactPathParameters(raw string) string {
	start := 0
	if scheme, rest, ok := strings.Cut(raw, "://"); ok && !strings.ContainsAny(scheme, `/?#;%\`) {
		slash := strings.IndexAny(rest, `/\?#`)
		if slash < 0 {
			return raw
		}
		start = len(raw) - len(rest) + slash
	}
	end := len(raw)
	if i := strings.IndexAny(raw[start:], "?#"); i >= 0 {
		end = start + i
	}
	return raw[:start] + pathParameter.ReplaceAllString(raw[start:end], ";[REDACTED]") + raw[end:]
}
