package dastcheck

import (
	"net/url"
	"regexp"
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
