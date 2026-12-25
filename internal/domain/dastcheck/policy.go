package dastcheck

import (
	"net/url"
	"sort"
	"strings"
)

// The DAST helper never stores a raw Strict-Transport-Security or Set-Cookie value. It stores a
// closed vocabulary instead, and this file owns both halves of that contract: the classifiers the
// helper applies to the raw header, and the interpretation a report applies to the stored tokens.
// The tokens are non-sensitive by construction: they name a state, never a value.

// HSTS tokens recorded after "Strict-Transport-Security: ".
const (
	HSTSTokenValid     = "valid"     // a well-formed policy with max-age > 0
	HSTSTokenDisabled  = "disabled"  // max-age=0, which tells the browser to forget the host
	HSTSTokenMalformed = "malformed" // no max-age, a non-numeric max-age, or a repeated directive
)

// SameSite classes recorded as "samesite=<class>" inside a sanitized Set-Cookie line.
const (
	SameSiteStrict      = "strict"
	SameSiteLax         = "lax"
	SameSiteNone        = "none"
	SameSiteInvalid     = "invalid"
	SameSiteConflicting = "conflicting"
)

// ClassifyHSTS reduces one raw Strict-Transport-Security value to a token (RFC 6797 section 6.1):
// max-age is required and numeric, directive names are case-insensitive, and a directive that
// appears twice makes the whole header invalid.
func ClassifyHSTS(raw string) string {
	seen := map[string]bool{}
	maxAge := -1
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, hasValue := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if seen[name] {
			return HSTSTokenMalformed
		}
		seen[name] = true
		if name != "max-age" {
			continue
		}
		// delta-seconds is 1*DIGIT, optionally as a quoted-string; a browser ignores any other form.
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		if !hasValue || value == "" || strings.Trim(value, "0123456789") != "" {
			return HSTSTokenMalformed
		}
		// Only zero versus positive matters, which also accepts values too long for an int.
		maxAge = 0
		if strings.Trim(value, "0") != "" {
			maxAge = 1
		}
	}
	switch {
	case maxAge < 0:
		return HSTSTokenMalformed
	case maxAge == 0:
		return HSTSTokenDisabled
	default:
		return HSTSTokenValid
	}
}

// SanitizeSetCookie reduces one raw Set-Cookie value to the attributes the passive checks need,
// in a fixed order: "secure", "httponly", then "samesite=<class>". The cookie name, its value and
// every other attribute are dropped.
func SanitizeSetCookie(raw string) string {
	parts := strings.Split(raw, ";")
	if len(parts) > 0 {
		parts = parts[1:] // the name=value pair
	}
	var secure, httpOnly bool
	sameSite := ""
	for _, part := range parts {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "secure":
			secure = true
		case "httponly":
			httpOnly = true
		case "samesite":
			class := sameSiteClass(value)
			if sameSite != "" && sameSite != class {
				class = SameSiteConflicting
			}
			sameSite = class
		}
	}
	var out []string
	if secure {
		out = append(out, "secure")
	}
	if httpOnly {
		out = append(out, "httponly")
	}
	if sameSite != "" {
		out = append(out, "samesite="+sameSite)
	}
	return strings.Join(out, ";")
}

func sameSiteClass(value string) string {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(value), `"`)) {
	case "strict":
		return SameSiteStrict
	case "lax":
		return SameSiteLax
	case "none":
		return SameSiteNone
	default:
		return SameSiteInvalid
	}
}

// PolicyState is what a stored, sanitized observation can support about one response policy.
type PolicyState string

const (
	// PolicyNotCaptured: the observation recorded no headers, so nothing can be said.
	PolicyNotCaptured PolicyState = "not_captured"
	// PolicyNotApplicable: an HSTS header has no effect on a plain-HTTP response.
	PolicyNotApplicable PolicyState = "not_applicable"
	// PolicyAbsent: headers were captured and the policy header was not among them.
	PolicyAbsent PolicyState = "absent"
	// PolicySupported: the record shows a protective policy.
	PolicySupported PolicyState = "supported"
	// PolicyWeak: the policy is present but not protective (HSTS max-age=0, a cookie without
	// Secure, HttpOnly or SameSite, or SameSite=None).
	PolicyWeak PolicyState = "weak"
	// PolicyMalformed: the recorded policy could not be parsed.
	PolicyMalformed PolicyState = "malformed"
	// PolicyConflicting: the record holds contradicting values for the same policy.
	PolicyConflicting PolicyState = "conflicting"
	// PolicyUnassessable: the record proves the header was present but kept too little to judge it.
	// Records written before the status tokens existed kept only the HSTS header name and a bare
	// "samesite" attribute.
	PolicyUnassessable PolicyState = "unassessable"
)

// PolicyStatus is the interpretation of one sanitized observation. It holds states and counts only.
type PolicyStatus struct {
	// Endpoint is the recorded URL without its query, fragment, path parameters or user info. It is
	// empty when the recorded URL could not be parsed or is opaque.
	Endpoint string      `json:"endpoint"`
	HSTS     PolicyState `json:"hsts"`
	Cookies  PolicyState `json:"cookies"`
	// CookieStates counts each recorded Set-Cookie line by its own state, so a summary state never
	// hides a weak cookie behind a supported one.
	CookieStates map[PolicyState]int `json:"cookie_states,omitempty"`
}

// cookiePrecedence orders cookie states for the summary: the state that most limits a conclusion
// about the response wins.
var cookiePrecedence = []PolicyState{PolicyWeak, PolicyConflicting, PolicyMalformed, PolicyUnassessable, PolicySupported}

// InterpretPolicy reads the sanitized headers of one observation. endpoint is the recorded URL;
// its scheme decides whether HSTS applies, and the query string, fragment, path parameters and user
// info are dropped from the result. A recorded URL that does not parse leaves Endpoint empty: the raw string may
// still hold its query, fragment or credentials, and nothing in it is copied into the status.
func InterpretPolicy(endpoint string, headersCaptured bool, headers []string) PolicyStatus {
	var status PolicyStatus
	plainHTTP := false
	// An opaque URL (scheme:rest) keeps everything after the scheme, user info included.
	if u, err := url.Parse(endpoint); err == nil && u.Opaque == "" {
		plainHTTP = strings.EqualFold(u.Scheme, "http")
		u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
		u.User = nil
		DropPathParameters(u)
		status.Endpoint = u.String()
	}
	if !headersCaptured {
		status.HSTS, status.Cookies = PolicyNotCaptured, PolicyNotCaptured
		return status
	}
	var hsts []string
	var cookies []string
	for _, header := range headers {
		name, value, _ := strings.Cut(header, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "strict-transport-security":
			hsts = append(hsts, strings.ToLower(strings.TrimSpace(value)))
		case "set-cookie":
			cookies = append(cookies, strings.ToLower(strings.TrimSpace(value)))
		}
	}
	status.HSTS = hstsState(plainHTTP, hsts)
	status.Cookies, status.CookieStates = cookieStates(cookies)
	return status
}

func hstsState(plainHTTP bool, tokens []string) PolicyState {
	if plainHTTP {
		return PolicyNotApplicable
	}
	if len(tokens) == 0 {
		return PolicyAbsent
	}
	distinct := map[string]bool{}
	for _, token := range tokens {
		distinct[token] = true
	}
	if len(distinct) > 1 {
		return PolicyConflicting
	}
	switch tokens[0] {
	case HSTSTokenValid:
		return PolicySupported
	case HSTSTokenDisabled:
		return PolicyWeak
	case HSTSTokenMalformed:
		return PolicyMalformed
	default:
		return PolicyUnassessable
	}
}

func cookieStates(lines []string) (PolicyState, map[PolicyState]int) {
	if len(lines) == 0 {
		return PolicyAbsent, nil
	}
	counts := map[PolicyState]int{}
	for _, line := range lines {
		counts[cookieState(line)]++
	}
	for _, state := range cookiePrecedence {
		if counts[state] > 0 {
			return state, counts
		}
	}
	return PolicyUnassessable, counts
}

func cookieState(line string) PolicyState {
	var secure, httpOnly, sameSitePresent bool
	sameSite := ""
	for _, part := range strings.Split(line, ";") {
		name, value, hasValue := strings.Cut(strings.TrimSpace(part), "=")
		switch strings.TrimSpace(name) {
		case "secure":
			secure = true
		case "httponly":
			httpOnly = true
		case "samesite":
			sameSitePresent = true
			if hasValue {
				sameSite = strings.TrimSpace(value)
			}
		}
	}
	switch {
	case !secure || !httpOnly || !sameSitePresent:
		return PolicyWeak
	case sameSite == SameSiteNone:
		return PolicyWeak
	case sameSite == SameSiteConflicting:
		return PolicyConflicting
	case sameSite == SameSiteInvalid:
		return PolicyMalformed
	case sameSite == SameSiteStrict || sameSite == SameSiteLax:
		return PolicySupported
	default:
		return PolicyUnassessable
	}
}

// hstsMergePrecedence orders HSTS states when several responses of one endpoint are merged: the
// state that most limits a conclusion wins, and a response without headers never outranks one with.
var hstsMergePrecedence = []PolicyState{PolicyWeak, PolicyConflicting, PolicyMalformed, PolicyAbsent, PolicyUnassessable, PolicySupported, PolicyNotApplicable, PolicyNotCaptured}

// SummarizePolicy merges the interpreted observations of each endpoint and sorts by endpoint, so a
// stored summary is identical across runs that recorded the same responses. A weak response is never
// hidden behind a supported one for the same endpoint: HSTS keeps the most limiting state and cookie
// counts are summed. Records without an endpoint (unparsable URL) have nothing to key on and stay apart.
func SummarizePolicy(records []PolicyStatus) []PolicyStatus {
	var out []PolicyStatus
	index := map[string]int{}
	for _, record := range records {
		i, ok := index[record.Endpoint]
		if record.Endpoint == "" || !ok {
			if record.Endpoint != "" {
				index[record.Endpoint] = len(out)
			}
			out = append(out, record)
			continue
		}
		out[i] = mergePolicy(out[i], record)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Endpoint < out[j].Endpoint })
	return out
}

func mergePolicy(a, b PolicyStatus) PolicyStatus {
	merged := PolicyStatus{Endpoint: a.Endpoint}
	for _, state := range hstsMergePrecedence {
		if a.HSTS == state || b.HSTS == state {
			merged.HSTS = state
			break
		}
	}
	counts := map[PolicyState]int{}
	for _, record := range []PolicyStatus{a, b} {
		for state, n := range record.CookieStates {
			counts[state] += n
		}
	}
	switch {
	case len(counts) > 0:
		merged.Cookies, merged.CookieStates = PolicyUnassessable, counts
		for _, state := range cookiePrecedence {
			if counts[state] > 0 {
				merged.Cookies = state
				break
			}
		}
	case a.Cookies == PolicyAbsent || b.Cookies == PolicyAbsent:
		merged.Cookies = PolicyAbsent
	default:
		merged.Cookies = PolicyNotCaptured
	}
	return merged
}
