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
	HSTSTokenValid       = "valid"       // a well-formed policy with max-age > 0
	HSTSTokenDisabled    = "disabled"    // max-age=0, which tells the browser to forget the host
	HSTSTokenMalformed   = "malformed"   // no max-age, a non-numeric max-age, or a repeated directive
	HSTSTokenConflicting = "conflicting" // multiple valid HSTS headers disagree on max-age or directives
)

// Cookie policy tokens recorded inside a sanitized Set-Cookie line when the header is malformed or
// when the same cookie is set multiple times in one response with differing attributes.
const (
	CookieTokenMalformed   = "malformed"
	CookieTokenConflicting = "conflicting"
)

// SameSite classes recorded as "samesite=<class>" inside a sanitized Set-Cookie line.
const (
	SameSiteStrict      = "strict"
	SameSiteLax         = "lax"
	SameSiteNone        = "none"
	SameSiteInvalid     = "invalid"
	SameSiteConflicting = "conflicting"
)

type hstsPolicy struct {
	maxAge            string // canonical positive decimal digits without leading zeros
	includeSubDomains bool
	preload           bool
}

func parseHSTS(raw string) (string, hstsPolicy) {
	seen := map[string]bool{}
	maxAge := -1
	var policy hstsPolicy
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, hasValue := strings.Cut(part, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || seen[name] {
			return HSTSTokenMalformed, hstsPolicy{}
		}
		seen[name] = true
		switch name {
		case "includesubdomains":
			// RFC 6797 section 6.1.2: includeSubDomains is valueless.
			if hasValue {
				return HSTSTokenMalformed, hstsPolicy{}
			}
			policy.includeSubDomains = true
		case "preload":
			if !hasValue {
				policy.preload = true
			}
		case "max-age":
			// delta-seconds is 1*DIGIT, optionally as a quoted-string; a browser ignores any other form.
			value = strings.TrimSpace(value)
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			if !hasValue || value == "" || strings.Trim(value, "0123456789") != "" {
				return HSTSTokenMalformed, hstsPolicy{}
			}
			// Only zero versus positive (and canonical digits for cross-header comparison) matters,
			// which also accepts values too long for an int.
			trimmed := strings.TrimLeft(value, "0")
			if trimmed == "" {
				maxAge = 0
				policy.maxAge = ""
			} else {
				maxAge = 1
				policy.maxAge = trimmed
			}
		}
	}
	switch {
	case maxAge < 0:
		return HSTSTokenMalformed, hstsPolicy{}
	case maxAge == 0:
		return HSTSTokenDisabled, hstsPolicy{}
	default:
		return HSTSTokenValid, policy
	}
}

// ClassifyHSTS reduces one raw Strict-Transport-Security value to a token (RFC 6797 section 6.1):
// max-age is required and numeric, directive names are case-insensitive, and a directive that
// appears twice makes the whole header invalid.
func ClassifyHSTS(raw string) string {
	token, _ := parseHSTS(raw)
	return token
}

// SanitizeHSTSHeaders reduces all raw Strict-Transport-Security values of one response to state
// tokens without keeping any directive or max-age value. When multiple valid headers in the same
// response disagree on max-age, includeSubDomains or preload, their tokens become conflicting so
// the disagreement survives sanitization.
func SanitizeHSTSHeaders(rawValues []string) []string {
	if len(rawValues) == 0 {
		return nil
	}
	tokens := make([]string, len(rawValues))
	var firstValid hstsPolicy
	hasValid := false
	validConflict := false
	for i, raw := range rawValues {
		token, policy := parseHSTS(raw)
		tokens[i] = token
		if token != HSTSTokenValid {
			continue
		}
		if !hasValid {
			firstValid, hasValid = policy, true
		} else if policy != firstValid {
			validConflict = true
		}
	}
	if validConflict {
		for i, token := range tokens {
			if token == HSTSTokenValid {
				tokens[i] = HSTSTokenConflicting
			}
		}
	}
	return tokens
}

func parseSetCookie(raw string) (cookieName, sanitized string, validPair bool) {
	pair, rest, hasRest := strings.Cut(raw, ";")
	name, _, hasEq := strings.Cut(pair, "=")
	cookieName = strings.TrimSpace(name)
	if !hasEq || cookieName == "" {
		return "", CookieTokenMalformed, false
	}
	var secure, httpOnly bool
	sameSite := ""
	for hasRest {
		var part string
		part, rest, hasRest = strings.Cut(rest, ";")
		attrName, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch strings.ToLower(strings.TrimSpace(attrName)) {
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
	return cookieName, strings.Join(out, ";"), true
}

// SanitizeSetCookie reduces one raw Set-Cookie value to the attributes the passive checks need,
// in a fixed order: "secure", "httponly", then "samesite=<class>". The cookie name, its value and
// every other attribute are dropped. A value lacking a valid name=value pair becomes "malformed".
func SanitizeSetCookie(raw string) string {
	_, sanitized, _ := parseSetCookie(raw)
	return sanitized
}

// SanitizeSetCookies reduces all raw Set-Cookie values of one response to the attribute vocabulary
// without keeping any cookie name, value or other attribute. When the same cookie name is set more
// than once in one response with different sanitized attributes, each line carries the conflicting
// token so the disagreement survives sanitization while keeping the attribute flags intact for
// passive checks.
func SanitizeSetCookies(rawValues []string) []string {
	if len(rawValues) == 0 {
		return nil
	}
	type parsedCookie struct {
		name      string
		sanitized string
		valid     bool
	}
	parsed := make([]parsedCookie, len(rawValues))
	firstByName := make(map[string]string, len(rawValues))
	conflictingName := map[string]bool{}
	for i, raw := range rawValues {
		name, sanitized, valid := parseSetCookie(raw)
		parsed[i] = parsedCookie{name: name, sanitized: sanitized, valid: valid}
		if !valid {
			continue
		}
		if prev, seen := firstByName[name]; !seen {
			firstByName[name] = sanitized
		} else if prev != sanitized {
			conflictingName[name] = true
		}
	}
	out := make([]string, len(rawValues))
	for i, c := range parsed {
		s := c.sanitized
		if c.valid && conflictingName[c.name] {
			if s == "" {
				s = CookieTokenConflicting
			} else {
				s += ";" + CookieTokenConflicting
			}
		}
		out[i] = s
	}
	return out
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

type sanitizedCookieLine struct {
	value    string
	hasColon bool
}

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
	var cookies []sanitizedCookieLine
	for _, header := range headers {
		name, value, hasColon := strings.Cut(header, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "strict-transport-security":
			hsts = append(hsts, strings.ToLower(strings.TrimSpace(value)))
		case "set-cookie":
			cookies = append(cookies, sanitizedCookieLine{
				value:    strings.ToLower(strings.TrimSpace(value)),
				hasColon: hasColon,
			})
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
	known := map[string]bool{}
	hasConflicting := false
	hasUnassessable := false
	for _, token := range tokens {
		switch token {
		case HSTSTokenValid, HSTSTokenDisabled, HSTSTokenMalformed:
			known[token] = true
		case HSTSTokenConflicting:
			hasConflicting = true
		default:
			hasUnassessable = true
		}
	}
	if hasConflicting || len(known) > 1 {
		return PolicyConflicting
	}
	if hasUnassessable {
		return PolicyUnassessable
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

func cookieStates(lines []sanitizedCookieLine) (PolicyState, map[PolicyState]int) {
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

func cookieState(line sanitizedCookieLine) PolicyState {
	if !line.hasColon {
		return PolicyUnassessable
	}
	if line.value == "" {
		return PolicyWeak
	}
	var secure, httpOnly, sameSitePresent bool
	var conflicting, malformed, unassessable bool
	sameSite := ""
	for _, part := range strings.Split(line.value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, value, hasValue := strings.Cut(part, "=")
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		switch name {
		case "secure":
			if hasValue {
				unassessable = true
			} else {
				secure = true
			}
		case "httponly":
			if hasValue {
				unassessable = true
			} else {
				httpOnly = true
			}
		case "samesite":
			if !hasValue {
				if sameSitePresent && sameSite != "" {
					unassessable = true
				}
				sameSitePresent = true
				continue
			}
			if sameSitePresent && sameSite == "" {
				unassessable = true
			}
			sameSitePresent = true
			if sameSite != "" && sameSite != value {
				sameSite = SameSiteConflicting
			} else {
				sameSite = value
			}
		case CookieTokenConflicting:
			if hasValue {
				unassessable = true
			} else {
				conflicting = true
			}
		case CookieTokenMalformed:
			if hasValue {
				unassessable = true
			} else {
				malformed = true
			}
		default:
			unassessable = true
		}
	}
	switch {
	case unassessable:
		return PolicyUnassessable
	case conflicting:
		return PolicyConflicting
	case malformed:
		return PolicyMalformed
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

// cookieMergePrecedence orders cookie states when merging records that have no CookieStates map.
var cookieMergePrecedence = []PolicyState{PolicyWeak, PolicyConflicting, PolicyMalformed, PolicyUnassessable, PolicySupported, PolicyAbsent, PolicyNotCaptured}

func normalizePolicyState(state PolicyState) PolicyState {
	switch state {
	case PolicyNotCaptured, PolicyNotApplicable, PolicyAbsent, PolicySupported, PolicyWeak, PolicyMalformed, PolicyConflicting, PolicyUnassessable:
		return state
	default:
		return PolicyUnassessable
	}
}

func clonePolicyRecord(record PolicyStatus) PolicyStatus {
	record.HSTS = normalizePolicyState(record.HSTS)
	record.Cookies = normalizePolicyState(record.Cookies)
	if len(record.CookieStates) == 0 {
		record.CookieStates = nil
		return record
	}
	counts := make(map[PolicyState]int, len(record.CookieStates))
	for state, n := range record.CookieStates {
		if n > 0 {
			counts[normalizePolicyState(state)] += n
		}
	}
	if len(counts) == 0 {
		record.CookieStates = nil
	} else {
		record.CookieStates = counts
	}
	return record
}

// SummarizePolicy merges the interpreted observations of each endpoint and sorts by endpoint, so a
// stored summary is identical across runs that recorded the same responses. A weak response is never
// hidden behind a supported one for the same endpoint: HSTS keeps the most limiting state and cookie
// counts are summed. Records without an endpoint (unparsable URL) have nothing to key on and stay apart.
func SummarizePolicy(records []PolicyStatus) []PolicyStatus {
	var out []PolicyStatus
	index := map[string]int{}
	for _, record := range records {
		cloned := clonePolicyRecord(record)
		i, ok := index[cloned.Endpoint]
		if cloned.Endpoint == "" || !ok {
			if cloned.Endpoint != "" {
				index[cloned.Endpoint] = len(out)
			}
			out = append(out, cloned)
			continue
		}
		out[i] = mergePolicy(out[i], cloned)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Endpoint < out[j].Endpoint })
	return out
}

func mergePolicy(a, b PolicyStatus) PolicyStatus {
	merged := PolicyStatus{Endpoint: a.Endpoint}
	ah, bh := normalizePolicyState(a.HSTS), normalizePolicyState(b.HSTS)
	merged.HSTS = PolicyUnassessable
	for _, state := range hstsMergePrecedence {
		if ah == state || bh == state {
			merged.HSTS = state
			break
		}
	}
	counts := map[PolicyState]int{}
	hasBareCookieState := false
	for _, record := range []PolicyStatus{a, b} {
		if len(record.CookieStates) == 0 {
			hasBareCookieState = true
			continue
		}
		for state, n := range record.CookieStates {
			if n > 0 {
				counts[normalizePolicyState(state)] += n
			}
		}
	}
	ac, bc := normalizePolicyState(a.Cookies), normalizePolicyState(b.Cookies)
	if len(counts) > 0 {
		merged.CookieStates = counts
		merged.Cookies = PolicyUnassessable
		for _, state := range cookiePrecedence {
			if counts[state] > 0 {
				merged.Cookies = state
				break
			}
		}
		if hasBareCookieState {
			merged.Cookies = pickCookieState(merged.Cookies, ac, bc)
		}
		return merged
	}
	merged.Cookies = pickCookieState(ac, bc)
	return merged
}

func pickCookieState(states ...PolicyState) PolicyState {
	for _, want := range cookieMergePrecedence {
		for _, s := range states {
			if s == want {
				return want
			}
		}
	}
	return PolicyUnassessable
}
