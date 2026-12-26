package secretscan

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const dockerRegistryAuthRule = "docker-registry-auth"

var (
	// dockerRegistriesRe finds the object that maps a registry to its login: the "auths" member of config.json,
	// or the value of a .dockercfg key in a Kubernetes manifest. Quotes may be escaped, as in JSON text that is
	// stored inside a JSON string.
	dockerRegistriesRe = regexp.MustCompile(`(?:"auths\\*"|\.dockercfg\\*["']?)\s*:\s*(?:[|>][0-9+-]*\s*)?["']?\{`)
	dockerAuthValueRe  = regexp.MustCompile(`"auth\\*"\s*:\s*\\*"((?:[^"\\\s]|\\/)+)\\*"`)
	// wrappedPullSecretRe finds a pull secret whose base64 value is a YAML block of several lines.
	wrappedPullSecretRe = regexp.MustCompile(`\.docker(?:configjson|cfg)["']?[ \t]*:[ \t]*[|>][0-9+-]*[ \t]*\r?\n((?:[ \t]*[A-Za-z0-9+/]+={0,2}[ \t]*\r?(?:\n|\z))+)`)
)

// registryAuth is one registry login: the span of its auth value, the object it sits in, and the password that
// the value encodes. A placeholder login is not reported.
type registryAuth struct {
	start, end           int
	scopeStart, scopeEnd int
	password             string
	placeholder          bool
}

// registryAuths returns the registry logins in a Docker configuration. decoded marks text that was itself
// base64, where the file name says nothing about the format.
func registryAuths(rel, text string, decoded bool) []registryAuth {
	if !strings.Contains(text, `"auth`) {
		return nil
	}
	var out []registryAuth
	next := 0
	add := func(at int) {
		if at < next || len(out) >= maxFindings {
			return // inside an object that was already read, or past what a scan can report
		}
		// The rest of the text is searched when the object is not valid JSON, for example inside a JSON string.
		// There a value counts only when it decodes to a login.
		end, valid := len(text), false
		var object json.RawMessage
		dec := json.NewDecoder(strings.NewReader(text[at:]))
		if dec.Decode(&object) == nil {
			end, valid = at+int(dec.InputOffset()), true
		}
		next = end
		for _, m := range dockerAuthValueRe.FindAllStringSubmatchIndex(text[at:end], maxFindings) {
			start, stop := at+m[2], at+m[3]
			if auth, ok := parseRegistryAuth(text[start:stop], valid); ok {
				auth.start, auth.end, auth.scopeStart, auth.scopeEnd = start, stop, at, end
				out = append(out, auth)
			}
		}
	}
	// A .dockercfg file is the registry object itself.
	if decoded || strings.EqualFold(filepath.Base(rel), ".dockercfg") {
		var registries map[string]struct {
			Auth string `json:"auth"`
		}
		if json.Unmarshal([]byte(text), &registries) == nil {
			for _, r := range registries {
				if r.Auth != "" {
					add(strings.IndexByte(text, '{'))
					break
				}
			}
		}
	}
	for _, m := range dockerRegistriesRe.FindAllStringIndex(text, -1) {
		add(m[1] - 1)
	}
	return out
}

// parseRegistryAuth decodes an auth value, base64 of "user:password". anyValue also accepts a value that does not
// decode to that form.
func parseRegistryAuth(value string, anyValue bool) (registryAuth, bool) {
	raw, ok := decodeBase64Token(strings.ReplaceAll(value, `\/`, `/`))
	if !ok {
		return registryAuth{}, false
	}
	text := string(raw)
	printable := utf8.ValidString(text) && strings.IndexFunc(text, unicode.IsControl) < 0
	user, password, found := strings.Cut(text, ":")
	if printable && found {
		placeholder := templateRe.ReplaceAllString(password, "") == "" || matchesAny(placeholderAllow, password) ||
			placeholderWords[strings.ToLower(user)] && placeholderWords[strings.ToLower(password)]
		if placeholder && len(user) >= minAssignedValue && strings.ContainsAny(user, "0123456789") {
			return registryAuth{}, false // some registries take a token as the user name, so other rules decide
		}
		return registryAuth{password: password, placeholder: placeholder}, true
	}
	if !anyValue || placeholderWords[strings.ToLower(text)] || matchesAny(placeholderAllow, text) {
		return registryAuth{}, false
	}
	// A word such as "base64string" is valid base64 too, but it decodes to noise.
	mixed := strings.ContainsAny(value, "0123456789") && strings.ToLower(value) != value && strings.ToUpper(value) != value
	return registryAuth{}, printable || mixed
}

// registryAuthDecides reports whether docker-registry-auth already decided on a match of a generic rule: the auth
// value itself, or the same password in a neighbouring "password" member.
func registryAuthDecides(auths []registryAuth, start, end int, secret string) bool {
	if len(auths) == 0 {
		return false
	}
	secret = jsonText(secret)
	for _, a := range auths {
		if start >= a.start && end <= a.end {
			return true
		}
		if !a.placeholder && start >= a.scopeStart && end <= a.scopeEnd && secret == a.password {
			return true
		}
	}
	return false
}

// registryAuthLogin reports whether the token at start is the auth value of a login that docker-registry-auth
// reports.
func registryAuthLogin(auths []registryAuth, start, end int) bool {
	return slices.ContainsFunc(auths, func(a registryAuth) bool {
		return !a.placeholder && start >= a.start && end <= a.end
	})
}

// jsonText undoes the escapes of a JSON string body.
func jsonText(s string) string {
	var out string
	if json.Unmarshal([]byte(`"`+s+`"`), &out) != nil {
		return s
	}
	return out
}

// encodesRegistryAuth reports whether a base64 value is a Docker configuration with a registry login, which the
// decode pass reports.
func encodesRegistryAuth(value string) bool {
	raw, ok := decodeBase64Token(value)
	return ok && len(registryAuths("", string(raw), true)) > 0
}

type wrappedValue struct {
	start, end int
	token      string
}

// wrappedPullSecrets returns the pull secrets that are wrapped over several lines, joined into one token.
func wrappedPullSecrets(text string) []wrappedValue {
	if !strings.Contains(text, ".docker") {
		return nil
	}
	var out []wrappedValue
	size := 0
	for _, m := range wrappedPullSecretRe.FindAllStringSubmatchIndex(text, maxDecodeTokensPerFile) {
		token := strings.Join(strings.Fields(text[m[2]:m[3]]), "")
		// What the decode pass would not read must stay visible to the other rules.
		if size += len(token); len(token) > maxEncodedTokenLen || size > maxDecodedBytesPerFile {
			continue
		}
		if encodesRegistryAuth(token) {
			out = append(out, wrappedValue{start: m[2], end: m[3], token: token})
		}
	}
	return out
}

// registryAuthSpans is the finder of docker-registry-auth. A line gets one finding, so it returns the first login
// of each line; a generated file can hold thousands on one.
func registryAuthSpans(rel, text string, decoded bool) [][2]int {
	var out [][2]int
	last := -1
	for _, a := range registryAuths(rel, text, decoded) {
		if a.placeholder || last >= 0 && !strings.Contains(text[last:a.start], "\n") {
			continue
		}
		last = a.start
		out = append(out, [2]int{a.start, a.end})
	}
	return out
}
