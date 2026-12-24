package secretscan

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	sensitiveKey = `(?:api[_-]?key|secret|token|passwd|password|access[_-]?key)[A-Za-z0-9_-]{0,32}`
	// wordpressKeyName is the set of key and salt constants in wp-config.php.
	wordpressKeyName = `(?:(?:secure_)?auth|logged_in|nonce)_(?:key|salt)`

	// assignedCredentialKey matches a credential-named key and its separator, up to the value.
	assignedCredentialKey = `(?:(?:(?:public|private|protected|friend|shared|static|readonly|writable|shadows|overrides|overridable|notinheritable|mustinherit)\s+)*(?:dim|const)\s+)?(?:\[\s*["']?)?` + sensitiveKey + `["']?[ \t]*\]?\$?[ \t]*(?:as[ \t]+[A-Za-z_][A-Za-z0-9_.]*)?[ \t]*["']?[ \t]*\]?[ \t]*[:=]=?\s*`
	// commentedCredentialKey is the same for a line that begins with a comment marker.
	commentedCredentialKey = `^[ \t]*(?:#|//|--|;)+[ \t]*["']?[A-Za-z0-9_.\-]{0,32}` + sensitiveKey + `["']?[ \t]*[:=]=?\s*`

	minAssignedEntropy = 3.5
	minAssignedValue   = 16
	maxAssignedValue   = 256  // also bounds the work per key on a hostile line
	maxSettingIndent   = 1024 // characters before a key with an unquoted value
)

var (
	// The first group is set for a credential name with an assignment, and not for the other keys.
	assignedKeyRe = regexp.MustCompile(`(?i)(` + assignedCredentialKey + `)` +
		`|\bdefine\(\s*["'](?:[A-Za-z0-9_]{0,32}` + sensitiveKey + `|` + wordpressKeyName + `)["']\s*,\s*` +
		`|\b` + wordpressKeyName + `["']?[ \t]*[:=]=?\s*` +
		// A lookup with a default value, such as os.environ.get('SECRET_KEY', '...').
		`|\(\s*["'][A-Za-z0-9_.-]{0,32}(?:` + sensitiveKey + `|` + wordpressKeyName + `|salt)["']\s*,\s*(?:(?:fallback|default(?:_?value)?)\s*=\s*)?` +
		`|salt["']?[ \t]*\]?[ \t]*[:=]=?\s*`)
	// credentialKeyRe tells a key that names a credential from a plain salt. A salt stored next to a password hash is
	// public, and it is hexadecimal or base64, so a plain salt counts only when its value has symbols.
	credentialKeyRe = regexp.MustCompile(`(?i)` + sensitiveKey + `|` + wordpressKeyName)
	commentedKeyRe  = regexp.MustCompile(`(?im)(` + commentedCredentialKey + `)`)

	// templateRe matches a substitution made at deploy or run time, and a value that is only a mask or a name in
	// brackets.
	templateRe = regexp.MustCompile(`[$#%]?\{\{.*?\}\}|[$#%]\{[^{}]*\}|\{[\w. -]*\}|<%.*?%>|\$\([^()]*\)|\$(?:env:)?[A-Za-z_]\w*` +
		`|%\(\w+\)[a-z]|%[-+#0-9.]*[sdvqxfgi]|^(?:%\w+%|@[\w.]+@|<[^<>]*>|\*+)$`)
	// notRandomValueRe matches structured values that change character class as often as a random one: a URL
	// or path, a date or its format, a regular expression, ciphertext or a vault reference, a password hash, a digest or
	// fingerprint, and a version or IP address.
	notRandomValueRe = regexp.MustCompile(`(?i)://|^(?:~|\$\w+|%\(\w+\)s|[a-z]:\\?)[/\\]|yyyy|hh:mm|%[ymdh][-:/]?%[ymdh]|a-z|0-9|\\[dws]|\(\?[:=!<ip]|^(?:enc[\[(]|(?:vault|arn|urn):)|(?:^|:)(?:\\?\$)+[0-9a-z-]{1,12}(?:\\?\$)+[./a-z0-9$\\=,+-]+[;)\]}]*$` +
		`|^\{[a-z0-9-]+\}|^(?:pbkdf2|scrypt|bcrypt|argon2|scram|md5|crypt)|sha-?[0-9]{1,3}[:$-]|[0-9]\.[0-9]+\.[0-9]|^[0-9]{4}-[0-9]{2}-[0-9]{2}[t ][0-9:.,+z -]*$|^(?:[0-9a-f]{2}[:-]){7}`)
	// passwordSymbolRe matches a symbol that addresses, paths, selectors and references do not use. The equals sign
	// covers a selector such as type!=name.
	passwordSymbolRe = regexp.MustCompile(`[\^*$~%+]|![^=]|!$`)
	wordRe           = regexp.MustCompile(`^(?:(?:[A-Z]?[a-z]{2,}|[A-Z]{2,})[0-9]*|[0-9]{4,})$`)
	// callValueRe matches an unquoted value that is a call or an index expression.
	callValueRe = regexp.MustCompile(`^[A-Za-z_][\w.]*(?:\(.*\)|\[.*\][\w.]*)[;,]?$`)
	// nextSettingRe matches the start of another setting on the same line, such as ,db.host=db1 or ;HttpOnly. A name
	// starts like a word, and a flag without a value consists of words, so that a random value is rarely cut.
	nextSettingRe = regexp.MustCompile(`[,;&](?:[A-Za-z][a-z]|[A-Z]{2})[\w.\[\]-]*=|[,;](?:[A-Za-z][a-z]|[A-Z]{2})[\w.\[\]-]*:` +
		`|[,;](?:[A-Z]?[a-z]{3,}|[A-Z]{4,})+(?:[,;]|$)`)
)

// assignsWordPressKey reports whether generic-secret reports a value on a line with a WordPress key. A long line
// holds other values as well, so it does not count.
func assignsWordPressKey(line string) bool {
	if len(line) > 2*maxAssignedValue || !hasAnyKeyword(line, []string{"auth_key", "auth_salt", "logged_in_", "nonce_"}) {
		return false
	}
	return slices.ContainsFunc(assignedValues(assignedKeyRe)("", line, false), func(v [2]int) bool {
		value := line[v[0]:v[1]]
		return shannon(value) >= minAssignedEntropy && !assignedValueNotCredential(value)
	})
}

// assignedValues returns a finder for the literals assigned to the keys that key matches.
func assignedValues(key *regexp.Regexp) func(rel, text string, decoded bool) [][2]int {
	return func(rel, text string, decoded bool) [][2]int {
		var out []assignedSpan
		var run plainRun
		plainEnd, otherEnd := 0, 0 // ends of the last plain value of an assignment and of another key
		for _, m := range key.FindAllStringSubmatchIndex(text, -1) {
			assignment := m[2] >= 0
			if m[0] < plainEnd || !assignment && m[0] < otherEnd {
				continue // a key inside a value that was already returned
			}
			inCall := text[m[0]] == '(' // the value is the second argument
			before := strings.TrimRight(text[m[0]:m[1]], " \t\r\n")
			gap := text[m[0]+len(before) : m[1]]
			saltOnly := !assignment && !credentialKeyRe.MatchString(before)
			compared := strings.HasSuffix(before, "==") // a comparison or a version pin, such as package==1.2
			if saltOnly && compared {
				continue
			}
			// An unquoted value on the next line is the next setting, not the value of an empty one.
			bare := !inCall && !compared && unquotedValueFile(rel) && !strings.Contains(gap, "\n") && startsSetting(text, m[0])
			start, end := literalAt(text, m[1], bare)
			value := text[start:end]
			plain := len(value) < minAssignedValue || len(value) > maxAssignedValue || !hasSymbol(value) || !randomSymbolValue(value) ||
				bare && (callValueRe.MatchString(value) || !hasSymbol(strings.TrimRight(value, ",;)]}\"'")))
			if plain {
				if saltOnly || inCall && !randomPlainValue(value) {
					continue
				}
				start, end = run.valueAt(text, m[1])
				if assignment {
					plainEnd = end
				} else {
					otherEnd = end
				}
			}
			if start < end {
				out = append(out, assignedSpan{start, end, assignment && plain})
			}
			if assignment && !plain {
				// The allow-list may drop the literal for a part that is not the credential, as in
				// password="...;host=db.example.com". The plain value at its start is reported then.
				if start, end = run.valueAt(text, m[1]); start < end {
					out = append(out, assignedSpan{start, end, false})
				}
			}
		}
		return assignmentsFirst(text, out, decoded)
	}
}

// assignedSpan is a value to report. It is certain when it is a plain value assigned to a credential name.
type assignedSpan struct {
	start, end int
	certain    bool
}

// assignmentsFirst puts the certain spans of a line before its other spans. A line gives one finding per rule, so a
// salt or a connection string must not take the place of the password next to it or inside it. Decoded text is
// reported as one line.
func assignmentsFirst(text string, spans []assignedSpan, decoded bool) [][2]int {
	out := make([][2]int, 0, len(spans))
	var others [][2]int
	for i, s := range spans {
		if i > 0 && !decoded && strings.Contains(text[spans[i-1].start:s.start], "\n") {
			out, others = append(out, others...), nil
		}
		if s.certain {
			out = append(out, [2]int{s.start, s.end})
		} else {
			others = append(others, [2]int{s.start, s.end})
		}
	}
	return append(out, others...)
}

// startsSetting reports whether a key at offset at begins a setting, rather than being part of a quoted string
// or of a value such as arn:aws:secretsmanager:region.
func startsSetting(text string, at int) bool {
	before := text[max(0, at-maxSettingIndent):at]
	line := strings.LastIndexByte(before, '\n')
	if line < 0 && at > maxSettingIndent {
		return false // generated text; looking further back for every key would be quadratic
	}
	before = before[line+1:]
	word := before[strings.LastIndexAny(before, " \t{,")+1:]
	return !strings.ContainsAny(word, ":=/\"'") && strings.Count(before, `"`)%2 == 0 && strings.Count(before, "'")%2 == 0
}

// plainRun is the last run of letters, digits and base64 punctuation that was read. Keys can stand inside one run,
// as in token=token=token=, so it is kept rather than read again for each of them.
type plainRun struct{ start, end int }

// valueAt returns the bounds of a value of letters, digits and base64 punctuation at offset at, quoted or not. The
// value must end at a real boundary, so a longer literal is not cut short.
func (r *plainRun) valueAt(text string, at int) (int, int) {
	start := at
	if start < len(text) && text[start] == '\\' {
		start++
	}
	if start < len(text) && (text[start] == '"' || text[start] == '\'') {
		start++
	}
	if start < r.start || start >= r.end {
		end := start
		for end < len(text) && (charClass(text[end]) != symbolChar || strings.IndexByte("/+=_-", text[end]) >= 0) {
			end++
		}
		*r = plainRun{start, end}
	}
	end := r.end
	bounded := end == len(text) || strings.IndexByte(" \t\r\n\f,;)]}\"'", text[end]) >= 0 ||
		strings.HasPrefix(text[end:], `\"`) || strings.HasPrefix(text[end:], `\'`)
	if end-start < minAssignedValue || !bounded {
		return at, at
	}
	return start, end
}

// literalAt returns the bounds of the literal at offset at: the text between matching quotes, or, when bare is
// set, the text up to the next whitespace or setting. It returns an empty range when there is no such literal.
func literalAt(text string, at int, bare bool) (int, int) {
	escaped := at < len(text) && text[at] == '\\' // a string inside JSON text: \"value\"
	open := at
	if escaped {
		open++
	}
	if open >= len(text) || text[open] != '"' && text[open] != '\'' {
		if !bare {
			return at, at
		}
		end := at
		for end < len(text) && end-at <= maxAssignedValue && strings.IndexByte(" \t\r\n", text[end]) < 0 {
			end++
		}
		if next := nextSettingRe.FindStringIndex(text[at:end]); next != nil {
			end = at + next[0]
		}
		return at, end
	}
	quote, start := text[open], open+1
	for i := start; i < len(text) && i-start <= maxAssignedValue; i++ {
		switch text[i] {
		case '\r', '\n':
			return at, at
		case '\\':
			if escaped && i+1 < len(text) && text[i+1] == quote {
				return start, i
			}
			i++
		case quote:
			if escaped {
				return at, at
			}
			if i > start && i+1 < len(text) && text[i+1] == quote {
				i++ // a doubled quote is a quote inside a YAML or VB string
				continue
			}
			return start, i
		}
	}
	return at, at
}

// unquotedValueFile reports whether an unquoted value in this file is a literal. In program source it is an
// expression, and minified source is as irregular as a password.
func unquotedValueFile(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch filepath.Ext(base) {
	case "", ".sh", ".bash", ".txt":
		return true
	}
	return strings.HasPrefix(base, ".") || strings.HasPrefix(base, "dockerfile") || isConfigFileName(rel)
}

// hasSymbol reports whether the value has a character that plainRun does not accept. A dot alone does
// not count: it separates the parts of a JWT, a host name, a version and a reference.
func hasSymbol(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; charClass(c) == symbolChar && strings.IndexByte("/+=_-.", c) < 0 {
			return true
		}
	}
	return false
}

// randomPlainValue reports whether a value without symbols looks generated. The second argument of a call is often a
// name, such as my-secret-1-v2, so the separators of a name do not count as changes.
func randomPlainValue(value string) bool {
	return !strings.Contains(value, ".") && !hasSymbol(value) && randomSymbolValue(strings.Map(func(r rune) rune {
		if strings.ContainsRune("/+=_-", r) {
			return -1
		}
		return r
	}, value))
}

const (
	lowerChar = iota
	upperChar
	digitChar
	symbolChar
)

func charClass(c byte) int {
	switch {
	case c >= 'a' && c <= 'z':
		return lowerChar
	case c >= 'A' && c <= 'Z':
		return upperChar
	case c >= '0' && c <= '9':
		return digitChar
	}
	return symbolChar
}

// randomSymbolValue reports whether a value with symbols looks generated. Entropy does not separate a random
// value from a sentence of the same length, but a random value changes character class at most positions,
// while words, paths and expressions keep it for several. An upper-to-lower change is not counted, because every
// CamelCase word has one.
func randomSymbolValue(value string) bool {
	if notRandomValueRe.MatchString(value) {
		return false
	}
	// Only the part outside templates can be a credential. A random value can hold a short "$x" by chance, so up
	// to a quarter of the value may look like one.
	if literal := templateRe.ReplaceAllString(value, ""); len(literal)*4 < len(value)*3 {
		value = literal
	}
	if len(value) < minAssignedValue {
		return false
	}
	var seen [4]bool
	changes := 0
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' || value[i] > '~' {
			return false
		}
		class := charClass(value[i])
		seen[class] = true
		if i > 0 {
			if prev := charClass(value[i-1]); prev != class && !(prev == upperChar && class == lowerChar) {
				changes++
			}
		}
	}
	switch {
	case !seen[lowerChar] && !seen[upperChar], mostlyWords(value):
		return false
	case strings.Contains(value, " "): // usually a sentence, so it needs more evidence
		return len(value) >= 32 && seen[digitChar] && changes*20 >= len(value)*9
	case !seen[digitChar]: // words joined by punctuation, unless it is mixed throughout
		return seen[lowerChar] && seen[upperChar] && changes*2 >= len(value)
	}
	return changes*10 >= len(value)*3
}

// mostlyWords reports whether at least half of the letters and digits of a value belong to words and numbers, as in
// registry1.corp:5000/app2:v3 or file:/run/secrets/db1. Its separators make such a value look irregular.
func mostlyWords(value string) bool {
	if passwordSymbolRe.MatchString(value) {
		return false
	}
	words, total := 0, 0
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r > '~' || charClass(byte(r)) == symbolChar }) {
		total += len(part)
		if wordRe.MatchString(part) {
			words += len(part)
		}
	}
	return words*2 >= total
}
