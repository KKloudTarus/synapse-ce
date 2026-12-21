package sast

import (
	"regexp"
	"strings"
)

// swiftBooleanPreferenceRe matches a UserDefaults write or an @AppStorage property whose stored value
// is a true/false literal. A flag such as "didShowPasswordHint" names a credential but holds none.
var swiftBooleanPreferenceRe = regexp.MustCompile(`\.set\s*\(\s*(?:true|false)\s*,|@AppStorage\s*\([^)\n]*\)\s*(?:(?:private|fileprivate|internal|public)\s+)?var\s+\w+\s*(?::\s*Bool\s*)?=\s*(?:true|false)\b`)

// skipSwiftBooleanPreference keeps the UserDefaults credential rule off comment lines and off
// preferences that can only store a boolean.
func skipSwiftBooleanPreference(line string) bool {
	return commentOnlyLine(line) || swiftBooleanPreferenceRe.MatchString(line)
}

// swiftCodeTokenRules are the Swift pack rules that name an API token (a CommonCrypto constant, a
// CryptoKit type, a Keychain class). They match only code: a string literal that mentions the token,
// such as a migration note or an error message, is not a call. The remaining swift- rules look INSIDE a
// literal (an interpolated SQL statement, an http:// URL, a UserDefaults key), so they keep the literal.
var swiftCodeTokenRules = map[string]bool{
	"swift-cryptokit-insecure-hash":    true,
	"swift-commoncrypto-weak-hash":     true,
	"swift-commoncrypto-weak-cipher":   true,
	"swift-commoncrypto-ecb":           true,
	"swift-server-trust-credential":    true,
	"swift-keychain-accessible-always": true,
}

// swiftRuleMatches evaluates a Swift pack rule on one line. Comments never count: a trailing `//`
// comment and an inline `/* */` block are removed first (commentOnlyLine already drops whole-line
// comments). Token rules additionally see the line with string literal contents blanked.
func swiftRuleMatches(r *rule, text string) bool {
	code, blanked := swiftLineViews(text)
	if swiftCodeTokenRules[r.id] {
		return r.re.MatchString(blanked) && !r.skip(code)
	}
	return r.re.MatchString(code) && !r.skip(code)
}

// swiftLineViews returns the line without comments, and the same text with every string literal's
// contents replaced by spaces (quotes kept, so column positions and literal boundaries survive). It is a
// single-line lexer: a `"""` multi-line literal or a `/*` block that spans lines is not tracked, which
// can only keep text that a full lexer would remove, never drop code.
func swiftLineViews(line string) (code, blanked string) {
	var c, b strings.Builder
	c.Grow(len(line))
	b.Grow(len(line))
	inString := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inString {
			c.WriteByte(ch)
			switch {
			case ch == '\\' && i+1 < len(line):
				c.WriteByte(line[i+1])
				b.WriteString("  ")
				i++
			case ch == '"':
				inString = false
				b.WriteByte(ch)
			default:
				b.WriteByte(' ')
			}
			continue
		}
		if ch == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				break
			}
			if line[i+1] == '*' {
				end := strings.Index(line[i+2:], "*/")
				if end < 0 {
					break
				}
				skip := end + 4
				c.WriteString(strings.Repeat(" ", skip))
				b.WriteString(strings.Repeat(" ", skip))
				i += skip - 1
				continue
			}
		}
		if ch == '"' {
			inString = true
		}
		c.WriteByte(ch)
		b.WriteByte(ch)
	}
	return c.String(), b.String()
}
