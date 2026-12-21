package sast

import (
	"regexp"
	"strings"
)

// Python 3.9 added the usedforsecurity keyword to every hashlib constructor. Passing
// usedforsecurity=False declares the digest is not a security control (an ETag, a cache key, a
// content fingerprint), and FIPS-restricted interpreters only allow MD5 and SHA-1 when it is set.
// A weak-hash finding on such a call reports a decision the code already states in place.

// hashlibCallRe opens a hashlib constructor whose arguments may carry usedforsecurity.
var hashlibCallRe = regexp.MustCompile(`\bhashlib\.(?:md5|sha1|new)\s*\(`)

// notForSecurityRe is the keyword argument that declares a non-security digest.
var notForSecurityRe = regexp.MustCompile(`\busedforsecurity\s*=\s*False\b`)

// weakHashUseRe covers every weak-digest form the CWE-327 hash rules match. A line is exempt only
// when no such form is left once the calls that declare usedforsecurity=False are removed.
var weakHashUseRe = regexp.MustCompile(`(?i)(crypto/md5|crypto/sha1|\bhashlib\.(?:md5|sha1)\s*\(|hashlib\.new\s*\(\s*["'](?:md5|sha1)|md5\.new\(|sha1\.new\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|CryptoJS\.MD5)`)

// onlyNonSecurityHashlibCalls reports whether every weak-hash use on the line is a hashlib call
// that passes usedforsecurity=False. It removes each such call, arguments included, and checks
// that nothing weak remains, so a flagged call next to an unflagged one keeps the line reported.
// A call that continues on the next line is judged on the arguments this line holds; a keyword
// written only on a later line is not seen, which keeps the finding.
func onlyNonSecurityHashlibCalls(line string) bool {
	if !notForSecurityRe.MatchString(line) {
		return false
	}
	var kept strings.Builder
	removed := false
	rest := line
	for {
		loc := hashlibCallRe.FindStringIndex(rest)
		if loc == nil {
			kept.WriteString(rest)
			break
		}
		end := callArgumentsEnd(rest, loc[1])
		call := rest[loc[0]:end]
		if notForSecurityRe.MatchString(call[loc[1]-loc[0]:]) {
			kept.WriteString(rest[:loc[0]])
			kept.WriteByte(' ')
			removed = true
		} else {
			kept.WriteString(rest[:end])
		}
		rest = rest[end:]
	}
	return removed && !weakHashUseRe.MatchString(kept.String())
}

// callArgumentsEnd returns the index just past the parenthesis that closes the call whose
// opening parenthesis ends at open, or the end of the line when the call continues past it.
// Parentheses inside string literals are ignored.
func callArgumentsEnd(s string, open int) int {
	depth := 1
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// skipNonSecurityHash is the skip filter of the core weak-hash rules: it drops a line whose only
// weak digests are hashlib calls declared usedforsecurity=False.
func skipNonSecurityHash(line string) bool {
	return onlyNonSecurityHashlibCalls(line)
}

// skipPythonNonSecurityHash is the skip filter of the Python language-pack weak-hash rules. It
// keeps their comment-only filter and adds the usedforsecurity=False exemption.
func skipPythonNonSecurityHash(line string) bool {
	return commentOnlyLine(line) || onlyNonSecurityHashlibCalls(line)
}
