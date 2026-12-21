package sast

import (
	"regexp"
	"strings"
)

// genericCommandInjectionRe is the generic-command-injection-sink shape: a command execution API
// whose argument list carries concatenation, formatting, a request marker or shell=True.
var genericCommandInjectionRe = regexp.MustCompile(`(?i)(os\.system|subprocess\.(run|Popen|call|check_output)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|system|shell_exec|passthru)\s*\([^;\n]*(\+|%|\$\{|f["']|request\.|req\.|params\[|\$_(GET|POST|REQUEST)|shell\s*=\s*True)`)

// shellQuoteCallRe finds a Python shell-quoting call. shlex.quote and pipes.quote return one shell
// token the shell cannot split or expand; shlex.join quotes every element of a list.
var shellQuoteCallRe = regexp.MustCompile(`\b(?:shlex\.(?:quote|join)|pipes\.quote)\s*\(`)

// literalConcatRe joins two adjacent string literals, so a chain of literals and quoted operands
// collapses to one literal.
var literalConcatRe = regexp.MustCompile(`("[^"\n]*"|'[^'\n]*')\s*\+\s*("[^"\n]*"|'[^'\n]*')`)

// literalPercentRe is `"..." % ""`: a format string whose only argument is a quoted operand.
var literalPercentRe = regexp.MustCompile(`("[^"\n]*"|'[^'\n]*')\s*%\s*(""|'')`)

// fStringRe is a one-line f-string with either quote character.
var fStringRe = regexp.MustCompile(`\b[fF]("[^"\n]*"|'[^'\n]*')`)

// shellTrueRe is the shell=True keyword argument.
var shellTrueRe = regexp.MustCompile(`(?i)shell\s*=\s*True`)

// skipShellQuotedCommand keeps generic-command-injection-sink off a command whose every dynamic
// operand is passed through shlex.quote, shlex.join or pipes.quote. Each quoting call is replaced by
// an empty literal, adjacent literals are joined, and an f-string whose placeholders are all quoting
// calls becomes a literal. The line is skipped only when the rule no longer matches afterwards, so a
// quoted operand never hides an unquoted one next to it. shell=True is ignored only on a line that
// quotes something: a constant shell=True command without any quoting is reported as before.
func skipShellQuotedCommand(line string) bool {
	if commentOnlyLine(line) {
		return true
	}
	if !shellQuoteCallRe.MatchString(line) {
		return false
	}
	sanitized := replaceQuotedFStrings(line)
	sanitized = replaceShellQuoteCalls(sanitized)
	for {
		next := literalConcatRe.ReplaceAllString(sanitized, `""`)
		next = literalPercentRe.ReplaceAllString(next, `""`)
		if next == sanitized {
			break
		}
		sanitized = next
	}
	sanitized = shellTrueRe.ReplaceAllString(sanitized, "shell_quoted")
	return !genericCommandInjectionRe.MatchString(sanitized)
}

// replaceShellQuoteCalls replaces every shell-quoting call, with its balanced argument list, by an
// empty string literal. A call whose closing parenthesis is not on the line is left unchanged.
func replaceShellQuoteCalls(line string) string {
	var b strings.Builder
	rest := line
	for {
		loc := shellQuoteCallRe.FindStringIndex(rest)
		if loc == nil {
			b.WriteString(rest)
			return b.String()
		}
		end, ok := closingParen(rest, loc[1]-1)
		if !ok {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:loc[0]])
		b.WriteString(`""`)
		rest = rest[end+1:]
	}
}

// replaceQuotedFStrings turns an f-string into an empty literal when every placeholder in it is a
// single shell-quoting call. An f-string with any other placeholder is left as it is.
func replaceQuotedFStrings(line string) string {
	return fStringRe.ReplaceAllStringFunc(line, func(lit string) string {
		body := lit[2 : len(lit)-1]
		placeholders := 0
		for i := 0; i < len(body); i++ {
			switch body[i] {
			case '{':
				if i+1 < len(body) && body[i+1] == '{' {
					i++
					continue
				}
				end := strings.IndexByte(body[i:], '}')
				if end < 0 {
					return lit
				}
				expr := strings.TrimSpace(body[i+1 : i+end])
				if !quoteCallOnly(expr) {
					return lit
				}
				placeholders++
				i += end
			case '}':
				if i+1 < len(body) && body[i+1] == '}' {
					i++
				}
			}
		}
		if placeholders == 0 {
			return lit
		}
		return `""`
	})
}

// quoteCallOnly reports whether expr is exactly one shell-quoting call and nothing else.
func quoteCallOnly(expr string) bool {
	loc := shellQuoteCallRe.FindStringIndex(expr)
	if loc == nil || loc[0] != 0 {
		return false
	}
	end, ok := closingParen(expr, loc[1]-1)
	return ok && end == len(expr)-1
}

// closingParen returns the index of the parenthesis that closes the one at open, skipping string
// literals.
func closingParen(s string, open int) (int, bool) {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}
