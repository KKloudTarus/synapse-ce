package sast

import (
	"path"
	"regexp"
	"strings"
)

// commandSinkCall is a command execution API of generic-command-injection-sink, up to the opening
// parenthesis of its argument list.
const commandSinkCall = `(?i)(os\.system|subprocess\.(run|Popen|call|check_output)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|system|shell_exec|passthru)\s*\(`

// genericCommandInjectionRe is the generic-command-injection-sink shape: a command execution API
// whose argument list carries concatenation, formatting, a request marker or shell=True.
var genericCommandInjectionRe = regexp.MustCompile(commandSinkCall + `[^;\n]*(\+|%|\$\{|f["']|request\.|req\.|params\[|\$_(GET|POST|REQUEST)|shell\s*=\s*True)`)

// commandSinkCallRe finds each command execution call on a line.
var commandSinkCallRe = regexp.MustCompile(commandSinkCall)

// shellQuoteCallRe finds a Python shell-quoting call. shlex.quote and pipes.quote return one shell
// token the shell cannot split or expand; shlex.join quotes every element of a list.
var shellQuoteCallRe = regexp.MustCompile(`\b(?:shlex\.(?:quote|join)|pipes\.quote)\s*\(`)

// quotedOperand stands in for a shell-quoted value while the command text is rebuilt.
const quotedOperand = "\x00"

// stringLiteralRe is a one-line string literal with either quote character.
var stringLiteralRe = regexp.MustCompile(`"[^"\n]*"|'[^'\n]*'`)

// literalConcatRe joins two adjacent string literals, so a chain of literals and quoted operands
// collapses to one literal.
var literalConcatRe = regexp.MustCompile(`("[^"\n]*"|'[^'\n]*')\s*\+\s*("[^"\n]*"|'[^'\n]*')`)

// literalPercentRe is `"..." % <quoted operand>`: a format string whose only argument is quoted.
var literalPercentRe = regexp.MustCompile(`("[^"\n]*"|'[^'\n]*')\s*%\s*"\x00"`)

// firstArgLiteralRe is an argument list whose first argument is exactly one string literal.
var firstArgLiteralRe = regexp.MustCompile(`^\s*("[^"\n]*"|'[^'\n]*')\s*[,)]`)

// fStringRe is a one-line f-string with either quote character.
var fStringRe = regexp.MustCompile(`\b[fF]("[^"\n]*"|'[^'\n]*')`)

// shellTrueRe is the shell=True keyword argument.
var shellTrueRe = regexp.MustCompile(`(?i)shell\s*=\s*True`)

// shellRunnerWords run their argument as a command or hand it to a shell that parses it again, so
// a quoted value after one of them is code, not data.
var shellRunnerWords = map[string]bool{
	"eval": true, "exec": true, "command": true, "builtin": true, "source": true, ".": true, "ssh": true,
	"su": true, "sudo": true, "doas": true, "pkexec": true, "runuser": true, "chroot": true, "env": true,
	"xargs": true, "nohup": true, "nice": true, "ionice": true, "timeout": true, "time": true,
	"watch": true, "setsid": true, "stdbuf": true, "taskset": true, "script": true, "parallel": true,
}

// shellInterpreterRe is a shell or language interpreter: a quoted value it receives is a script or
// program text, so it is code whatever its position.
var shellInterpreterRe = regexp.MustCompile(`^(?:sh|bash|dash|zsh|ksh|mksh|ash|csh|tcsh|fish|busybox|rbash|` +
	`python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|irb|node(?:js)?|deno|bun|php[0-9.]*|lua[0-9.]*|luajit|` +
	`tclsh[0-9.]*|wish|expect|awk|gawk|mawk|nawk|sed|gsed|pwsh|powershell|osascript|rscript|groovy|jshell|` +
	`cmd|cmd\.exe)$`)

// shellCodeFlagRe is a flag whose value or following arguments are run as code: `-c`, `-lc`, `-ec`
// (shells), `-e`, `-ne`, `-E` (perl, ruby, node, rsync), find's `-exec`/`-ok`, and `--rsh`.
var shellCodeFlagRe = regexp.MustCompile(`^(?:-[A-Za-z]*[ceE]|-exec(?:dir)?|-ok(?:dir)?|--(?:rsh|command|eval|exec)(?:=.*)?)$`)

// shellPrefixWordRe is a word that precedes the command word without being it: a `VAR=value`
// assignment or a redirection.
var shellPrefixWordRe = regexp.MustCompile(`^(?:\w+=|[0-9]*[<>])`)

// shellBareRedirectRe is a redirection operator written apart from its target, which is the next word.
var shellBareRedirectRe = regexp.MustCompile(`^[0-9]*(?:[<>]+)$`)

// skipShellQuotedCommand keeps generic-command-injection-sink off a command whose every dynamic
// operand is passed through shlex.quote, shlex.join or pipes.quote. The command must be one literal
// command text once the quoted operands are put in place, with each quoted operand an argument of a
// plain command: not the command word, not inside another quote, backtick or substitution, and not
// in a command that runs code (a shell or interpreter, a code-taking flag such as -c, -e or -exec, or
// a runner such as eval, ssh or sudo). The rule is then
// re-checked with the literal text removed, so an unquoted operand on the same line is still
// reported, and shell=True is ignored only for such a command.
func skipShellQuotedCommand(line string) bool {
	if commentOnlyLine(line) {
		return true
	}
	if !shellQuoteCallRe.MatchString(line) {
		return false
	}
	s := replaceShellQuoteCalls(replaceQuotedFStrings(line))
	// A quote, backtick or backslash in the command text can place the quoted value inside another
	// quoting context, where "'$(id)'" is expanded again.
	for _, lit := range stringLiteralRe.FindAllString(s, -1) {
		if strings.ContainsAny(lit[1:len(lit)-1], "'\"`\\") {
			return false
		}
	}
	for {
		next := literalConcatRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := literalConcatRe.FindStringSubmatch(m)
			return `"` + sub[1][1:len(sub[1])-1] + sub[2][1:len(sub[2])-1] + `"`
		})
		next = literalPercentRe.ReplaceAllStringFunc(next, func(m string) string {
			format := literalPercentRe.FindStringSubmatch(m)[1]
			body := format[1 : len(format)-1]
			if strings.Count(body, "%") != 1 || !strings.Contains(body, "%s") {
				return m
			}
			return `"` + strings.Replace(body, "%s", quotedOperand, 1) + `"`
		})
		if next == s {
			break
		}
		s = next
	}
	sinks := commandSinkCallRe.FindAllStringIndex(s, -1)
	if len(sinks) == 0 {
		return false
	}
	for _, loc := range sinks {
		m := firstArgLiteralRe.FindStringSubmatch(s[loc[1]:])
		if m == nil || !quotedOperandsAreData(m[1][1:len(m[1])-1]) {
			return false
		}
	}
	s = stringLiteralRe.ReplaceAllString(s, `""`)
	s = shellTrueRe.ReplaceAllString(s, "shell_quoted")
	return !genericCommandInjectionRe.MatchString(s)
}

// quotedOperandsAreData reports whether every quoted operand in the command text cmd is an argument
// of a plain command. cmd must hold at least one quoted operand; a constant command keeps the rule's
// shell=True behaviour.
func quotedOperandsAreData(cmd string) bool {
	if !strings.Contains(cmd, quotedOperand) {
		return false
	}
	segments := strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(";&|()\n", r) })
	for _, segment := range segments {
		words := strings.Fields(segment)
		// Assignments and redirections come before the command word.
		i := 0
		for i < len(words) && shellPrefixWordRe.MatchString(words[i]) {
			if shellBareRedirectRe.MatchString(words[i]) {
				i++
			}
			i++
		}
		if i >= len(words) {
			if strings.Contains(segment, quotedOperand) {
				return false // no command word to judge the quoted value by
			}
			continue
		}
		if strings.Contains(words[i], quotedOperand) {
			return false
		}
		for _, w := range words[i:] {
			bare := strings.ReplaceAll(w, quotedOperand, "")
			if bare == "" {
				continue // the quoted value alone
			}
			name := strings.ToLower(path.Base(bare))
			if shellRunnerWords[name] || shellInterpreterRe.MatchString(name) || shellCodeFlagRe.MatchString(bare) {
				return false
			}
		}
	}
	return true
}

// replaceShellQuoteCalls replaces every shell-quoting call, with its balanced argument list, by a
// quoted-operand literal. A call whose closing parenthesis is not on the line, or whose result is
// sliced or has a method called on it (which can strip the quoting), is left unchanged.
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
		if after := strings.TrimLeft(rest[end+1:], " \t"); strings.HasPrefix(after, "[") || strings.HasPrefix(after, ".") {
			b.WriteString(rest[:end+1])
		} else {
			b.WriteString(rest[:loc[0]])
			b.WriteString(`"` + quotedOperand + `"`)
		}
		rest = rest[end+1:]
	}
}

// replaceQuotedFStrings turns an f-string into a plain literal, each placeholder replaced by a
// quoted operand, when every placeholder in it is a single shell-quoting call. An f-string with any
// other placeholder is left as it is.
func replaceQuotedFStrings(line string) string {
	return fStringRe.ReplaceAllStringFunc(line, func(lit string) string {
		delim, body := lit[1:2], lit[2:len(lit)-1]
		var out strings.Builder
		placeholders := 0
		for i := 0; i < len(body); i++ {
			switch body[i] {
			case '{':
				if i+1 < len(body) && body[i+1] == '{' {
					out.WriteString("{{")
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
				out.WriteString(quotedOperand)
				placeholders++
				i += end
			default:
				out.WriteByte(body[i])
			}
		}
		if placeholders == 0 {
			return lit
		}
		return delim + out.String() + delim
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
