package sast

import (
	"path"
	"regexp"
	"strings"
)

// quotedOptionSinkRe is a command execution call whose argument list carries a shell-quoting call. It is
// the candidate shape of python-quoted-option-injection; quotedOptionInjection makes the decision.
var quotedOptionSinkRe = regexp.MustCompile(commandSinkCall + `[^;\n]*\b(?:shlex\.(?:quote|join)|pipes\.quote)\s*\(`)

// literalOnlyRe is an expression that is exactly one string literal.
var literalOnlyRe = regexp.MustCompile(`^\s*("[^"\n]*"|'[^'\n]*')\s*$`)

// fixedPrefixRe is an expression that starts with a constant that cannot begin an option: a non-empty
// string literal joined with `+`, or an f-string whose text starts before any placeholder. The first
// character may not be a dash, whitespace or a backslash.
var fixedPrefixRe = regexp.MustCompile(`^(?:"[^-"\\\s][^"\n]*"|'[^-'\\\s][^'\n]*')\s*\+|^[fF](?:"[^-{"\\\s]|'[^-{'\\\s])`)

// alternativeValueRe is a conditional or boolean expression outside string literals: `x if c else y`,
// `x or y` and `x and y` can evaluate to an operand that is not behind the fixed prefix.
var alternativeValueRe = regexp.MustCompile(`\b(?:if|or|and)\b`)

// prefixShapeRe is the fixed-prefix shape once string literals are blanked: the prefix literal is the
// whole value or is joined with `+`, so no slice or method call on it can remove the prefix.
var prefixShapeRe = regexp.MustCompile(`^[fF]?""\s*(?:\+|$)`)

// literalSpace stands in for whitespace inside one quoted word, so a constant element such as
// shlex.quote("a b") stays one word when the command text is split.
const literalSpace = "\x01"

// skipUnlessQuotedOption keeps python-quoted-option-injection off every line except one where a quoted,
// non-constant value reaches a position its program still parses as an option.
func skipUnlessQuotedOption(line string) bool {
	return !quotedOptionInjection(line)
}

// quotedOptionInjection reports argument injection (CWE-88) that shell quoting does not prevent.
// shlex.quote, pipes.quote and shlex.join stop the shell from splitting or expanding a value, but the
// program still receives the value as one argument, and a value such as `--upload-pack=...` is read as
// an option. The line is reported when a quoted, non-constant value stands alone as an argument of a
// plain command, before any `--`, and is not the value of the option just before it.
//
// A line generic-command-injection-sink already reports as CWE-78 is left to that rule, so the runner,
// interpreter and code-option decisions stay where they are and a site is not reported twice.
func quotedOptionInjection(line string) bool {
	if commentOnlyLine(line) || !shellQuoteCallRe.MatchString(line) {
		return false
	}
	if genericCommandInjectionRe.MatchString(line) && !skipShellQuotedCommand(line) {
		return false
	}
	s := replaceQuoteCallsByTaint(replaceQuotedFStrings(line))
	if literalHasNestedQuoting(s) {
		return false
	}
	s = collapseCommandLiterals(s)
	for _, loc := range commandSinkCallRe.FindAllStringIndex(s, -1) {
		m := firstArgLiteralRe.FindStringSubmatch(s[loc[1]:])
		if m != nil && quotedOperandParsedAsOption(m[1][1:len(m[1])-1]) {
			return true
		}
	}
	return false
}

// quotedOperandParsedAsOption reports whether a quoted operand in the command text cmd is an argument a
// program parses as an option: a word that is the quoted operand alone, after the command word, before a
// `--` that ends option parsing, and not following an option that takes it as its value. A fixed prefix
// on the word (`./`, `/srv/`, `--name=`) means the argument cannot start with a dash, and the command
// word itself is the command-injection rule's concern.
func quotedOperandParsedAsOption(cmd string) bool {
	cmd = shellDupRedirectRe.ReplaceAllString(strings.ReplaceAll(cmd, "&>", ">"), " ")
	segments := strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(";&|()\n", r) })
	for _, segment := range segments {
		words := strings.Fields(segment)
		i := 0
		for i < len(words) && (shellPrefixWordRe.MatchString(words[i]) || shellReservedWords[words[i]]) {
			if shellBareRedirectRe.MatchString(words[i]) {
				i++
			}
			i++
		}
		if i >= len(words) || strings.Contains(words[i], quotedOperand) {
			continue
		}
		if path.Base(words[i]) == "echo" {
			continue // its options only change how the text is printed
		}
		prev := ""
		for j := i + 1; j < len(words); j++ {
			w := words[j]
			if w == "--" {
				break // every later word is an operand
			}
			if shellBareRedirectRe.MatchString(w) {
				j++ // the redirection target is not an argument
				prev = ""
				continue
			}
			if shellPrefixWordRe.MatchString(w) && !shellAssignmentRe.MatchString(w) {
				prev = ""
				continue // an attached redirection such as >out.log
			}
			if w == quotedOperand && !optionTakesValue(prev) {
				return true
			}
			prev = w
		}
	}
	return false
}

// optionTakesValue reports whether word is an option that may take the next word as its value: a short
// or long option without an attached `=value`. Whether a given option takes a value depends on the
// program, so any such option is read as taking one, which keeps `tar -f <quoted>` unreported.
func optionTakesValue(word string) bool {
	return strings.HasPrefix(word, "-") && word != "-" && word != "--" &&
		!strings.Contains(word, "=") && !strings.Contains(word, quotedOperand)
}

// replaceQuoteCallsByTaint rewrites each shell-quoting call as a literal for the command text. A call
// on a constant string literal becomes that constant; a call on anything else becomes the quoted-operand
// marker, which stands for a value the caller does not control. shlex.join on a list or tuple literal
// becomes its elements joined by spaces, each element rewritten the same way. A call whose argument
// cannot be read this way, whose closing parenthesis is not on the line, or whose result is sliced or
// has a method called on it is left as it is, so no literal command text forms and nothing is reported.
func replaceQuoteCallsByTaint(line string) string {
	return rewriteQuoteCalls(line, false)
}

// expandShellJoinLists rewrites only shlex.join calls on a list or tuple literal, as
// replaceQuoteCallsByTaint does, and leaves every other quoting call for replaceShellQuoteCalls. The
// command-injection skip then judges each joined element by its own position instead of reading the
// whole joined command as one quoted command word.
func expandShellJoinLists(line string) string {
	return rewriteQuoteCalls(line, true)
}

func rewriteQuoteCalls(line string, joinOnly bool) string {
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
		arg := rest[loc[1]:end]
		join := strings.HasPrefix(rest[loc[0]:], "shlex.join")
		word, ok := quotedCallWords(join, arg)
		after := strings.TrimLeft(rest[end+1:], " \t")
		if !ok || (joinOnly && !join) || strings.HasPrefix(after, "[") || strings.HasPrefix(after, ".") {
			b.WriteString(rest[:end+1])
		} else {
			b.WriteString(rest[:loc[0]])
			b.WriteString(`"` + word + `"`)
		}
		rest = rest[end+1:]
	}
}

// quotedCallWords returns the command-text words one shell-quoting call stands for.
func quotedCallWords(join bool, arg string) (string, bool) {
	if !join {
		return taintWord(arg)
	}
	arg = strings.TrimSpace(arg)
	if len(arg) < 2 || !((arg[0] == '[' && arg[len(arg)-1] == ']') || (arg[0] == '(' && arg[len(arg)-1] == ')')) {
		return "", false
	}
	elements := splitCommaOutsideLiterals(arg[1 : len(arg)-1])
	words := make([]string, 0, len(elements))
	for _, e := range elements {
		if strings.TrimSpace(e) == "" {
			continue // a trailing comma
		}
		w, ok := taintWord(e)
		if !ok {
			return "", false
		}
		words = append(words, w)
	}
	if len(words) == 0 {
		return "", false
	}
	return strings.Join(words, " "), true
}

// taintWord turns one quoted value into a command-text word: a string literal becomes its constant text
// as one word, a value with a fixed prefix becomes the marker behind that prefix, and any other
// expression becomes the quoted-operand marker. A starred element of unknown
// length cannot be placed, so it is refused.
func taintWord(expr string) (string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" || strings.HasPrefix(expr, "*") {
		return "", false
	}
	if m := literalOnlyRe.FindStringSubmatch(expr); m != nil {
		body := m[1][1 : len(m[1])-1]
		if body == "" {
			return literalSpace, true
		}
		return strings.Join(strings.Fields(body), literalSpace), true
	}
	blank := stringLiteralRe.ReplaceAllString(expr, `""`)
	if fixedPrefixRe.MatchString(expr) && prefixShapeRe.MatchString(blank) && !alternativeValueRe.MatchString(blank) {
		return "_" + quotedOperand, true // still a quoted value, but it cannot start with a dash
	}
	return quotedOperand, true
}

// splitCommaOutsideLiterals splits s on commas outside string literals and brackets.
func splitCommaOutsideLiterals(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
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
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}
