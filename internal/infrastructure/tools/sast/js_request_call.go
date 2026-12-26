package sast

import (
	"fmt"
	"regexp"
	"strings"
)

// jsRequestCallPattern matches the JavaScript request calls whose argument order is known. Group 1 is the
// axios method.
var jsRequestCallPattern = regexp.MustCompile(`(?:^|[^.\w$])(?:fetch|axios\.(get|post|put|request))\s*\(`)

// jsOutboundCallPattern matches any call that looks like a request, known or not.
var jsOutboundCallPattern = regexp.MustCompile(`(?i)(?:fetch|axios|http|request|got)[\w$]*(?:\??\.\w+)*\s*\(`)

// jsRequestOptionPattern matches the option that holds the address or the body, written out or in short
// form. Group 1 is its name. Other options stay as they are, because some (baseURL, proxy) redirect the request.
var jsRequestOptionPattern = regexp.MustCompile(`^\s*["']?(url|body|data)["']?\s*(?::|$)`)

// jsFunctionPattern matches the start of a function or an arrow function. Groups 1 to 3 hold the
// parameters.
var jsFunctionPattern = regexp.MustCompile(`\bfunction\b[^()]*\(([^()]*)\)|(?:^|[^\w$.])(?:\(([^()]*)\)|([\w$]+))\s*=>`)

var jsParameterPattern = regexp.MustCompile(`^\s*([\w$]+)`)

var jsNamePattern = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// jsBindingFormat matches code that gives a name another value: an assignment, a loop variable, a
// destructuring pattern, or a parameter.
const jsBindingFormat = `(?:^|[^.\w$])%[1]s\s*(?:[-+*/%%&|^?<>]{0,3}=(?:[^=>]|$)|=>|(?:of|in)\b|[^()]*\)\s*=>|[^()=]*[}\]]\s*=[^=>])|\b(?:function|catch)\b[^()]*\([^()]*%[1]s`

// jsRequestAddress returns the address expression of the request call on line, and text, which is line
// without the words that cannot decide where the request goes: the request body, the parameters of
// callbacks after the call, which hide outer variables of the same name, and a trailing comment. Operators
// and brackets stay, so text keeps the operands and offsets of line. It reports false when line holds no
// known request call, several requests, a new value for a name in the address, or code that this reader does
// not follow; every value on the line then counts.
func jsRequestAddress(line string) (address, text string, ok bool) {
	masked, ok := maskJSText(line)
	if !ok {
		return "", "", false
	}
	call := jsRequestCallPattern.FindStringSubmatchIndex(masked)
	if call == nil || len(jsOutboundCallPattern.FindAllStringIndex(masked, 2)) != 1 {
		return "", "", false
	}
	out := []byte(line)
	blank := func(start, end int) {
		for i := start; i < end; i++ {
			if variableIdentifierByte(out[i]) {
				out[i] = ' '
			}
		}
	}
	blank(len(strings.TrimRight(masked, " ")), len(line))

	method, bodyOption := "fetch", "body"
	if call[2] >= 0 {
		method, bodyOption = masked[call[2]:call[3]], "data"
	}
	args, end := jsBracketParts(masked, call[1])
	address = masked[args[0][0]:args[0][1]]
	first := strings.TrimSpace(address)
	if strings.HasPrefix(first, "...") {
		return "", "", false // the position of the other arguments is unknown
	}
	if strings.HasPrefix(first, "{") {
		address = "" // the url option holds it
	}
	if method == "post" || method == "put" {
		if len(args) > 1 && plainJSBody(masked[args[1][0]:args[1][1]]) {
			blank(args[1][0], args[1][1])
		}
	} else {
		for i, arg := range args {
			object := masked[arg[0]:arg[1]]
			if !strings.HasPrefix(strings.TrimSpace(object), "{") {
				continue
			}
			options, closeAt := jsBracketParts(masked, arg[0]+strings.Index(object, "{")+1)
			// A property or other expression after the literal can supply a different configuration.
			// Only a separate options argument may continue after the line break.
			if closeAt == len(masked) && i == 0 {
				return "", "", false
			}
			if closeAt < arg[1] && strings.TrimSpace(masked[closeAt+1:arg[1]]) != "" {
				return "", "", false
			}
			for _, option := range options {
				m, value := jsRequestOptionPattern.FindStringSubmatch(line[option[0]:option[1]]), masked[option[0]:option[1]]
				switch {
				case m == nil:
				case m[1] == "url" && i == 0:
					address = value
				case m[1] == bodyOption && plainJSBody(value):
					blank(option[0], option[1])
				}
			}
		}
	}
	for _, name := range jsNamePattern.FindAllString(address, -1) {
		if regexp.MustCompile(fmt.Sprintf(jsBindingFormat, regexp.QuoteMeta(name))).MatchString(masked[:call[0]]) {
			return "", "", false
		}
	}

	for _, fn := range jsFunctionPattern.FindAllStringSubmatchIndex(masked[end:], -1) {
		params := ""
		for group := 2; group < len(fn); group += 2 {
			if fn[group] >= 0 {
				params = masked[end+fn[group] : end+fn[group+1]]
			}
		}
		start, stop := end+fn[0], jsFunctionEnd(masked, end+fn[1])
		for _, name := range jsParameterNames(params) {
			for i := start; i < stop; i++ {
				if strings.HasPrefix(line[i:stop], name) && !variableIdentifierByte(line[i-1]) &&
					(i+len(name) == len(line) || !variableIdentifierByte(line[i+len(name)])) {
					blank(i, i+len(name))
				}
			}
		}
	}
	return address, string(out), true
}

// maskJSText replaces a template's opening backtick with a quote. A preceding
// name or indexed property can invoke a tag even without parentheses.
var jsTemplateTagPattern = regexp.MustCompile(`[\pL\pM\pN_$\]][\s\p{Zs}]*"`)

// plainJSBody reports whether a body is only data. A call or an assignment in it can send another request
// or change a variable, and a spread argument also fills the arguments after it.
func plainJSBody(masked string) bool {
	return !strings.ContainsAny(strings.ReplaceAll(masked, "JSON.stringify(", ""), "(=") &&
		!strings.HasPrefix(strings.TrimSpace(masked), "...") && !jsTemplateTagPattern.MatchString(masked)
}

// jsParameterNames returns the names that a parameter list binds. A pattern inside a pattern is left out.
func jsParameterNames(params string) []string {
	var names []string
	for _, param := range splitTopLevel(params, ',') {
		if pattern, ok := strings.CutPrefix(strings.TrimSpace(param), "{"); ok {
			pattern, _, _ = strings.Cut(pattern, "}")
			names = append(names, destructuredBindingNames(pattern)...)
		} else if m := jsParameterPattern.FindStringSubmatch(param); m != nil {
			names = append(names, m[1])
		}
	}
	return names
}

// jsBracketParts returns the offsets of the comma-separated parts between the bracket that opened before
// start and the one that closes it, and the offset of the closing one. The end of the line closes what is
// still open.
func jsBracketParts(masked string, start int) (parts [][2]int, end int) {
	depth := 0
	for i := start; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return append(parts, [2]int{start, i}), i
			}
			depth--
		case ',':
			if depth == 0 {
				parts, start = append(parts, [2]int{start, i}), i+1
			}
		}
	}
	return append(parts, [2]int{start, len(masked)}), len(masked)
}

// jsFunctionEnd returns the offset after the function body that starts at start: the closing brace of a
// block, or the end of an expression.
func jsFunctionEnd(masked string, start int) int {
	block, depth := strings.HasPrefix(strings.TrimSpace(masked[start:]), "{"), 0
	for i := start; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return i
			}
			if depth--; depth == 0 && block {
				return i + 1
			}
		case ',', ';':
			if depth == 0 {
				return i
			}
		}
	}
	return len(masked)
}

// maskJSText overwrites the contents of strings in line with quotes and a trailing comment with spaces,
// and keeps every other offset. Unlike maskQuotedText it follows a template inside a template. It reports
// false for an open string, and for any other slash, which can start a regular expression that holds
// quotes or brackets.
func maskJSText(line string) (string, bool) {
	masked := []byte(line)
	var open []byte // the open braces and templates
	for i := 0; i < len(line); i++ {
		c, template := line[i], len(open) > 0 && open[len(open)-1] == '`'
		switch {
		case c == '`':
			masked[i] = '"'
			if template {
				open = open[:len(open)-1]
			} else {
				open = append(open, c)
			}
		case template && strings.HasPrefix(line[i:], "${"):
			masked[i] = '"'
			i++
			open = append(open, '{')
		case template:
			masked[i] = '"'
			if c == '\\' && i+1 < len(line) {
				i++
				masked[i] = '"'
			}
		case c == '"' || c == '\'':
			end, closed := jsQuotedEnd(line, i, c)
			if !closed {
				return "", false
			}
			for ; i < end; i++ {
				masked[i] = '"'
			}
			i--
		case c == '/':
			if !strings.HasPrefix(line[i:], "//") {
				return "", false
			}
			return string(masked[:i]) + strings.Repeat(" ", len(line)-i), true
		case c == '{':
			open = append(open, c)
		case c == '}' && len(open) > 0:
			open = open[:len(open)-1]
		}
	}
	return string(masked), !strings.Contains(string(open), "`")
}
