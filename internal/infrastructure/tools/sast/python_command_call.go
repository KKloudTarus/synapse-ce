package sast

import (
	"strings"
	"unicode"
)

// pythonCommandCallRules are the rules that judge a Python command call by its arguments. Black writes a
// call that does not fit on one line with every argument on a line of its own, so these rules read the
// call together with the lines its argument list continues on.
var pythonCommandCallRules = map[string]bool{
	"generic-command-injection-sink": true,
	"python-quoted-option-injection": true,
}

// maxCommandCallLines bounds how many lines below its opening line a Python command call is read. A call
// written one argument per line fits; a longer one is judged on its opening line, as before.
const maxCommandCallLines = 24

// pythonCommandCallText returns the text the command call rules judge for lines[at]. When a command call
// in the code of that line leaves its argument list open, the call is read up to the end of the line that
// closes it, the way Python reads a bracketed expression: each line's comment and trailing backslash are
// dropped and each line break becomes a space. The line is returned unchanged when every command call on
// it closes there, and when the call does not close within maxCommandCallLines lines and maxLineBytes bytes
// or a line too long to scan comes first.
func pythonCommandCallText(lines []string, at int) string {
	line := lines[at]
	code := line[:pythonCommentStart(line)]
	for _, loc := range commandSinkCallRe.FindAllStringIndex(code, -1) {
		open := loc[1] - 1
		if _, closed := closingParen(code, open); closed {
			continue // read on its line, as before
		}
		var b strings.Builder
		b.WriteString(strings.TrimSuffix(code, `\`))
		ends := []int{b.Len()}
		for j := at + 1; j < len(lines) && j <= at+maxCommandCallLines && len(lines[j]) <= maxLineBytes; j++ {
			b.WriteByte(' ')
			b.WriteString(strings.TrimSuffix(lines[j][:pythonCommentStart(lines[j])], `\`))
			ends = append(ends, b.Len())
		}
		text := b.String()
		end, ok := closingParen(text, open)
		if !ok || end > maxLineBytes {
			return line
		}
		i := 0
		for ends[i] <= end { // the last entry is len(text), which is past any parenthesis
			i++
		}
		return text[:ends[i]]
	}
	return line
}

// pythonCommentStart returns where a comment starts on a Python line, or the length of the line when it
// has none. A '#' inside a string literal starts nothing; quotes and escapes are read as closingParen
// reads them, so the joined call it builds has no comment left for closingParen to stop at.
func pythonCommentStart(line string) int {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		case '#':
			return i
		}
	}
	return len(line)
}

// constantPythonCommand reports whether every command call in text runs a constant command and nothing else
// in text is evidence for generic-command-injection-sink. That rule matches raw text, so it takes the end of
// "diff" for an f-string and the % of "--format=%(refname)" for formatting. The first argument has to hold
// string literals only, executable= and env= have to be constant because they choose the program and what is
// loaded into it, and the rule is checked again without the content of the literals. An f-string, a
// value from a request and shell=True therefore stay reported, wherever they stand in the call. So does a
// call inside a literal, which can be code for eval.
func constantPythonCommand(text string) bool {
	text = text[:pythonCommentStart(text)]
	masked, ok := maskPythonLiterals(text)
	if !ok || genericCommandInjectionRe.MatchString(masked) {
		return false
	}
	calls := commandSinkCallRe.FindAllStringIndex(masked, -1)
	if len(calls) == 0 || len(calls) != len(commandSinkCallRe.FindAllStringIndex(text, -1)) {
		return false
	}
	for _, loc := range calls {
		end, closed := closingParen(masked, loc[1]-1)
		if !closed {
			return false
		}
		command := splitTopLevelArgs(masked[loc[1]:end])[0]
		if !strings.Contains(command, `""`) || strings.Trim(command, "\"[](), \t") != "" || !constantProcessKeywords(masked[loc[1]:end]) {
			return false
		}
	}
	return true
}

// maskPythonLiterals empties every string literal of a line of Python code, and drops its r, b or u prefix.
// An f-string stays as it is. It returns false for a triple-quoted or unclosed literal, which it does not read.
func maskPythonLiterals(code string) (string, bool) {
	out := make([]byte, 0, len(code))
	for i := 0; i < len(code); i++ {
		quote := code[i]
		if quote != '"' && quote != '\'' {
			out = append(out, quote)
			continue
		}
		start := i
		for i++; i < len(code) && code[i] != quote; i++ {
			if code[i] == '\\' {
				i++
			}
		}
		if i >= len(code) || i == start+1 && i+1 < len(code) && code[i+1] == quote {
			return "", false
		}
		prefix := len(out)
		for prefix > 0 && unicode.IsLetter(rune(out[prefix-1])) {
			prefix--
		}
		switch strings.ToLower(string(out[prefix:])) {
		case "", "r", "b", "u", "br", "rb":
			out = append(out[:prefix], `""`...)
		default:
			out = append(out, code[start:i+1]...)
		}
	}
	return string(out), true
}
