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

// literalPercentTupleRe is `"..." % (<quoted operand>, ...)`: a format string whose arguments are a
// tuple of quoted operands only. A tuple holding any other value does not match.
var literalPercentTupleRe = regexp.MustCompile(`("[^"\n]*"|'[^'\n]*')\s*%\s*\(\s*"\x00"(?:\s*,\s*"\x00")*\s*,?\s*\)`)

// parenthesizedLiteralRe is a string literal wrapped in grouping parentheses, `("...")`. The character
// before the opening parenthesis must not end a name, a call or a subscript, so the parentheses of a
// call such as `os.system("ls")` are never taken for grouping.
var parenthesizedLiteralRe = regexp.MustCompile(`(^|[^\w)\]}\s"'])(\s*)\(\s*("[^"\n]*"|'[^'\n]*')\s*\)`)

// constantEnvRefs are the env= values that hand the child the process's own environment, which the
// caller of the request does not choose.
var constantEnvRefs = map[string]bool{"os.environ": true, "os.environ.copy()": true, "dict(os.environ)": true}

// firstArgLiteralRe is an argument list whose first argument is exactly one string literal.
var firstArgLiteralRe = regexp.MustCompile(`^\s*("[^"\n]*"|'[^'\n]*')\s*[,)]`)

// fStringRe is a one-line f-string with either quote character.
var fStringRe = regexp.MustCompile(`\b[fF]("[^"\n]*"|'[^'\n]*')`)

// shellTrueRe is the shell=True keyword argument.
var shellTrueRe = regexp.MustCompile(`(?i)shell\s*=\s*True`)

// shellRunnerWords run their argument as a command or hand it to a shell that parses it again, so
// a quoted value after one of them is code, not data.
var shellRunnerWords = map[string]bool{
	"eval": true, "exec": true, "command": true, "builtin": true, "ssh": true,
	"su": true, "sudo": true, "doas": true, "pkexec": true, "runuser": true, "chroot": true, "env": true,
	"xargs": true, "nohup": true, "nice": true, "ionice": true, "timeout": true, "time": true,
	"watch": true, "setsid": true, "stdbuf": true, "taskset": true, "script": true, "parallel": true,
	"flock": true, "strace": true, "ltrace": true, "unshare": true, "nsenter": true, "systemd-run": true,
	"valgrind": true, "firejail": true, "bwrap": true, "chrt": true, "prlimit": true, "cgexec": true,
	"faketime": true, "torsocks": true, "proxychains": true, "proxychains4": true, "sg": true,
	// Shell builtins that store a value the shell later runs (an exported GIT_SSH_COMMAND, a trap, an
	// alias) or evaluate it as an arithmetic or conditional expression, which runs `$(...)` inside it.
	"export": true, "readonly": true, "declare": true, "typeset": true, "local": true, "trap": true,
	"let": true, "alias": true, "mapfile": true, "readarray": true, "enable": true, "[[": true,
}

// shellInterpreterRe is a shell, a language interpreter or a program that runs its input as commands
// (crontab, at, batch, gdb): a quoted value it receives as an argument or through a pipe is a script
// or program text, so it is code whatever its position.
var shellInterpreterRe = regexp.MustCompile(`^(?:sh|bash|dash|zsh|ksh|mksh|ash|csh|tcsh|fish|busybox|rbash|` +
	`python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|irb|node(?:js)?|deno|bun|php[0-9.]*|lua[0-9.]*|luajit|` +
	`tclsh[0-9.]*|wish|expect|awk|gawk|mawk|nawk|sed|gsed|pwsh|powershell|osascript|rscript|groovy|jshell|` +
	`cmd|cmd\.exe|crontab|at|batch|gdb)$`)

// shellSourceWords read a file as shell code. As a command word anything they receive is code; at
// any other position `.` is a directory.
var shellSourceWords = map[string]bool{".": true, "source": true}

// shellClusteredCodeFlags are the short flags, per program, that take a command as their value and may
// end a cluster of other short flags: `rsync -avze ssh`, `scp -Co ProxyCommand=...`.
var shellClusteredCodeFlags = map[string]*regexp.Regexp{
	"rsync": regexp.MustCompile(`^-[A-Za-z]*e$`),
	"scp":   regexp.MustCompile(`^-[A-Za-z]*[So]$`),
	"sftp":  regexp.MustCompile(`^-[A-Za-z]*[So]$`),
}

// shellProgramCodeFlags are the flags of common non-interpreter programs whose value or following
// arguments are run as a command.
var shellProgramCodeFlags = map[string][]string{
	"find":    {"-exec", "-execdir", "-ok", "-okdir"},
	"rsync":   {"-e"},
	"scp":     {"-S", "-o"},
	"sftp":    {"-S", "-o"},
	"tar":     {"-I", "-F", "--checkpoint-action"},
	"tcpdump": {"-z"},
	"git":     {"-c", "--upload-pack", "--receive-pack", "--exec", "--config"},
	"zip":     {"-TT"},
	"vi":      {"-c", "--cmd"},
	"vim":     {"-c", "--cmd"},
	"nvim":    {"-c", "--cmd"},
	"ex":      {"-c", "--cmd"},
}

// shellLongCodeOptionRe is a long option, for any program, whose value is a command or program to
// run: `--to-command=`, `--use-compress-program=`, `--rsh=`, `--eval`, `--info-script=`. gdb's `-ex`
// counts too.
var shellLongCodeOptionRe = regexp.MustCompile(`^(?:--[a-z-]*(?:command|program|rsh|exec|eval|script)(?:=.*)?|-ex)$`)

// shellPrefixWordRe is a word that precedes the command word without being it: a `VAR=value`
// assignment or a redirection, including a duplication such as `2>&1`.
var shellPrefixWordRe = regexp.MustCompile(`^(?:\w+=|[0-9]*[<>])`)

// shellAssignmentRe is a `VAR=value` word.
var shellAssignmentRe = regexp.MustCompile(`^\w+=`)

// shellBareRedirectRe is a redirection operator written apart from its target, which is the next word.
var shellBareRedirectRe = regexp.MustCompile(`^[0-9]*(?:[<>]+)$`)

// shellDupRedirectRe is a file-descriptor duplication or close (`2>&1`, `>&2`, `<&-`), which has no
// separate target and would otherwise split the command on its `&`.
var shellDupRedirectRe = regexp.MustCompile(`[0-9]*[<>]&[0-9-]*`)

// shellReservedWords open a compound command or negate one; the word after them is a command word.
var shellReservedWords = map[string]bool{
	"!": true, "{": true, "if": true, "elif": true, "while": true, "until": true, "then": true,
	"do": true, "else": true, "time": true, "coproc": true,
}

// skipShellQuotedCommand keeps generic-command-injection-sink off a command whose every dynamic
// operand is passed through shlex.quote, shlex.join or pipes.quote. The command must be one literal
// command text once the quoted operands are put in place, with each quoted operand an argument of a
// plain command: not the command word, not inside another quote, backtick or substitution, and not
// in a command that runs code (a shell or interpreter, also one reached through a pipe, a code-taking
// option such as find -exec, rsync -e or --to-command, or a runner such as eval, ssh or sudo). The rule is then
// re-checked with the literal text removed, so an unquoted operand on the same line is still
// reported, and shell=True is ignored only for such a command. The call must close on the line and
// its executable= and env= arguments, if any, must be constant, because they choose the program
// that runs the command or code loaded into it.
func skipShellQuotedCommand(line string) bool {
	if commentOnlyLine(line) {
		return true
	}
	if !shellQuoteCallRe.MatchString(line) {
		return false
	}
	s := replaceShellQuoteCalls(expandShellJoinLists(replaceQuotedFStrings(line)))
	// A quote, backtick or backslash in the command text can place the quoted value inside another
	// quoting context, where "'$(id)'" is expanded again.
	if literalHasNestedQuoting(s) {
		return false
	}
	s = collapseCommandLiterals(s)
	sinks := commandSinkCallRe.FindAllStringIndex(s, -1)
	if len(sinks) == 0 {
		return false
	}
	for _, loc := range sinks {
		m := firstArgLiteralRe.FindStringSubmatch(s[loc[1]:])
		if m == nil || !quotedOperandsAreData(m[1][1:len(m[1])-1]) {
			return false
		}
		// executable= picks the program that runs the quoted command and env= can load a library
		// into it (LD_PRELOAD) or point it at another program (PATH), so quoting the command text
		// does not cover them. The call must close on this line so every keyword is seen.
		end, ok := closingParen(s, loc[1]-1)
		if !ok || !constantProcessKeywords(s[loc[1]:end]) {
			return false
		}
	}
	s = stringLiteralRe.ReplaceAllString(s, `""`)
	s = shellTrueRe.ReplaceAllString(s, "shell_quoted")
	return !genericCommandInjectionRe.MatchString(s)
}

// literalHasNestedQuoting reports whether a string literal in s holds a quote, backtick or backslash,
// which can place a quoted operand inside another quoting context.
func literalHasNestedQuoting(s string) bool {
	for _, lit := range stringLiteralRe.FindAllString(s, -1) {
		if strings.ContainsAny(lit[1:len(lit)-1], "'\"`\\") {
			return true
		}
	}
	return false
}

// maxCollapsePasses bounds the rewriting of one line. Each pass at least halves a chain of joined
// literals but removes only one level of parentheses, and a scanned line can nest them by the thousand.
const maxCollapsePasses = 12

// collapseCommandLiterals joins adjacent string literals and folds a `"...%s..." % <quoted operand>`
// format into one literal, until the text stops changing, so a command built from literals and quoted
// operands reads as a single literal command text. Text that needs more passes than the limit is
// returned as far as it got, so its line is reported.
func collapseCommandLiterals(s string) string {
	for range maxCollapsePasses {
		next := joinAdjacentLiterals(s)
		next = parenthesizedLiteralRe.ReplaceAllString(next, "$1$2$3")
		next = literalConcatRe.ReplaceAllStringFunc(next, func(m string) string {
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
		next = literalPercentTupleRe.ReplaceAllStringFunc(next, func(m string) string {
			format := literalPercentTupleRe.FindStringSubmatch(m)[1]
			body := format[1 : len(format)-1]
			operands := strings.Count(m[len(format):], quotedOperand)
			if strings.Count(body, "%") != operands || strings.Count(body, "%s") != operands {
				return m
			}
			return `"` + strings.ReplaceAll(body, "%s", quotedOperand) + `"`
		})
		if next == s {
			return s
		}
		s = next
	}
	return s
}

// joinAdjacentLiterals joins string literals written next to each other with no operator, which
// Python concatenates at compile time: `"ls " "-l -- "` reads as `"ls -l -- "`. It scans left to
// right, so a quote character inside a literal is never taken for the start of another one.
func joinAdjacentLiterals(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		if c != '"' && c != '\'' {
			b.WriteByte(c)
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], c)
		if end < 0 || strings.ContainsRune(s[i+1:i+1+end], '\n') {
			b.WriteString(s[i:])
			return b.String()
		}
		start := i
		body := s[i+1 : i+1+end]
		i += end + 2
		joined := false
		for {
			j := i
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j >= len(s) || (s[j] != '"' && s[j] != '\'') {
				break
			}
			next := strings.IndexByte(s[j+1:], s[j])
			if next < 0 || strings.ContainsRune(s[j+1:j+1+next], '\n') {
				break
			}
			body += s[j+1 : j+1+next]
			i = j + next + 2
			joined = true
		}
		if !joined {
			b.WriteString(s[start:i])
			continue
		}
		b.WriteString(`"` + body + `"`)
	}
	return b.String()
}

// constantProcessKeywords reports whether the executable= and env= arguments in a call's argument
// list are absent or constant. Constant means None, one string literal, the process's own
// environment, or a dict literal whose keys and values are string literals (with `**os.environ` also
// allowed). A quoted operand is not constant: quoting does not make a library path or a program safe.
// Unpacked arguments (`*args`, `**options`) can carry either keyword, so they are not constant.
func constantProcessKeywords(args string) bool {
	for _, arg := range splitTopLevelArgs(args) {
		if strings.HasPrefix(strings.TrimSpace(arg), "*") {
			return false
		}
		name, value, ok := strings.Cut(arg, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name != "executable" && name != "env" {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "=") || !constantProcessValue(value, name == "env") {
			return false
		}
	}
	return true
}

// constantProcessValue reports whether value is a constant executable= or env= value.
func constantProcessValue(value string, env bool) bool {
	if value == "None" || constantLiteral(value) {
		return true
	}
	if !env {
		return false
	}
	if constantEnvRefs[value] {
		return true
	}
	if !strings.HasPrefix(value, "{") || !strings.HasSuffix(value, "}") {
		return false
	}
	for _, entry := range splitTopLevelArgs(value[1 : len(value)-1]) {
		entry = strings.TrimSpace(entry)
		if entry == "" || entry == "**os.environ" {
			continue
		}
		key, val, ok := strings.Cut(entry, ":")
		if !ok || !constantLiteral(strings.TrimSpace(key)) || !constantLiteral(strings.TrimSpace(val)) {
			return false
		}
	}
	return true
}

// constantLiteral reports whether s is exactly one string literal that holds no quoted operand.
func constantLiteral(s string) bool {
	return stringLiteralRe.FindString(s) == s && s != "" && !strings.Contains(s, quotedOperand)
}

// splitTopLevelArgs splits an argument list at the commas that are not inside a string literal or
// inside parentheses, brackets or braces.
func splitTopLevelArgs(s string) []string {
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

// quotedOperandsAreData reports whether every quoted operand in the command text cmd is an argument
// of a plain command. cmd must hold at least one quoted operand; a constant command keeps the rule's
// shell=True behaviour. An interpreter reached by a pipe or a process substitution reads what the other
// commands print, so it makes every quoted operand code, also when a runner (`env sh`, `sudo bash`)
// starts it. A quoted value in a `VAR=value` prefix is code for variables such as GIT_SSH_COMMAND,
// LD_PRELOAD or PAGER, so it is never skipped.
func quotedOperandsAreData(cmd string) bool {
	if !strings.Contains(cmd, quotedOperand) {
		return false
	}
	cmd = shellDupRedirectRe.ReplaceAllString(strings.ReplaceAll(cmd, "&>", ">"), " ")
	piped := strings.Contains(cmd, "|") || strings.Contains(cmd, "<(") || strings.Contains(cmd, ">(")
	segments := strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune(";&|()\n", r) })
	for _, segment := range segments {
		words := strings.Fields(segment)
		// Assignments, redirections and reserved words come before the command word.
		i := 0
		for i < len(words) && (shellPrefixWordRe.MatchString(words[i]) || shellReservedWords[words[i]]) {
			if shellAssignmentRe.MatchString(words[i]) && strings.Contains(words[i], quotedOperand) {
				return false
			}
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
		program := strings.ToLower(path.Base(words[i]))
		if piped && shellRunsInput(program, words[i+1:]) {
			return false
		}
		if shellSourceWords[program] && strings.Contains(segment, quotedOperand) {
			return false
		}
		if !strings.Contains(segment, quotedOperand) {
			continue
		}
		for _, w := range words[i:] {
			bare := strings.ReplaceAll(w, quotedOperand, "")
			if bare == "" {
				continue // the quoted value alone
			}
			name := strings.ToLower(path.Base(bare))
			if shellRunnerWords[name] || shellInterpreterRe.MatchString(name) || shellLongCodeOptionRe.MatchString(bare) {
				return false
			}
			if re := shellClusteredCodeFlags[program]; re != nil && re.MatchString(bare) {
				return false
			}
			for _, flag := range shellProgramCodeFlags[program] {
				if bare == flag || strings.HasPrefix(bare, flag+"=") {
					return false
				}
			}
		}
	}
	return true
}

// shellRunsInput reports whether a command, reached by a pipe or a process substitution, runs what it
// reads: its program is an interpreter or a source word, or a runner whose later words name one
// (`env sh`, `sudo -u root bash`, `/usr/bin/env python3`).
func shellRunsInput(program string, rest []string) bool {
	if shellInterpreterRe.MatchString(program) || shellSourceWords[program] {
		return true
	}
	if !shellRunnerWords[program] {
		return false
	}
	for _, w := range rest {
		if name := strings.ToLower(path.Base(w)); shellInterpreterRe.MatchString(name) || shellSourceWords[name] {
			return true
		}
	}
	return false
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
// literals. A Python comment ends the search: a parenthesis in it closes nothing.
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
		case '#':
			return 0, false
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
