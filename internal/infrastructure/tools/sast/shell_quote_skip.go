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
// reported, and shell=True is ignored only for such a command.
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

// collapseCommandLiterals joins adjacent string literals and folds a `"...%s..." % <quoted operand>`
// format into one literal, until the text stops changing, so a command built from literals and quoted
// operands reads as a single literal command text.
func collapseCommandLiterals(s string) string {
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
			return s
		}
		s = next
	}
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
