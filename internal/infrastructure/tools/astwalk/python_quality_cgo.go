//go:build cgo

package astwalk

import (
	"bytes"
	"math"
	"math/big"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

type pythonRule struct {
	kind, id, cwe, severity, title, description string
}

var pythonRules = map[string]pythonRule{
	"mutable-default":    {"reliability", "python-mutable-default-argument", "CWE-398", "high", "Mutable default argument", "A mutable default value is shared by every call. Use None and create the value inside the function."},
	"bare-except":        {"quality", "python-bare-except", "CWE-396", "medium", "Bare except catches every exception", "Catching every exception can hide unexpected failures. Catch the expected exception type instead."},
	"return-finally":     {"reliability", "python-return-in-finally", "CWE-584", "medium", "Control flow in finally suppresses exceptions", "Returning or breaking from finally can discard an active exception or return value."},
	"duplicate-dict":     {"reliability", "python-duplicate-dict-key", "CWE-561", "medium", "Duplicate dictionary key", "A later dictionary entry overwrites an earlier entry with the same literal key."},
	"assert":             {"sast", "python-assert-for-validation", "CWE-617", "medium", "Runtime assert used for validation", "Assertions can be disabled at runtime. Raise an explicit exception for input validation."},
	"none":               {"quality", "python-eq-none", "", "low", "Compare None with is", "Use is None or is not None for singleton identity checks."},
	"star-import":        {"quality", "python-star-import", "", "low", "Wildcard import", "Wildcard imports hide a module's dependencies and can overwrite names."},
	"open":               {"quality", "python-open-no-context", "", "low", "File opened without a context manager", "Use with open(...) so the file closes reliably when an error occurs."},
	"type-eq":            {"quality", "python-type-eq-vs-isinstance", "", "low", "Use isinstance instead of type equality", "isinstance supports subclasses while a direct type comparison does not."},
	"global":             {"quality", "python-global-statement", "", "low", "Global statement", "Global state makes data flow harder to understand and test."},
	"args":               {"quality", "python-too-many-args", "", "low", "Function has too many arguments", "A long parameter list makes an API hard to call and evolve. Group related values into an object."},
	"f-log":              {"quality", "python-f-string-logging", "", "info", "Eager f-string logging", "Use logger parameter formatting so message construction is deferred when the log level is disabled."},
	"len-zero":           {"quality", "python-len-eq-zero", "", "info", "Compare a collection directly", "Use collection truthiness instead of comparing len(collection) to zero."},
	"unused-import":      {"quality", "python-unused-import", "", "info", "Unused import", "Remove imports that are not referenced by the module."},
	"broad-raise":        {"quality", "python-broad-raise", "", "low", "Broad Exception raised", "Raise a specific exception type so callers can handle the failure deliberately."},
	"is-literal":         {"reliability", "python-is-literal", "CWE-480", "medium", "Identity check against a literal", "`is` compares object identity, not value; comparing to a literal is unreliable (CPython caches only some small values). Use ==."},
	"broad-except":       {"reliability", "python-broad-except", "CWE-396", "medium", "Broad except clause", "Catching Exception/BaseException traps almost every error, including bugs. Catch the specific exception types the code can recover from."},
	"lambda-assign":      {"quality", "python-lambda-assignment", "", "low", "Lambda assigned to a variable", "Binding a lambda to a name gives it a worse repr and traceback than a def; use a def statement."},
	"multi-import":       {"quality", "python-multiple-imports", "", "low", "Multiple imports on one line", "Importing several modules in one statement is harder to read and diff. Put each import on its own line."},
	"fstring-empty":      {"quality", "python-fstring-no-placeholder", "", "info", "f-string without placeholders", "An f-string with no {…} placeholder is just a string literal; drop the f prefix."},
	"subprocess-shell":   {"sast", "python-subprocess-shell", "CWE-78", "high", "subprocess with shell=True", "shell=True runs the command through a shell, so any input in the command string can inject OS commands. Pass an argument list and shell=False."},
	"shadow-builtin":     {"quality", "python-shadow-builtin", "", "low", "Shadowing a builtin name", "Reassigning a builtin (list, dict, id, ...) hides it for the rest of the scope. Use a different name."},
	"assert-tuple":       {"reliability", "python-assert-tuple", "CWE-571", "high", "Assert on a tuple is always true", "assert (a, b) tests a non-empty tuple, which is always truthy, so the assertion never fails. Use `assert a, b` or separate asserts."},
	"bind-all":           {"sast", "python-bind-all-interfaces", "CWE-605", "medium", "Bind to all network interfaces", "Binding to 0.0.0.0 exposes the service on every interface, including untrusted networks. Bind to a specific address."},
	"mktemp":             {"sast", "python-mktemp-insecure", "CWE-377", "medium", "Insecure tempfile.mktemp", "mktemp only returns a name, leaving a race window before the file is created. Use mkstemp or NamedTemporaryFile."},
	"yaml-unsafe":        {"sast", "python-yaml-unsafe-load", "CWE-502", "high", "Unsafe yaml.load", "yaml.load with the default loader can construct arbitrary Python objects from untrusted input. Use yaml.safe_load."},
	"return-in-init":     {"reliability", "python-return-in-init", "", "low", "Return value in __init__", "__init__ must return None; returning a value raises TypeError at call time."},
	"long-function":      {"quality", "python-too-long-function", "", "low", "Overly long function", "A function with a very large number of statements is hard to understand and test; split it into smaller functions."},
	"mutable-class-attr": {"reliability", "python-mutable-class-attribute", "", "medium", "Mutable class attribute", "A class attribute assigned a list/dict/set literal is shared across all instances; assign it in __init__ instead."},
	"nested-conditional": {"quality", "python-nested-conditional", "", "low", "Nested conditional expression", "A conditional expression inside another is hard to read; use an if/else statement."},
	"large-class":        {"quality", "python-large-class", "", "low", "Class has too many methods", "A class with a very large number of methods likely has too many responsibilities; consider splitting it."},
	"compare-empty":      {"quality", "python-compare-empty-collection", "", "low", "Comparison to an empty collection", "Comparing to [] / {} / () is less clear than a truthiness check; use `if not x`."},
	"except-pass":        {"reliability", "python-except-pass", "CWE-390", "low", "Exception silently passed", "An except whose only statement is pass swallows the error with no handling or logging."},
	"compare-bool":       {"quality", "python-compare-bool-literal", "", "low", "Comparison to a boolean literal", "Comparing to True/False is redundant; use the value directly (or `not value`)."},
	"too-many-returns":   {"quality", "python-too-many-returns", "", "low", "Function has too many return statements", "A function with many return points is hard to follow; simplify the control flow."},
	"deep-nesting":       {"quality", "python-deep-nesting", "", "medium", "Deeply nested control flow", "Control flow nested more than four levels deep is hard to read and test; use guard clauses or extract functions."},
	"nested-loop":        {"quality", "python-nested-loop", "", "medium", "Deeply nested loops", "Three or more loops nested inside each other are hard to follow and often costly; extract or rethink them."},
	"complex-condition":  {"quality", "python-complex-condition", "", "low", "Overly complex boolean condition", "A condition combining many and/or operators is hard to reason about; name the sub-conditions."},
	"high-complexity":    {"quality", "python-high-complexity", "", "medium", "Function has high cyclomatic complexity", "A function with many decision points (if/elif/loop/except/and/or) is hard to test; reduce branching or split it."},
}

// pyControlTypes / pyLoopTypes are the node kinds counted for nesting-depth metrics.
var pyControlTypes = map[string]bool{
	"if_statement": true, "for_statement": true, "while_statement": true, "try_statement": true, "with_statement": true,
}
var pyLoopTypes = map[string]bool{"for_statement": true, "while_statement": true}

var emptyCompareRE = regexp.MustCompile(`(?s)(==|!=)\s*(\[\s*\]|\{\s*\}|\(\s*\))|(\[\s*\]|\{\s*\})\s*(==|!=)`)
var boolCompareRE = regexp.MustCompile(`(?s)(==|!=)\s*(True|False)\b|\b(True|False)\s*(==|!=)`)

// pyMaxDepthByType returns the maximum nesting depth of nodes whose type is in types within n's
// subtree (each matching node adds one level). Used for control-flow and loop nesting metrics.
func pyMaxDepthByType(n *sitter.Node, types map[string]bool) int {
	best := 0
	for i := 0; i < int(n.ChildCount()); i++ {
		if d := pyMaxDepthByType(n.Child(i), types); d > best {
			best = d
		}
	}
	if types[n.Type()] {
		return best + 1
	}
	return best
}

// pyCountBoolOps counts the boolean_operator nodes (and/or) in n's subtree (condition complexity).
func pyCountBoolOps(n *sitter.Node) int {
	count := 0
	if n.Type() == "boolean_operator" {
		count++
	}
	for i := 0; i < int(n.ChildCount()); i++ {
		count += pyCountBoolOps(n.Child(i))
	}
	return count
}

// pyComplexity approximates cyclomatic complexity by counting decision points in n's subtree.
func pyComplexity(n *sitter.Node) int {
	c := 0
	switch n.Type() {
	case "if_statement", "elif_clause", "for_statement", "while_statement", "except_clause",
		"conditional_expression", "boolean_operator", "case_clause":
		c++
	}
	for i := 0; i < int(n.ChildCount()); i++ {
		c += pyComplexity(n.Child(i))
	}
	return c
}

// pyHasDescendantType reports whether n has a descendant (excluding itself) of the given type.
func pyHasDescendantType(n *sitter.Node, typ string) bool {
	for i := 0; i < int(n.ChildCount()); i++ {
		ch := n.Child(i)
		if ch.Type() == typ || pyHasDescendantType(ch, typ) {
			return true
		}
	}
	return false
}

// pyExceptOnlyPass reports whether an except_clause's body is a single pass statement.
func pyExceptOnlyPass(n *sitter.Node) bool {
	for i := 0; i < int(n.ChildCount()); i++ {
		c := n.Child(i)
		if c.Type() == "block" {
			return c.NamedChildCount() == 1 && c.NamedChild(0).Type() == "pass_statement"
		}
	}
	return false
}

// pyInitReturnsValue reports whether a function body contains a return statement with a value,
// without descending into nested function/class definitions.
func pyInitReturnsValue(fn *sitter.Node) bool {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return false
	}
	stack := []*sitter.Node{body}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if c.Type() == "return_statement" && c.NamedChildCount() > 0 {
			return true
		}
		if c != body && (c.Type() == "function_definition" || c.Type() == "class_definition") {
			continue // do not descend into nested scopes
		}
		for i := 0; i < int(c.ChildCount()); i++ {
			stack = append(stack, c.Child(i))
		}
	}
	return false
}

var (
	noneCompareRE     = regexp.MustCompile(`(?s)(==|!=)\s*None\b|\bNone\s*(==|!=)`)
	typeCompareRE     = regexp.MustCompile(`(?s)\btype\s*\([^)]*\)\s*(==|!=)`)
	lenZeroRE         = regexp.MustCompile(`(?s)\blen\s*\([^)]*\)\s*(==|!=)\s*0\b|\b0\s*(==|!=)\s*len\s*\(`)
	fStringRE         = regexp.MustCompile(`(?s)\bf["']`)
	broadRaiseRE      = regexp.MustCompile(`(?s)^\s*raise\s+(Exception|BaseException)\s*(\(|$)`)
	isLiteralRE       = regexp.MustCompile(`(?s)\bis\s+(not\s+)?(-?[0-9]|['"]|\[|\()`)
	broadExceptRE     = regexp.MustCompile(`(?s)^\s*except\s+(Exception|BaseException)\b`)
	lambdaAssignRE    = regexp.MustCompile(`(?s)^\s*[A-Za-z_]\w*\s*(:[^=]+)?=\s*lambda\b`)
	multiImportRE     = regexp.MustCompile(`(?s)^\s*import\s+[^\n,]+,`)
	fStringEmptyRE    = regexp.MustCompile(`(?s)^[rR]?[fF][rR]?["']`)
	subprocessShellRE = regexp.MustCompile(`(?s)\bshell\s*=\s*True\b`)
	builtinShadowRE   = regexp.MustCompile(`(?s)^\s*(list|dict|set|str|int|float|bool|id|type|input|max|min|sum|len|filter|map|next|iter|open|vars|dir|hash|bytes|object)\s*=\s*[^=]`)
	assertTupleRE     = regexp.MustCompile(`(?s)^\s*assert\s*\([^)]*,[^)]*\)`)
	bindAllRE         = regexp.MustCompile(`(?s)['"]0\.0\.0\.0['"]`)
	mktempRE          = regexp.MustCompile(`(?s)\btempfile\.mktemp\s*\(|\bmktemp\s*\(`)
	yamlLoadRE        = regexp.MustCompile(`(?s)\byaml\.load\s*\(`)
)

func pythonFindings(root *sitter.Node, src []byte, rel string) []QualityFinding {
	var out []QualityFinding
	imports := map[string]*sitter.Node{}
	exported := exportedNames(root, src)
	nonUTF8 := pythonDeclaresNonUTF8(src)
	stack := []*sitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		t := n.Type()
		text := n.Content(src)
		switch t {
		case "function_definition":
			if params := n.ChildByFieldName("parameters"); params != nil {
				if hasMutableDefault(params.Content(src)) {
					out = append(out, pythonFinding("mutable-default", n, rel))
				}
				if explicitParams(params.Content(src)) > 7 {
					out = append(out, pythonFinding("args", n, rel))
				}
			}
			if nm := n.ChildByFieldName("name"); nm != nil && nm.Content(src) == "__init__" && pyInitReturnsValue(n) {
				out = append(out, pythonFinding("return-in-init", n, rel))
			}
			if body := n.ChildByFieldName("body"); body != nil && int(body.NamedChildCount()) > 50 {
				out = append(out, pythonFinding("long-function", n, rel))
			}
			if body := n.ChildByFieldName("body"); countReturnsBounded(body, map[string]bool{"function_definition": true, "lambda": true}) > 6 {
				out = append(out, pythonFinding("too-many-returns", n, rel))
			}
			if body := n.ChildByFieldName("body"); body != nil {
				if pyMaxDepthByType(body, pyControlTypes) > 4 {
					out = append(out, pythonFinding("deep-nesting", n, rel))
				}
				if pyMaxDepthByType(body, pyLoopTypes) >= 3 {
					out = append(out, pythonFinding("nested-loop", n, rel))
				}
				if pyComplexity(body) > 15 {
					out = append(out, pythonFinding("high-complexity", n, rel))
				}
			}
		case "if_statement", "while_statement":
			if cond := n.ChildByFieldName("condition"); cond != nil && pyCountBoolOps(cond) > 4 {
				out = append(out, pythonFinding("complex-condition", n, rel))
			}
		case "except_clause":
			if strings.HasPrefix(strings.TrimSpace(text), "except:") {
				out = append(out, pythonFinding("bare-except", n, rel))
			} else if broadExceptRE.MatchString(text) {
				out = append(out, pythonFinding("broad-except", n, rel))
			}
			if pyExceptOnlyPass(n) {
				out = append(out, pythonFinding("except-pass", n, rel))
			}
		case "conditional_expression":
			if pyHasDescendantType(n, "conditional_expression") {
				out = append(out, pythonFinding("nested-conditional", n, rel))
			}
		case "class_definition":
			if body := n.ChildByFieldName("body"); body != nil {
				funcs := 0
				for i := 0; i < int(body.NamedChildCount()); i++ {
					c := body.NamedChild(i)
					if c.Type() == "function_definition" {
						funcs++
					}
					if c.Type() == "expression_statement" {
						ct := strings.TrimSpace(c.Content(src))
						if eq := strings.Index(ct, "="); eq > 0 && ct[eq-1] != '=' && ct[eq-1] != '!' && ct[eq-1] != '<' && ct[eq-1] != '>' {
							v := strings.TrimSpace(ct[eq+1:])
							if strings.HasPrefix(v, "[") || strings.HasPrefix(v, "{") {
								out = append(out, pythonFinding("mutable-class-attr", c, rel))
							}
						}
					}
				}
				if funcs > 20 {
					out = append(out, pythonFinding("large-class", n, rel))
				}
			}
		case "assignment":
			if lambdaAssignRE.MatchString(text) {
				out = append(out, pythonFinding("lambda-assign", n, rel))
			}
			if builtinShadowRE.MatchString(text) {
				out = append(out, pythonFinding("shadow-builtin", n, rel))
			}
		case "string":
			if fStringEmptyRE.MatchString(text) && !strings.Contains(text, "{") {
				out = append(out, pythonFinding("fstring-empty", n, rel))
			}
		case "finally_clause":
			if controlInFinally(n, src) {
				out = append(out, pythonFinding("return-finally", n, rel))
			}
		case "dictionary":
			if key := duplicateLiteralKey(n, src, nonUTF8); key != nil {
				out = append(out, pythonRangeFinding("duplicate-dict", key, rel))
			}
		case "assert_statement":
			out = append(out, pythonFinding("assert", n, rel))
			if assertTupleRE.MatchString(text) {
				out = append(out, pythonFinding("assert-tuple", n, rel))
			}
		case "comparison_operator":
			if noneCompareRE.MatchString(text) {
				out = append(out, pythonFinding("none", n, rel))
			}
			if isLiteralRE.MatchString(text) {
				out = append(out, pythonFinding("is-literal", n, rel))
			}
			if emptyCompareRE.MatchString(text) {
				out = append(out, pythonFinding("compare-empty", n, rel))
			}
			if boolCompareRE.MatchString(text) {
				out = append(out, pythonFinding("compare-bool", n, rel))
			}
			if typeCompareRE.MatchString(text) {
				out = append(out, pythonFinding("type-eq", n, rel))
			}
			if lenZeroRE.MatchString(text) {
				out = append(out, pythonFinding("len-zero", n, rel))
			}
		case "import_from_statement":
			if strings.Contains(text, "*") {
				out = append(out, pythonFinding("star-import", n, rel))
			}
			if !isTypeCheckingImport(n, src) {
				for name := range importBindings(text) {
					imports[name] = n
				}
			}
		case "import_statement":
			if multiImportRE.MatchString(text) {
				out = append(out, pythonFinding("multi-import", n, rel))
			}
			if !isTypeCheckingImport(n, src) {
				for name := range importBindings(text) {
					imports[name] = n
				}
			}
		case "global_statement":
			out = append(out, pythonFinding("global", n, rel))
		case "raise_statement":
			if broadRaiseRE.MatchString(text) {
				out = append(out, pythonFinding("broad-raise", n, rel))
			}
		case "call":
			if directOpen(n, src) && !isWithResource(n) {
				out = append(out, pythonFinding("open", n, rel))
			}
			if fStringLog(n, src) {
				out = append(out, pythonFinding("f-log", n, rel))
			}
			if subprocessShellRE.MatchString(text) {
				out = append(out, pythonFinding("subprocess-shell", n, rel))
			}
			if bindAllRE.MatchString(text) {
				out = append(out, pythonFinding("bind-all", n, rel))
			}
			if mktempRE.MatchString(text) {
				out = append(out, pythonFinding("mktemp", n, rel))
			}
			if yamlLoadRE.MatchString(text) && !strings.Contains(text, "Loader") {
				out = append(out, pythonFinding("yaml-unsafe", n, rel))
			}
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			stack = append(stack, n.Child(i))
		}
	}
	if filepath.Base(rel) != "__init__.py" {
		for name, n := range imports {
			if !exported[name] && !hasReference(root, src, name, n) {
				out = append(out, pythonFinding("unused-import", n, rel))
			}
		}
	}
	return dedupeQuality(out)
}

func pythonFinding(key string, n *sitter.Node, rel string) QualityFinding {
	r := pythonRules[key]
	return QualityFinding{Kind: r.kind, Rule: r.id, CWE: r.cwe, Severity: r.severity, Title: r.title, Description: r.description, File: rel, Line: int(n.StartPoint().Row) + 1}
}

// pythonRangeFinding is pythonFinding anchored at the exact text of n rather than at its first line.
// Tree-sitter points carry byte columns, which is the unit finding.SourceLocation uses.
func pythonRangeFinding(key string, n *sitter.Node, rel string) QualityFinding {
	f := pythonFinding(key, n, rel)
	start, end := n.StartPoint(), n.EndPoint()
	startColumn, endColumn := int(start.Column), int(end.Column)
	f.EndLine = int(end.Row) + 1
	f.StartColumn, f.EndColumn = &startColumn, &endColumn
	return f
}

func dedupeQuality(in []QualityFinding) []QualityFinding {
	seen := map[string]bool{}
	out := make([]QualityFinding, 0, len(in))
	for _, f := range in {
		key := f.Rule + "\x00" + f.File + "\x00" + string(rune(f.Line))
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

func hasMutableDefault(s string) bool {
	for _, p := range splitParams(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "("), ")"))) {
		i := strings.Index(p, "=")
		if i < 0 {
			continue
		}
		value := strings.TrimSpace(p[i+1:])
		if strings.HasPrefix(value, "[") || strings.HasPrefix(value, "{") {
			return true
		}
		for _, constructor := range []string{"set(", "list(", "dict(", "bytearray("} {
			if strings.HasPrefix(value, constructor) {
				return true
			}
		}
	}
	return false
}

func explicitParams(s string) int {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "("), ")"))
	if s == "" {
		return 0
	}
	n := 0
	for _, p := range splitParams(s) {
		name := strings.TrimSpace(strings.SplitN(strings.TrimSpace(p), "=", 2)[0])
		if i := strings.IndexAny(name, ":["); i >= 0 {
			name = strings.TrimSpace(name[:i])
		}
		if name != "" && name != "/" && name != "self" && name != "cls" && !strings.HasPrefix(name, "*") {
			n++
		}
	}
	return n
}

func splitParams(s string) []string {
	var out []string
	start, depth := 0, 0
	var quote rune
	for i, r := range s {
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

func controlInFinally(n *sitter.Node, src []byte) bool {
	stack := []*sitter.Node{n}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if c != n && c.Type() == "function_definition" || c != n && c.Type() == "class_definition" {
			continue
		}
		if c != n && (c.Type() == "return_statement" || c.Type() == "break_statement") {
			return true
		}
		for i := 0; i < int(c.ChildCount()); i++ {
			stack = append(stack, c.Child(i))
		}
	}
	return false
}

// duplicateLiteralKey returns the first key in dictionary n whose literal value repeats an earlier key, so
// a finding can point at the entry that overwrites the earlier value. It returns nil when no literal key
// repeats. nonUTF8 reports that the file declares a source encoding other than UTF-8.
func duplicateLiteralKey(n *sitter.Node, src []byte, nonUTF8 bool) *sitter.Node {
	seen := map[string]bool{}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		pair := n.NamedChild(i)
		if pair.Type() != "pair" {
			continue
		}
		key := pair.ChildByFieldName("key")
		if key == nil {
			continue
		}
		canonical, ok := canonicalLiteralKeyNode(key, src, nonUTF8)
		if !ok {
			continue
		}
		if seen[canonical] {
			return key
		}
		seen[canonical] = true
	}
	return nil
}

func canonicalLiteralKey(s string) (string, bool) {
	switch s {
	case "None":
		return "none", true
	case "True":
		return "number:1", true
	case "False":
		return "number:0", true
	}
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		// common quoted literals only; extend with a Python literal evaluator when escape-equivalent keys matter.
		return "string:" + s[1:len(s)-1], true
	}
	if v, ok := pythonNumberKey(s); ok {
		return "number:" + v, true
	}
	return "", false
}

// canonicalLiteralKeyNode evaluates a parsed dictionary key node: it unwraps grouping and nested unary
// numeric signs (tracking minus parity and whether any sign occurred), folds signs into booleans and
// numbers, and decodes supported text literals. Signed text and signed None raise TypeError in Python,
// so they stay unclassified; unsupported or malformed expressions are never guessed.
func canonicalLiteralKeyNode(n *sitter.Node, src []byte, nonUTF8 bool) (string, bool) {
	canonical, ok := pythonKeyNode(n, src, false, false)
	// Literal text bytes are read as UTF-8, so a file declaring another encoding compares text keys
	// by exact spelling only.
	if ok && nonUTF8 && strings.HasPrefix(canonical, "string:") {
		return canonicalPythonStringSourceKey(n, src)
	}
	return canonical, ok
}

// pythonDeclaresNonUTF8 reports a PEP 263 encoding declaration on line 1 or 2 naming an encoding
// other than UTF-8. It is a variable so a test can check that each file header is scanned once.
var pythonDeclaresNonUTF8 = func(src []byte) bool {
	lines := bytes.SplitN(src, []byte("\n"), 3)
	for _, line := range lines[:min(2, len(lines))] {
		if m := pythonCodingRE.FindSubmatch(line); m != nil {
			enc := strings.ReplaceAll(strings.ToLower(string(m[1])), "_", "-")
			return enc != "utf-8" && enc != "utf8"
		}
	}
	return false
}

func pythonKeyNode(n *sitter.Node, src []byte, neg, signed bool) (string, bool) {
	if n == nil || n.HasError() {
		return "", false
	}
	switch n.Type() {
	case "parenthesized_expression":
		if n.NamedChildCount() != 1 {
			return "", false
		}
		return pythonKeyNode(n.NamedChild(0), src, neg, signed)
	case "unary_operator":
		if n.NamedChildCount() != 1 || n.ChildCount() < 2 {
			return "", false
		}
		op := n.Child(0)
		if op == nil {
			return "", false
		}
		switch op.Type() {
		case "+":
			return pythonKeyNode(n.NamedChild(0), src, neg, true)
		case "-":
			return pythonKeyNode(n.NamedChild(0), src, !neg, true)
		default:
			return "", false
		}
	case "string":
		if signed {
			return "", false // +/-'a' raises TypeError in Python; never a replaced key
		}
		if canonical, ok := canonicalPythonStringKey(n, src); ok {
			return canonical, true
		}
		return canonicalPythonStringSourceKey(n, src)
	case "concatenated_string":
		if signed {
			return "", false
		}
		// Adjacent literals join after each part is decoded under its own prefix: 'a' r'\x' == 'a\\x'.
		var b strings.Builder
		for i := 0; i < int(n.NamedChildCount()); i++ {
			part, ok := canonicalPythonStringKey(n.NamedChild(i), src)
			if !ok {
				return canonicalPythonStringSourceKey(n, src)
			}
			b.WriteString(strings.TrimPrefix(part, "string:"))
		}
		return "string:" + b.String(), true
	case "integer", "float":
		text := strings.TrimSpace(n.Content(src))
		if neg {
			text = "-" + text
		}
		v, ok := pythonNumberKey(text)
		if !ok {
			return "", false
		}
		return "number:" + v, true
	case "true", "false":
		canonical, ok := canonicalLiteralKey(strings.TrimSpace(n.Content(src)))
		if !ok {
			return "", false
		}
		if !neg {
			return canonical, true
		}
		// A signed bool is a number: -True is -1, +False is 0.
		v, ok := pythonNumberKey("-" + strings.TrimPrefix(canonical, "number:"))
		if !ok {
			return "", false
		}
		return "number:" + v, true
	case "none":
		if signed {
			return "", false // +None and -None raise TypeError in Python; never a replaced key
		}
		return canonicalLiteralKey(strings.TrimSpace(n.Content(src)))
	}
	return "", false
}

// canonicalPythonStringKey decodes a supported text literal key: no prefix or one of r/R/u/U, with
// matching single, double, triple-single or triple-double quotes, decoded the same way either way.
// Bytes, f-strings and interpolation never decode as text; undecodable text falls back to
// canonicalPythonStringSourceKey. Unlike decodeSimplePyString in python_facts_cgo.go (deliberately
// conservative for field sensitivity), this decoder evaluates dictionary keys and must not be
// unified with it.
func canonicalPythonStringKey(n *sitter.Node, src []byte) (string, bool) {
	var start, end *sitter.Node
	for i := 0; i < int(n.NamedChildCount()); i++ {
		ch := n.NamedChild(i)
		switch ch.Type() {
		case "string_start":
			start = ch
		case "string_end":
			end = ch
		}
	}
	if start == nil || end == nil {
		return "", false
	}
	startText := start.Content(src)
	if len(startText) < 1 {
		return "", false
	}
	quote := startText[len(startText)-1]
	if quote != '\'' && quote != '"' {
		return "", false
	}
	// Triple-quoted keys keep the same decoded value as their single-quoted spelling, so the
	// quote text itself (""" or ''') must match on both sides.
	quoteLen := 1
	if len(startText) >= 3 && startText[len(startText)-2] == quote && startText[len(startText)-3] == quote {
		quoteLen = 3
	}
	if end.Content(src) != startText[len(startText)-quoteLen:] {
		return "", false
	}
	prefix := startText[:len(startText)-quoteLen]
	raw := false
	switch prefix {
	case "":
	case "r", "R":
		raw = true
	case "u", "U":
	default:
		return "", false
	}
	var b strings.Builder
	for i := 0; i < int(n.NamedChildCount()); i++ {
		ch := n.NamedChild(i)
		switch ch.Type() {
		case "string_start", "string_end":
			continue
		case "string_content", "escape_sequence":
			// The tokenizer reads CRLF and CR line breaks as "\n" before decoding, raw or not.
			text := pythonSourceNewlines.Replace(ch.Content(src))
			if raw {
				b.WriteString(text)
				continue
			}
			decoded, ok := decodePythonStringEscapes(text)
			if !ok {
				return "", false
			}
			b.WriteString(decoded)
		default:
			return "", false // interpolation, format specifier or composite content
		}
	}
	return "string:" + b.String(), true
}

// canonicalPythonStringSourceKey keeps the exact source spelling of a text key that cannot be decoded
// (malformed or unsupported escapes, or adjacent literals with such a part or a bytes or f-string
// part) when the source starts and ends with the same quote character, as canonicalLiteralKey
// accepted before evaluation. It uses a separate
// namespace, so identical spellings still match while a source key never equals a decoded text key.
// Signed text stays unclassified (rejected before this call), as do standalone bytes and f-string
// literals, which do not start with a quote. Only interpolated parts exclude a text key.
func canonicalPythonStringSourceKey(n *sitter.Node, src []byte) (string, bool) {
	text := strings.TrimSpace(n.Content(src))
	if len(text) < 2 || (text[0] != '\'' && text[0] != '"') || text[len(text)-1] != text[0] {
		return "", false
	}
	if pythonStringHasInterpolation(n) {
		return "", false
	}
	return "source:" + text, true
}

// pythonStringHasInterpolation reports a nested interpolation or format specifier, such as an
// f-string placeholder. Only interpolated parts are excluded; non-interpolated f-string or bytes
// parts inside adjacent literals still match their identical source spelling.
func pythonStringHasInterpolation(n *sitter.Node) bool {
	stack := []*sitter.Node{n}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if c.Type() == "interpolation" || c.Type() == "format_specifier" {
			return true
		}
		for i := 0; i < int(c.ChildCount()); i++ {
			stack = append(stack, c.Child(i))
		}
	}
	return false
}

// decodePythonStringEscapes decodes the common Python string escapes in one non-raw string content.
// Unknown escapes keep their backslash verbatim, while named escapes, incomplete escapes and
// out-of-range code points are rejected so no replacement character or guessed value is produced.
func decodePythonStringEscapes(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		e := s[i+1]
		switch e {
		case '\\':
			b.WriteByte('\\')
			i += 2
		case '\'':
			b.WriteByte('\'')
			i += 2
		case '"':
			b.WriteByte('"')
			i += 2
		case 'a':
			b.WriteByte('\a')
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'v':
			b.WriteByte('\v')
			i += 2
		case '\n':
			i += 2
		case '\r':
			if i+2 < len(s) && s[i+2] == '\n' {
				i += 3
			} else {
				i += 2
			}
		case 'x', 'u', 'U':
			width := 2
			if e == 'u' {
				width = 4
			} else if e == 'U' {
				width = 8
			}
			if i+2+width > len(s) {
				return "", false
			}
			digits := s[i+2 : i+2+width]
			// ParseUint with base 16 also rejects signs and underscores; the width check above keeps
			// the escape to exactly 2/4/8 digits.
			v64, err := strconv.ParseUint(digits, 16, 32)
			if err != nil {
				return "", false
			}
			v := uint32(v64)
			if e != 'x' && (v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) {
				return "", false
			}
			b.WriteRune(rune(v))
			i += 2 + width
		case 'N':
			return "", false
		default:
			if e >= '0' && e <= '7' {
				j := i + 1
				end := j + 3
				if end > len(s) {
					end = len(s)
				}
				for j < end && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				var v rune
				for _, d := range []byte(s[i+1 : j]) {
					v = v*8 + rune(d-'0')
				}
				b.WriteRune(v)
				i = j
			} else {
				b.WriteByte('\\')
				b.WriteByte(e)
				i += 2
			}
		}
	}
	return b.String(), true
}

var (
	pythonCodingRE       = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`)
	pythonSourceNewlines = strings.NewReplacer("\r\n", "\n", "\r", "\n")
	pythonDecimalIntRE   = regexp.MustCompile(`^[0-9](?:_?[0-9])*$`)
	pythonPrefixedIntRE  = map[byte]*regexp.Regexp{
		'x': regexp.MustCompile(`^(?:_?[0-9a-fA-F])+$`),
		'o': regexp.MustCompile(`^(?:_?[0-7])+$`),
		'b': regexp.MustCompile(`^(?:_?[01])+$`),
	}
	pythonIntBase = map[byte]int{'x': 16, 'o': 8, 'b': 2}
	pythonFloatRE = regexp.MustCompile(`^(?:[0-9](?:_?[0-9])*)?(?:\.(?:[0-9](?:_?[0-9])*)?)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?$`)
)

// isPythonFloatLiteral reports a Python float literal: a point or an exponent, and a digit in the
// mantissa. A bare digit string is an int literal or a syntax error (010), never a float.
func isPythonFloatLiteral(s string) bool {
	if !pythonFloatRE.MatchString(s) || !strings.ContainsAny(s, ".eE") {
		return false
	}
	mantissa, _, _ := strings.Cut(strings.ToLower(s), "e")
	return strings.ContainsAny(mantissa, "0123456789")
}

// pythonNumberKey returns the exact value of a supported Python int or float literal (with an optional
// unary sign) as a canonical string, so keys that Python treats as equal, such as 0x10, 0o20, 1_6, 16
// and 16.0, share one key. Integers are compared as arbitrary-precision values, never through float64,
// so adjacent integers above 2**53 stay distinct. Anything else, including names like inf, is unsupported.
func pythonNumberKey(s string) (string, bool) {
	neg := false
	if s != "" && (s[0] == '-' || s[0] == '+') {
		neg = s[0] == '-'
		s = s[1:]
	}
	var n *big.Int
	if i, ok := pythonIntLiteral(s); ok {
		n = i
	} else if isPythonFloatLiteral(s) {
		f, err := strconv.ParseFloat(strings.ReplaceAll(s, "_", ""), 64)
		if err != nil || math.IsInf(f, 0) {
			return "", false
		}
		if f != math.Trunc(f) {
			if neg {
				f = -f
			}
			return strconv.FormatFloat(f, 'g', -1, 64), true
		}
		n, _ = new(big.Float).SetFloat64(f).Int(nil)
	} else {
		return "", false
	}
	if neg {
		n.Neg(n)
	}
	return n.String(), true
}

// pythonIntLiteral parses a Python 3 integer literal: decimal without a leading zero (except zero
// itself), or a 0x/0o/0b prefix in either case, with single underscores between digits.
func pythonIntLiteral(s string) (*big.Int, bool) {
	if len(s) > 2 && s[0] == '0' {
		p := s[1] | 0x20 // lower-case the prefix letter
		if re, ok := pythonPrefixedIntRE[p]; ok {
			if !re.MatchString(s[2:]) {
				return nil, false
			}
			return new(big.Int).SetString(strings.ReplaceAll(s[2:], "_", ""), pythonIntBase[p])
		}
	}
	if !pythonDecimalIntRE.MatchString(s) {
		return nil, false
	}
	digits := strings.ReplaceAll(s, "_", "")
	if len(digits) > 1 && digits[0] == '0' && strings.Trim(digits, "0") != "" {
		return nil, false // 010 is a syntax error in Python 3
	}
	return new(big.Int).SetString(digits, 10)
}

func directOpen(n *sitter.Node, src []byte) bool {
	fn := n.ChildByFieldName("function")
	return fn != nil && strings.TrimSpace(fn.Content(src)) == "open"
}

func isWithResource(n *sitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Type() == "with_item" {
			return true
		}
		if p.Type() == "with_statement" || p.Type() == "module" {
			return false
		}
	}
	return false
}

func fStringLog(n *sitter.Node, src []byte) bool {
	text := n.Content(src)
	if !fStringRE.MatchString(text) {
		return false
	}
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return false
	}
	name := strings.TrimSpace(fn.Content(src))
	for _, suffix := range []string{".debug", ".info", ".warning", ".error", ".critical", ".exception", ".log"} {
		if strings.HasSuffix(name, suffix) && (strings.HasPrefix(name, "logging.") || strings.HasPrefix(name, "logger.")) {
			return true
		}
	}
	return false
}

func importBindings(text string) map[string]bool {
	out := map[string]bool{}
	text = strings.TrimSpace(text)
	if strings.HasPrefix(text, "from ") {
		if i := strings.Index(text, " import "); i >= 0 {
			for _, part := range strings.Split(text[i+8:], ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) == 0 || fields[0] == "*" {
					continue
				}
				name := fields[0]
				if len(fields) >= 3 && fields[1] == "as" {
					name = fields[2]
				}
				out[name] = true
			}
		}
		return out
	}
	if strings.HasPrefix(text, "import ") {
		for _, part := range strings.Split(strings.TrimPrefix(text, "import "), ",") {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) == 0 {
				continue
			}
			name := strings.Split(fields[0], ".")[0]
			if len(fields) >= 3 && fields[1] == "as" {
				name = fields[2]
			}
			out[name] = true
		}
	}
	return out
}

func isTypeCheckingImport(n *sitter.Node, src []byte) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Type() == "if_statement" {
			return strings.Contains(p.Content(src), "TYPE_CHECKING")
		}
		if p.Type() == "module" {
			break
		}
	}
	return false
}

func exportedNames(root *sitter.Node, src []byte) map[string]bool {
	out := map[string]bool{}
	text := string(src)
	re := regexp.MustCompile(`(?s)__all__\s*=\s*\[([^]]*)\]`)
	m := re.FindStringSubmatch(text)
	if len(m) == 2 {
		for _, q := range regexp.MustCompile(`['"]([^'"]+)['"]`).FindAllStringSubmatch(m[1], -1) {
			out[q[1]] = true
		}
	}
	return out
}

func hasReference(root *sitter.Node, src []byte, name string, decl *sitter.Node) bool {
	stack := []*sitter.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Type() == "import_statement" || n.Type() == "import_from_statement" {
			if n == decl {
				continue
			}
		}
		if n.Type() == "identifier" && n.Content(src) == name && !isBindingName(n) && !isShadowedByParameter(n, src, name) {
			return true
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			stack = append(stack, n.Child(i))
		}
	}
	return false
}

func isBindingName(n *sitter.Node) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p.Type() {
		case "parameters", "import_statement", "import_from_statement":
			return true
		case "assignment":
			return isDescendantOf(n, p.ChildByFieldName("left"))
		case "function_definition", "module":
			return false
		}
	}
	return false
}

func isDescendantOf(n, ancestor *sitter.Node) bool {
	for p := n; p != nil; p = p.Parent() {
		if p == ancestor {
			return true
		}
	}
	return false
}

func isShadowedByParameter(n *sitter.Node, src []byte, name string) bool {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if p.Type() != "function_definition" {
			continue
		}
		params := p.ChildByFieldName("parameters")
		if params != nil && parameterNames(params.Content(src))[name] {
			return true
		}
	}
	return false
}

func parameterNames(s string) map[string]bool {
	out := map[string]bool{}
	for _, p := range splitParams(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "("), ")"))) {
		name := strings.TrimSpace(strings.SplitN(strings.TrimSpace(p), "=", 2)[0])
		if i := strings.IndexAny(name, ":["); i >= 0 {
			name = strings.TrimSpace(name[:i])
		}
		name = strings.TrimLeft(name, "*")
		if name != "" && name != "/" {
			out[name] = true
		}
	}
	return out
}
