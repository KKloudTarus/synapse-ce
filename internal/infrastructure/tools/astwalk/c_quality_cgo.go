//go:build cgo

package astwalk

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

const (
	// maxCFuncVarsNodes bounds the per-function tree walk cFunctionVars performs, so a single
	// multi-megabyte function in untrusted source cannot turn variable resolution into an uncapped walk.
	maxCFuncVarsNodes = 20000
	maxCPerRule       = 20
	maxCTotal         = 100
	maxCDepth         = 256
	maxCNodes         = 20_000
	maxCWork          = 100_000
	maxCCandidates    = 2_000
)

var (
	cCommentedCodeRE    = regexp.MustCompile(`^\s*(?:void|int|char|long|float|double|struct|typedef|for|if|while)\b`)
	cMagicNumberRE      = regexp.MustCompile(`(?:==|!=|<=|>=|<|>)\s*([2-9]|[1-9][0-9]+)\b`)
	cSingleLetterDeclRE = regexp.MustCompile(`^(?:(?:signed|unsigned|const|static)\s+)*(?:int|char|long|short|float|double)\s+([a-zA-Z])\s*[;=]`)
	cSensitiveNameRE    = regexp.MustCompile(`(?i)(?:password|secret|token|api[_-]?key|private[_-]?key)`)
)

func cFindings(ctx context.Context, root *sitter.Node, src []byte, rel string) []QualityFinding {
	findings, _ := cFindingsLimit(ctx, root, src, rel, maxCTotal)
	return findings
}

func cFindingsLimit(ctx context.Context, root *sitter.Node, src []byte, rel string, limit int) ([]QualityFinding, bool) {
	if root == nil {
		return nil, false
	}
	type candidate struct {
		key string
		n   *sitter.Node
	}
	candidates := make([]candidate, 0, 16)
	truncated := false
	// funcVarMemo caches each function's variable-type facts (cFunctionVars) so detectors that need them
	// resolve an operand or returned name in O(1) after the first lookup, keeping the whole walk linear.
	funcVarMemo := map[*sitter.Node]map[string]cVarInfo{}
	nullMemo := map[*sitter.Node]map[string]bool{} // the same for cNullVars
	emit := func(key string, n *sitter.Node) {
		if n != nil {
			if _, ok := cRuntimeRules[key]; ok {
				candidates = append(candidates, candidate{key: key, n: n})
			}
		}
	}

	type frame struct {
		n     *sitter.Node
		depth int
	}
	stack := []frame{{n: root}}
	nodes, work := 0, 0
	for len(stack) > 0 {
		if nodes >= maxCNodes || work >= maxCWork {
			truncated = true
			break
		}
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.n == nil {
			continue
		}
		nodes++
		if f.n.StartByte() > f.n.EndByte() || f.n.EndByte() > uint32(len(src)) {
			truncated = true
			continue
		}
		if !f.n.HasError() || f.n == root || f.n.Type() == "ERROR" {
			before := len(candidates)
			cMatchNode(ctx, f.n, src, emit, funcVarMemo, nullMemo)
			work += len(candidates) - before + 1
			if len(candidates) >= maxCCandidates {
				truncated = true
				break
			}
		}
		if f.depth >= maxCDepth {
			if f.n.ChildCount() > 0 {
				truncated = true
			}
			continue
		}
		for i := int(f.n.ChildCount()) - 1; i >= 0; i-- {
			if nodes+len(stack) >= maxCNodes || work+len(stack) >= maxCWork {
				truncated = true
				break
			}
			if child := f.n.Child(i); child != nil {
				stack = append(stack, frame{n: child, depth: f.depth + 1})
			}
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if left.n.StartByte() != right.n.StartByte() {
			return left.n.StartByte() < right.n.StartByte()
		}
		return left.key < right.key
	})

	out := make([]QualityFinding, 0, min(limit, 16))
	seen := map[string]bool{}
	perRule := map[string]int{}
	for _, cand := range candidates {
		line := int(cand.n.StartPoint().Row) + 1
		identity := cand.key + "\x00" + strconv.Itoa(line)
		if seen[identity] {
			continue
		}
		seen[identity] = true
		if len(out) >= limit || perRule[cand.key] >= maxCPerRule {
			truncated = true
			continue
		}
		ruleDef := cRuntimeRules[cand.key]
		out = append(out, QualityFinding{
			Kind:        ruleDef.kind,
			Rule:        ruleDef.rule,
			CWE:         ruleDef.cwe,
			Severity:    ruleDef.severity,
			Title:       ruleDef.title,
			Description: ruleDef.description,
			File:        rel,
			Line:        line,
		})
		perRule[cand.key]++
	}
	return out, truncated
}

func cMatchNode(ctx context.Context, n *sitter.Node, src []byte, emit func(string, *sitter.Node), memo map[*sitter.Node]map[string]cVarInfo, nullMemo map[*sitter.Node]map[string]bool) {
	t := n.Type()
	text := n.Content(src)

	switch t {
	case "call_expression":
		cMatchCall(n, text, src, emit)
	case "declaration":
		cMatchDeclaration(n, text, src, emit)
	case "cast_expression":
		cMatchCast(n, text, src, emit)
	case "for_statement":
		cMatchFor(n, text, src, emit)
	case "return_statement":
		cMatchReturn(ctx, n, text, src, emit, memo)
	case "binary_expression":
		cMatchBinary(ctx, n, text, src, emit, memo)
	case "pointer_expression":
		cMatchPointer(ctx, n, text, src, emit, nullMemo)
	case "field_expression":
		cMatchField(ctx, n, text, src, emit, nullMemo)
	case "function_definition":
		cMatchFunction(n, text, src, emit)
	case "goto_statement":
		cMatchGoto(n, text, src, emit)
	case "preproc_def", "preproc_function_def":
		cMatchPreproc(n, text, emit)
	case "comment":
		cMatchComment(n, text, emit)
	case "switch_statement":
		cMatchSwitch(n, text, src, emit)
	case "compound_statement":
		cMatchCompound(n, src, emit)
	}
}

func cMatchPointer(ctx context.Context, n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node), nullMemo map[*sitter.Node]map[string]bool) {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "*") {
		arg := strings.TrimSpace(strings.TrimPrefix(trimmed, "*"))
		if arg != "" && !strings.Contains(arg, " ") && !strings.Contains(arg, "(") {
			fn := cEnclosingFunction(n)
			if fn != nil {
				if cNullVars(ctx, fn, src, nullMemo)[arg] && !cIsPointerGuarded(n, arg, src) {
					emit("null-pointer-dereference", n)
				}
			}
		}
	}
}

func cMatchField(ctx context.Context, n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node), nullMemo map[*sitter.Node]map[string]bool) {
	if strings.Contains(text, "->") {
		parts := strings.Split(text, "->")
		if len(parts) > 0 {
			ptr := strings.TrimSpace(parts[0])
			if ptr != "" && !strings.Contains(ptr, " ") {
				fn := cEnclosingFunction(n)
				if fn != nil {
					if cNullVars(ctx, fn, src, nullMemo)[ptr] && !cIsPointerGuarded(n, ptr, src) {
						emit("null-pointer-dereference", n)
					}
				}
			}
		}
	}
}

func cMatchCall(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	callee := cCallName(n, src)
	args := cCallArgs(n)

	// Memory & Allocation Rules
	if callee == "alloca" && cInLoop(n) {
		emit("alloca-in-loop", n)
	}
	if callee == "memcpy" || callee == "memmove" {
		if len(args) >= 3 {
			arg3 := args[2].Content(src)
			if (strings.Contains(arg3, "sizeof(src)") && !strings.Contains(arg3, "sizeof(dst)")) || !cIsMemcpyGuarded(n, src) {
				emit("unbounded-memcpy-size", n)
			}
		}
	}
	if callee == "malloc" || callee == "calloc" {
		if len(args) >= 1 {
			arg1 := args[0].Content(src)
			if strings.Contains(arg1, "strlen(") && !strings.Contains(arg1, "+ 1") && !strings.Contains(arg1, "+1") {
				emit("off-by-one-null-terminator", n)
			}
			if strings.Contains(arg1, "*") && !strings.Contains(arg1, "sizeof") && !cIsMulGuarded(n, src) {
				emit("multiplication-overflow-malloc", n)
			}
			if strings.Contains(arg1, "sizeof(struct ") && !strings.Contains(arg1, "+") && !strings.Contains(arg1, "*") {
				emit("flexible-array-member-misuse", n)
			}
		}
		if cResultUnchecked(n, src) {
			emit("unchecked-malloc-return", n)
		}
	}
	if callee == "strncpy" {
		if len(args) >= 3 {
			arg3 := args[2].Content(src)
			if strings.Contains(arg3, "sizeof(") && !strings.Contains(arg3, "- 1") && !strings.Contains(arg3, "-1") {
				if len(args) >= 1 && !cHasExplicitNullTermination(n, args[0], src) {
					emit("strncpy-missing-null-termination", n)
				}
			}
		}
	}
	if callee == "memset" {
		if strings.Contains(text, "secret") || strings.Contains(text, "password") || strings.Contains(text, "key") || (len(args) >= 3 && cIsLocalBufferClearedBeforeReturn(n, args[0], src)) {
			emit("memset-cleared-by-compiler", n)
		}
	}

	// Format String Rules
	if callee == "printf" || callee == "sprintf" || callee == "fprintf" || callee == "snprintf" {
		idx := 0
		if callee == "fprintf" || callee == "sprintf" {
			idx = 1
		} else if callee == "snprintf" {
			idx = 2
		}
		if len(args) > idx {
			fmtArg := args[idx]
			if fmtArg.Type() != "string_literal" {
				emit("printf-non-literal-format", n)
			} else {
				fmtText := fmtArg.Content(src)
				if strings.Contains(fmtText, "%n") {
					emit("percent-n-specifier-used", n)
				}
			}
		}
	}
	if callee == "syslog" {
		if len(args) >= 2 {
			fmtArg := args[1]
			if fmtArg.Type() != "string_literal" {
				emit("syslog-variable-format", n)
			}
		}
	}

	// Null Check Rules
	if callee == "fopen" {
		if cResultUnchecked(n, src) {
			emit("unchecked-fopen-return", n)
		}
	}
	if callee == "getenv" {
		if cResultUnchecked(n, src) {
			emit("unchecked-getenv-return", n)
		}
	}

	// Signal & Thread Rules
	if (callee == "printf" || callee == "malloc" || callee == "free" || callee == "sprintf") && cInSignalHandler(n, src) {
		emit("signal-handler-async-unsafe", n)
	}
	if callee == "pthread_create" && !cHasPthreadJoin(n, src) {
		emit("pthread-join-missing", n)
	}

	// Crypto Rules
	if callee == "rand" || callee == "random" {
		emit("insecure-rand-function", n)
	}
	if callee == "DES_ecb_encrypt" || callee == "DES_ncbc_encrypt" || strings.HasPrefix(callee, "DES_") {
		emit("deprecated-des-cipher", n)
	}
	if callee == "MD5_Init" || callee == "MD5" || callee == "SHA1_Init" || callee == "SHA1" {
		emit("insecure-md5-hashing", n)
	}
	if callee == "SSLv2_client_method" || callee == "SSLv3_client_method" || callee == "TLSv1_client_method" || strings.Contains(text, "SSLv23") || strings.Contains(text, "SSLv2") || strings.Contains(text, "SSLv3") || strings.Contains(text, "TLSv1_client") {
		emit("insecure-ssl-version", n)
	}
}

func cMatchDeclaration(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	if cIsVLA(n, src) {
		emit("vla-stack-allocation", n)
	}
	if cIsLargeStackAllocation(n, src) {
		emit("stack-array-large-allocation", n)
	}

	if strings.Contains(text, "...") && (strings.Contains(text, "*fmt") || strings.Contains(text, "const char *")) {
		if !strings.Contains(text, "__attribute__") && !strings.Contains(text, "format") {
			emit("custom-varargs-missing-format-attr", n)
		}
	}
	if cParameterCount(n, src) > 7 {
		emit("excessive-parameters", n)
	}

	// Volatile used for synchronization loop flag
	if strings.HasPrefix(strings.TrimSpace(text), "volatile int ") || strings.HasPrefix(strings.TrimSpace(text), "volatile bool ") || strings.Contains(text, "volatile int") {
		fn := cEnclosingFunction(n)
		if fn != nil && (strings.Contains(fn.Content(src), "while (") || strings.Contains(fn.Content(src), "pthread_")) {
			emit("volatile-used-for-synchronization", n)
		} else if strings.Contains(string(src), "while (") || strings.Contains(string(src), "ready") || strings.Contains(string(src), "flag") {
			emit("volatile-used-for-synchronization", n)
		}
	}

	// Static IV initialization
	lowerText := strings.ToLower(text)
	if (strings.Contains(lowerText, "iv[") || strings.Contains(lowerText, "iv =") || strings.Contains(lowerText, "nonce")) &&
		(strings.Contains(text, "{0}") || strings.Contains(text, "{ 0 }")) {
		emit("static-iv-initialization", n)
	}

	// Hardcoded secret keys in declaration
	if cSensitiveNameRE.MatchString(text) && strings.Contains(text, "\"") && !strings.Contains(text, "\"\"") {
		if !strings.Contains(text, "getenv") && !strings.Contains(text, "secure") {
			emit("hardcoded-cryptographic-key", n)
		}
	}

	// Single letter identifier in long function scope
	if cSingleLetterDeclRE.MatchString(text) && !cInForInit(n) {
		fn := cEnclosingFunction(n)
		if fn != nil && cStatementCount(fn) > 30 {
			emit("single-letter-identifier", n)
		}
	}
}

func cMatchCast(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	typeDesc := n.ChildByFieldName("type")
	val := n.ChildByFieldName("value")
	if typeDesc == nil || val == nil {
		return
	}
	tText := strings.TrimSpace(typeDesc.Content(src))
	vText := strings.TrimSpace(val.Content(src))

	// Unaligned pointer cast: casting char*/uint8_t*/void* to int*/uint32_t*/uint64_t*/long*
	if strings.HasSuffix(tText, "*") {
		targetBase := strings.TrimSpace(strings.TrimSuffix(tText, "*"))
		if targetBase == "uint32_t" || targetBase == "uint64_t" || targetBase == "int" || targetBase == "long" || targetBase == "int32_t" || targetBase == "int64_t" {
			if strings.Contains(vText, "char") || strings.Contains(vText, "uint8_t") || strings.Contains(vText, "void") || strings.Contains(vText, "byte") || strings.Contains(vText, "raw") {
				emit("unaligned-pointer-cast", n)
			}
		}
	}
	// Integer truncation cast
	if (tText == "short" || tText == "char" || tText == "int8_t" || tText == "uint8_t" || tText == "int16_t" || tText == "uint16_t") &&
		!cIsTruncationGuarded(n, src) {
		emit("integer-truncation-cast", n)
	}
	// Lossy pointer to int cast
	if (tText == "int" || tText == "uint32_t" || tText == "unsigned int" || tText == "int32_t") &&
		(strings.Contains(vText, "*") || strings.Contains(vText, "ptr") || strings.Contains(vText, "addr")) {
		emit("lossy-pointer-to-int-cast", n)
	}
}

func cMatchFor(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	cond := n.ChildByFieldName("condition")
	if cond != nil {
		condText := cond.Content(src)
		if strings.Contains(condText, "<= sizeof(") || strings.Contains(condText, "<= BUFFER_SIZE") || strings.Contains(condText, "<= 10") {
			emit("stack-buffer-overflow-loop", n)
		}
	}
}

func cMatchReturn(ctx context.Context, n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node), memo map[*sitter.Node]map[string]cVarInfo) {
	fn := cEnclosingFunction(n)
	if fn == nil {
		return
	}
	// `return &X;` (address of a local) or `return X;` (a local array decaying to a pointer) can dangle.
	body := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), "return")), ";")
	body = strings.TrimSpace(body)
	addrOf := strings.HasPrefix(body, "&")
	varName := strings.TrimSpace(strings.TrimPrefix(body, "&"))
	if !cIsPlainIdentifier(varName) {
		return // &arr[i], &s.field, &*p, ...: keep the rule precise rather than guess
	}
	info, ok := cFunctionVars(ctx, fn, src, memo)[varName]
	if !ok || !info.isLocal || info.isStatic {
		return // a global or static is not stack storage
	}
	// `return &X` dangles for any non-static local (or parameter). `return X` dangles when X is a local
	// array, which decays to a pointer into the stack frame. Returning a scalar local by value is fine.
	// This catches an initialized local (`int x = 42; return &x;`) the previous `int x;` text match missed.
	if addrOf || info.isArray {
		emit("dangling-stack-pointer-return", n)
	}
}

func cMatchBinary(ctx context.Context, n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node), memo map[*sitter.Node]map[string]cVarInfo) {
	op := ""
	left := n.ChildByFieldName("left")
	right := n.ChildByFieldName("right")
	for i := 0; i < int(n.ChildCount()); i++ {
		c := n.Child(i)
		if c != left && c != right {
			op = c.Content(src)
			break
		}
	}

	if op == "<" || op == ">" || op == "<=" || op == ">=" || op == "==" || op == "!=" {
		if left != nil && right != nil {
			lText := strings.TrimSpace(left.Content(src))
			rText := strings.TrimSpace(right.Content(src))
			// Text heuristic: a type keyword appears directly in an operand (e.g. count < sizeof(buf)).
			byText := (strings.Contains(lText, "signed") || strings.Contains(rText, "signed") || strings.Contains(lText, "int ") || strings.Contains(lText, "count")) &&
				(strings.Contains(rText, "unsigned") || strings.Contains(lText, "unsigned") || strings.Contains(rText, "size_t") || strings.Contains(rText, "buf_size") || strings.Contains(rText, "len") || strings.Contains(rText, "sizeof"))
			// Declared-type check: both operands are integer variables of opposite signedness, resolved
			// from their declarations. Catches the textbook `if (a < b)` where the types are not in the
			// operand text (a is `unsigned int`, b is `int`).
			byType := false
			if left.Type() == "identifier" && right.Type() == "identifier" {
				vars := cFunctionVars(ctx, cEnclosingFunction(n), src, memo)
				li, lok := vars[lText]
				ri, rok := vars[rText]
				byType = lok && rok && li.isInteger && ri.isInteger && li.isUnsigned != ri.isUnsigned
			}
			if byText || byType {
				// A local range check (`x >= 0`) makes the comparison safe. Scope that guard to the enclosing
				// control-flow construct rather than the whole file, so an unrelated `>= 0` elsewhere does not
				// silently suppress every signed/unsigned comparison in the translation unit.
				if !strings.Contains(text, "(size_t)") && !strings.Contains(cEnclosingGuardText(n, src), ">= 0") {
					emit("signed-unsigned-comparison", n)
				}
			}
		}
	}
	if op == "+" || op == "-" || op == "*" {
		if left != nil && right != nil && !cIsOverflowGuarded(n, src) {
			if left.Type() == "identifier" || right.Type() == "identifier" || left.Type() == "binary_expression" || right.Type() == "binary_expression" {
				p := n.Parent()
				if p != nil && (p.Type() == "init_declarator" || p.Type() == "assignment_expression" || p.Type() == "binary_expression") {
					emit("signed-integer-overflow", n)
				}
			}
		}
	}
	if op == "<<" || op == ">>" {
		if right != nil {
			rText := strings.TrimSpace(right.Content(src))
			if val, err := strconv.Atoi(rText); err == nil && (val >= 32 || val < 0) {
				emit("shift-count-overflow", n)
			} else if (strings.Contains(rText, "shift") || strings.Contains(rText, "count") || strings.Contains(rText, "32")) && !cIsShiftGuarded(n, src) {
				emit("shift-count-overflow", n)
			}
		}
	}
	if op == "/" || op == "%" {
		if right != nil {
			rText := strings.TrimSpace(right.Content(src))
			if rText == "0" || (!cIsDivisorGuarded(n, rText, src) && right.Type() == "identifier") {
				emit("divide-by-zero-hazard", n)
			}
		}
	}
	if cMagicNumberRE.MatchString(text) && !cInForInit(n) {
		emit("magic-numbers-in-logic", n)
	}
}

func cMatchFunction(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	if strings.Contains(text, "...") && (strings.Contains(text, "*fmt") || strings.Contains(text, "const char *")) {
		if !strings.Contains(text, "__attribute__") && !strings.Contains(text, "format") {
			emit("custom-varargs-missing-format-attr", n)
		}
	}
	if cStatementCount(n) > 50 {
		emit("long-function-body", n)
	}
	if cParameterCount(n, src) > 7 {
		emit("excessive-parameters", n)
	}
	nestBudget := maxCFuncVarsNodes
	if cMaxControlNesting(n, &nestBudget) > 4 {
		emit("deeply-nested-control-flow", n)
	}
}

func cMatchGoto(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	label := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text, "goto"), ";"))
	if label != "" && cIsBackwardGoto(n, src, label) {
		emit("goto-backward-jump", n)
	}
}

func cMatchPreproc(n *sitter.Node, text string, emit func(string, *sitter.Node)) {
	if strings.HasPrefix(strings.TrimSpace(text), "#define") && strings.Contains(text, "(") {
		if cMacroMissingParens(text) {
			emit("macro-missing-parentheses", n)
		}
	}
}

func cMatchComment(n *sitter.Node, text string, emit func(string, *sitter.Node)) {
	clean := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "//"), "/*"))
	upper := strings.ToUpper(clean)
	if strings.Contains(upper, "TODO:") || strings.Contains(upper, "FIXME:") {
		emit("todo-comment-left", n)
	}
	if cCommentedCodeRE.MatchString(clean) && !strings.Contains(clean, "Tracked") && !strings.Contains(clean, "TODO") {
		emit("commented-out-c-code", n)
	}
}

func cMatchSwitch(n *sitter.Node, text string, src []byte, emit func(string, *sitter.Node)) {
	if cHasDuplicateSwitchCases(n, src) {
		emit("duplicate-switch-cases", n)
	}
}

func cMatchCompound(n *sitter.Node, src []byte, emit func(string, *sitter.Node)) {
	count := int(n.NamedChildCount())
	for i := 0; i < count-1; i++ {
		c := n.NamedChild(i)
		if c.Type() == "return_statement" {
			emit("unreachable-code-after-return", n.NamedChild(i+1))
			break
		}
	}
}

// Helpers

func cCallName(n *sitter.Node, src []byte) string {
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return ""
	}
	return strings.TrimSpace(fn.Content(src))
}

func cCallArgs(n *sitter.Node) []*sitter.Node {
	args := n.ChildByFieldName("arguments")
	if args == nil {
		return nil
	}
	var out []*sitter.Node
	for i := 0; i < int(args.NamedChildCount()); i++ {
		out = append(out, args.NamedChild(i))
	}
	return out
}

func cInLoop(n *sitter.Node) bool {
	curr := n.Parent()
	for curr != nil {
		switch curr.Type() {
		case "for_statement", "while_statement", "do_statement":
			return true
		}
		curr = curr.Parent()
	}
	return false
}

func cInForInit(n *sitter.Node) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "for_statement" {
			init := curr.ChildByFieldName("initializer")
			if init != nil && (init == n || (init.StartByte() <= n.StartByte() && n.EndByte() <= init.EndByte())) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}

// cNullVars returns the variables that fn itself sets to a null pointer: a plain assignment
// `name = NULL` or a declaration `T *name = 0`. The left side must be exactly an identifier, so writing
// zero through a pointer (`*name = 0`) or into a member (`s->name = 0`) does not count. Like
// cFunctionVars it is memoized per function and bounded: walking the function again for every
// dereference would take quadratic time.
func cNullVars(ctx context.Context, fn *sitter.Node, src []byte, memo map[*sitter.Node]map[string]bool) map[string]bool {
	if vars, ok := memo[fn]; ok {
		return vars
	}
	vars := map[string]bool{}
	budget := maxCFuncVarsNodes
	cWalkNamed(ctx, fn, &budget, func(n *sitter.Node) {
		var id, value *sitter.Node
		switch n.Type() {
		case "assignment_expression":
			if op := n.ChildByFieldName("operator"); op != nil && op.Content(src) != "=" {
				return
			}
			if id = n.ChildByFieldName("left"); id != nil && id.Type() != "identifier" {
				return
			}
			value = n.ChildByFieldName("right")
		case "init_declarator":
			id, value = cDeclaredIdentifier(n.ChildByFieldName("declarator")), n.ChildByFieldName("value")
		}
		if id != nil && cIsNullLiteral(value, src) {
			vars[id.Content(src)] = true
		}
	})
	memo[fn] = vars
	return vars
}

// cDeclaredIdentifier unwraps pointer and parenthesized declarators to the declared identifier.
func cDeclaredIdentifier(d *sitter.Node) *sitter.Node {
	for d != nil {
		switch d.Type() {
		case "identifier":
			return d
		case "pointer_declarator", "parenthesized_declarator":
			next := d.ChildByFieldName("declarator")
			if next == nil && d.NamedChildCount() > 0 {
				next = d.NamedChild(int(d.NamedChildCount()) - 1)
			}
			d = next
		default:
			return nil
		}
	}
	return nil
}

// cIsNullLiteral reports whether e is a null pointer constant: 0, NULL or nullptr, optionally
// parenthesized or cast, as in (void*)0.
func cIsNullLiteral(e *sitter.Node, src []byte) bool {
	for e != nil {
		switch e.Type() {
		case "parenthesized_expression":
			if e.NamedChildCount() != 1 {
				return false
			}
			e = e.NamedChild(0)
		case "cast_expression":
			e = e.ChildByFieldName("value")
		case "number_literal":
			return e.Content(src) == "0"
		case "identifier", "null", "nullptr":
			v := e.Content(src)
			return v == "NULL" || v == "nullptr"
		default:
			return false
		}
	}
	return false
}

func cEnclosingFunction(n *sitter.Node) *sitter.Node {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "function_definition" {
			return curr
		}
		curr = curr.Parent()
	}
	return nil
}

// cVarInfo holds the lightweight type facts a detector needs about a C variable: enough to know an
// operand's signedness or whether a returned address points at stack storage. It is a deliberate
// substitute for full type inference, resolved from the variable's own declaration.
type cVarInfo struct {
	isLocal    bool // a parameter or a body-local declaration: stack storage
	isStatic   bool // a static/extern local: not stack storage
	isInteger  bool // an integer-typed scalar (not a pointer, float, or aggregate)
	isUnsigned bool // an unsigned integer type
	isArray    bool // a body-local array (decays to a pointer into the stack frame when returned)
}

// cFunctionVars returns the name->type-facts map for a C function's parameters and body-declared locals,
// memoized per function so repeated detector lookups stay O(1) and the whole file walk stays linear. The
// per-function subtree walk is bounded (maxCFuncVarsNodes) and ctx-cancellable so a multi-megabyte function
// in untrusted source cannot become an uncapped, uninterruptible walk.
func cFunctionVars(ctx context.Context, fn *sitter.Node, src []byte, memo map[*sitter.Node]map[string]cVarInfo) map[string]cVarInfo {
	if fn == nil {
		return nil
	}
	if memo != nil {
		if v, ok := memo[fn]; ok {
			return v
		}
	}
	vars := map[string]cVarInfo{}
	budget := maxCFuncVarsNodes
	if declr := fn.ChildByFieldName("declarator"); declr != nil {
		cWalkNamed(ctx, declr, &budget, func(p *sitter.Node) {
			if p.Type() != "parameter_declaration" {
				return
			}
			name := cDeclaratorName(p, src)
			if name == "" {
				return
			}
			// A parameter's type text is its own (short) node content; an array parameter decays to a pointer.
			typeText := p.Content(src)
			vars[name] = cVarInfo{isLocal: true, isInteger: cTypeIsInteger(typeText), isUnsigned: cTypeIsUnsigned(typeText)}
		})
	}
	if body := fn.ChildByFieldName("body"); body != nil {
		cWalkNamed(ctx, body, &budget, func(d *sitter.Node) {
			if d.Type() != "declaration" {
				return
			}
			// Read the type once from the prefix before the first declarator. Its length is independent of the
			// number of comma declarators, so `long a0,a1,...,am;` stays O(m) overall instead of O(m^2) from
			// copying the whole declaration text per declarator.
			firstDecl := d.EndByte()
			for i := 0; i < int(d.NamedChildCount()); i++ {
				if cIsDeclarator(d.NamedChild(i)) {
					firstDecl = d.NamedChild(i).StartByte()
					break
				}
			}
			typeText := ""
			if firstDecl > d.StartByte() && firstDecl <= uint32(len(src)) {
				typeText = string(src[d.StartByte():firstDecl])
			}
			isStatic := strings.Contains(typeText, "static") || strings.Contains(typeText, "extern")
			isInteger := cTypeIsInteger(typeText)
			isUnsigned := cTypeIsUnsigned(typeText)
			for i := 0; i < int(d.NamedChildCount()); i++ {
				child := d.NamedChild(i)
				if name := cDeclaratorName(child, src); name != "" {
					vars[name] = cVarInfo{
						isLocal:    true,
						isStatic:   isStatic,
						isInteger:  isInteger,
						isUnsigned: isUnsigned,
						isArray:    cDeclaratorIsArray(child),
					}
				}
			}
		})
	}
	if memo != nil {
		memo[fn] = vars
	}
	return vars
}

// cWalkNamed visits n and every named descendant, stopping when the shared node budget is exhausted or the
// context is cancelled so it cannot run unbounded on adversarial input.
func cWalkNamed(ctx context.Context, n *sitter.Node, budget *int, visit func(*sitter.Node)) {
	if n == nil || *budget <= 0 {
		return
	}
	*budget--
	if *budget%2048 == 0 && ctx.Err() != nil {
		*budget = 0
		return
	}
	visit(n)
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if *budget <= 0 {
			return
		}
		cWalkNamed(ctx, n.NamedChild(i), budget, visit)
	}
}

// cEnclosingGuardText returns the source of the nearest control-flow construct enclosing n (an if/while/for
// condition or a conditional expression), where a range check like `x >= 0` would sit. It falls back to n's
// own text when n is not inside such a construct, so the signed/unsigned guard is scoped locally rather than
// to the whole file.
func cEnclosingGuardText(n *sitter.Node, src []byte) string {
	for curr := n.Parent(); curr != nil; curr = curr.Parent() {
		switch curr.Type() {
		case "if_statement", "while_statement", "for_statement", "do_statement", "conditional_expression":
			return curr.Content(src)
		case "function_definition":
			return n.Content(src)
		}
	}
	return n.Content(src)
}

// cIsDeclarator reports whether a node is a declarator (the named part of a declaration), used to find
// where the type specifier ends and the first declared name begins.
func cIsDeclarator(n *sitter.Node) bool {
	switch n.Type() {
	case "identifier", "init_declarator", "array_declarator", "pointer_declarator", "function_declarator":
		return true
	}
	return false
}

// cDeclaratorName extracts the declared identifier from a declaration, parameter, or declarator node,
// unwrapping init/array/pointer declarators to the underlying name.
func cDeclaratorName(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	if n.Type() == "identifier" {
		return n.Content(src)
	}
	if d := n.ChildByFieldName("declarator"); d != nil {
		return cDeclaratorName(d, src)
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		switch c := n.NamedChild(i); c.Type() {
		case "identifier", "init_declarator", "array_declarator", "pointer_declarator":
			if name := cDeclaratorName(c, src); name != "" {
				return name
			}
		}
	}
	return ""
}

// cDeclaratorIsArray reports whether a declarator declares an array, unwrapping init declarators.
func cDeclaratorIsArray(n *sitter.Node) bool {
	if n == nil {
		return false
	}
	if n.Type() == "array_declarator" {
		return true
	}
	if d := n.ChildByFieldName("declarator"); d != nil {
		return cDeclaratorIsArray(d)
	}
	return false
}

// cUintTypeRe matches fixed-width and pointer-sized unsigned integer type names.
var cUintTypeRe = regexp.MustCompile(`\buint(_fast|_least)?\d+_t\b|\buintptr_t\b|\bsize_t\b`)

// cIntWidthTypeRe matches fixed-width signed integer type names.
var cIntWidthTypeRe = regexp.MustCompile(`\bu?int(_fast|_least)?\d+_t\b|\bssize_t\b|\bptrdiff_t\b`)

// cTypeIsUnsigned reports whether a declaration's type text denotes an unsigned integer.
func cTypeIsUnsigned(typeText string) bool {
	if strings.Contains(typeText, "*") {
		return false
	}
	return strings.Contains(typeText, "unsigned") || cUintTypeRe.MatchString(typeText)
}

// cTypeIsInteger reports whether a declaration's type text denotes an integer scalar (not a pointer,
// floating-point, or aggregate type).
func cTypeIsInteger(typeText string) bool {
	if strings.Contains(typeText, "*") || strings.Contains(typeText, "float") || strings.Contains(typeText, "double") {
		return false
	}
	return strings.Contains(typeText, "int") || strings.Contains(typeText, "char") ||
		strings.Contains(typeText, "short") || strings.Contains(typeText, "long") ||
		cUintTypeRe.MatchString(typeText) || cIntWidthTypeRe.MatchString(typeText)
}

// cIsPlainIdentifier reports whether s is a single C identifier (no operators, subscripts, or member
// access), so a `return &X` can be resolved to a declared variable rather than a computed lvalue.
func cIsPlainIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9' && i > 0) {
			continue
		}
		return false
	}
	return true
}

func cInSignalHandler(n *sitter.Node, src []byte) bool {
	fn := cEnclosingFunction(n)
	if fn == nil {
		return false
	}
	decl := fn.ChildByFieldName("declarator")
	if decl == nil {
		return false
	}
	name := cDeclaratorIdentifier(decl, src)
	if strings.Contains(name, "handler") || strings.Contains(name, "signal") || strings.Contains(name, "sig") {
		return true
	}
	// Check if this name is passed to signal(...) or sigaction(...) in root
	root := fn.Parent()
	for root != nil && root.Parent() != nil {
		root = root.Parent()
	}
	if root != nil {
		rootText := root.Content(src)
		if strings.Contains(rootText, "signal(") && strings.Contains(rootText, name) {
			return true
		}
		if strings.Contains(rootText, "sigaction(") && strings.Contains(rootText, name) {
			return true
		}
	}
	return false
}

func cHasPthreadJoin(n *sitter.Node, src []byte) bool {
	fn := cEnclosingFunction(n)
	if fn == nil {
		return true
	}
	return strings.Contains(fn.Content(src), "pthread_join") || strings.Contains(fn.Content(src), "pthread_detach")
}

func cIsVLA(n *sitter.Node, src []byte) bool {
	decl := n.ChildByFieldName("declarator")
	if decl == nil {
		return false
	}
	if decl.Type() == "array_declarator" {
		size := decl.ChildByFieldName("size")
		if size != nil && size.Type() == "identifier" {
			return true
		}
	}
	return false
}

func cIsLargeStackAllocation(n *sitter.Node, src []byte) bool {
	decl := n.ChildByFieldName("declarator")
	if decl == nil {
		return false
	}
	if decl.Type() == "array_declarator" {
		size := decl.ChildByFieldName("size")
		if size != nil {
			sText := size.Content(src)
			if strings.Contains(sText, "*") || strings.Contains(sText, "1024") || strings.Contains(sText, "65536") {
				return true
			}
			if num, err := strconv.Atoi(strings.TrimSpace(sText)); err == nil && num >= 65536 {
				return true
			}
		}
	}
	return false
}

func cDeclaratorIdentifier(decl *sitter.Node, src []byte) string {
	if decl == nil {
		return ""
	}
	curr := decl
	for curr != nil && curr.Type() != "identifier" {
		if sub := curr.ChildByFieldName("declarator"); sub != nil {
			curr = sub
		} else if curr.NamedChildCount() > 0 {
			curr = curr.NamedChild(int(curr.NamedChildCount()) - 1)
		} else {
			break
		}
	}
	if curr != nil && curr.Type() == "identifier" {
		return strings.TrimSpace(curr.Content(src))
	}
	return strings.TrimSpace(strings.TrimLeft(decl.Content(src), "*& "))
}

func cResultUnchecked(n *sitter.Node, src []byte) bool {
	parent := n.Parent()
	if parent != nil && parent.Type() == "init_declarator" {
		declName := parent.ChildByFieldName("declarator")
		if declName != nil {
			name := cDeclaratorIdentifier(declName, src)
			if name == "" {
				return false
			}
			fn := cEnclosingFunction(n)
			if fn != nil {
				fnText := fn.Content(src)
				if strings.Contains(fnText, "if (!"+name) || strings.Contains(fnText, "if ("+name+" ==") || strings.Contains(fnText, "if ("+name+")") || strings.Contains(fnText, "if ("+name+" !=") {
					return false
				}
				if strings.Contains(fnText, name+"[") || strings.Contains(fnText, "*"+name) || strings.Contains(fnText, "fread(") || strings.Contains(fnText, "strcpy(") {
					return true
				}
			}
		}
	}
	return false
}

func cHasExplicitNullTermination(n *sitter.Node, dst *sitter.Node, src []byte) bool {
	if dst == nil {
		return false
	}
	fn := cEnclosingFunction(n)
	if fn == nil {
		return false
	}
	dstName := dst.Content(src)
	fnText := fn.Content(src)
	return strings.Contains(fnText, dstName+"[") && (strings.Contains(fnText, "'\\0'") || strings.Contains(fnText, "= 0;"))
}

func cIsLocalBufferClearedBeforeReturn(n *sitter.Node, buf *sitter.Node, src []byte) bool {
	if buf == nil {
		return false
	}
	fn := cEnclosingFunction(n)
	if fn == nil {
		return false
	}
	bufName := buf.Content(src)
	fnText := fn.Content(src)
	return strings.Contains(fnText, "return") && strings.Contains(fnText, "char "+bufName)
}

func cIsMulGuarded(n *sitter.Node, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil && (strings.Contains(cond.Content(src), "SIZE_MAX") || strings.Contains(cond.Content(src), "MAX")) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}

func cIsDivisorGuarded(n *sitter.Node, divisor string, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil && (strings.Contains(cond.Content(src), divisor+" != 0") || strings.Contains(cond.Content(src), divisor+" > 0") || strings.Contains(cond.Content(src), "!="+divisor)) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}

func cStatementCount(fn *sitter.Node) int {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return 0
	}
	return int(body.NamedChildCount())
}

func cParameterCount(fn *sitter.Node, src []byte) int {
	decl := fn.ChildByFieldName("declarator")
	if decl == nil {
		decl = fn
	}
	params := decl.ChildByFieldName("parameters")
	if params == nil {
		for i := 0; i < int(decl.NamedChildCount()); i++ {
			if decl.NamedChild(i).Type() == "parameter_list" {
				params = decl.NamedChild(i)
				break
			}
		}
	}
	if params == nil {
		return 0
	}
	return int(params.NamedChildCount())
}

// cMaxControlNesting returns the deepest nesting of control-flow statements under n. The walk is bounded by
// a shared node budget so a single multi-megabyte function in untrusted source cannot make it an uncapped,
// uninterruptible full-subtree recursion; a truncated walk only under-reports nesting on pathological input.
func cMaxControlNesting(n *sitter.Node, budget *int) int {
	if n == nil || *budget <= 0 {
		return 0
	}
	*budget--
	best := 0
	for i := 0; i < int(n.ChildCount()); i++ {
		if *budget <= 0 {
			break
		}
		if d := cMaxControlNesting(n.Child(i), budget); d > best {
			best = d
		}
	}
	switch n.Type() {
	case "if_statement", "for_statement", "while_statement", "do_statement", "switch_statement":
		return best + 1
	}
	return best
}

func cIsBackwardGoto(n *sitter.Node, src []byte, targetLabel string) bool {
	fn := cEnclosingFunction(n)
	if fn == nil {
		return false
	}
	stack := []*sitter.Node{fn}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if c.Type() == "labeled_statement" {
			labelNode := c.ChildByFieldName("label")
			if labelNode != nil && labelNode.Content(src) == targetLabel && labelNode.StartByte() < n.StartByte() {
				return true
			}
			if strings.HasPrefix(strings.TrimSpace(c.Content(src)), targetLabel+":") && c.StartByte() < n.StartByte() {
				return true
			}
		}
		for i := int(c.ChildCount()) - 1; i >= 0; i-- {
			stack = append(stack, c.Child(i))
		}
	}
	return false
}

func cMacroMissingParens(text string) bool {
	lines := strings.Split(text, "\n")
	first := strings.TrimSpace(lines[0])
	if strings.Contains(first, "#define") && strings.Contains(first, "(") {
		open := strings.Index(first, "(")
		close := strings.Index(first, ")")
		if open > 0 && close > open {
			param := strings.TrimSpace(first[open+1 : close])
			body := strings.TrimSpace(first[close+1:])
			if param != "" && body != "" && strings.Contains(body, param) {
				if !strings.Contains(body, "("+param+")") {
					return true
				}
			}
		}
	}
	return false
}

func cHasDuplicateSwitchCases(n *sitter.Node, src []byte) bool {
	body := n.ChildByFieldName("body")
	if body == nil {
		return false
	}
	seen := map[string]bool{}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		child := body.NamedChild(i)
		if child.Type() == "case_statement" {
			val := child.ChildByFieldName("value")
			if val != nil {
				txt := strings.TrimSpace(val.Content(src))
				if seen[txt] {
					return true
				}
				seen[txt] = true
			}
		}
	}
	return false
}

func cIsPointerGuarded(n *sitter.Node, ptr string, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil {
				cText := cond.Content(src)
				if strings.Contains(cText, ptr+" != NULL") || strings.Contains(cText, ptr+" != 0") ||
					strings.Contains(cText, ptr+" != nullptr") || strings.Contains(cText, "!"+ptr) ||
					strings.Contains(cText, "("+ptr+")") || strings.HasPrefix(strings.TrimSpace(cText), "if ("+ptr+")") {
					if !strings.Contains(cText, ptr+" == NULL") && !strings.Contains(cText, ptr+" == 0") {
						return true
					}
				}
			}
		}
		if curr.Type() == "function_definition" {
			break
		}
		curr = curr.Parent()
	}
	return false
}

func cIsMemcpyGuarded(n *sitter.Node, src []byte) bool {
	fn := cEnclosingFunction(n)
	if fn != nil {
		fnText := fn.Content(src)
		if strings.Contains(fnText, "sizeof(dst)") || strings.Contains(fnText, "n <= sizeof") || strings.Contains(fnText, "count <= sizeof") {
			return true
		}
	}
	return false
}

func cIsShiftGuarded(n *sitter.Node, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil && (strings.Contains(cond.Content(src), "< 32") || strings.Contains(cond.Content(src), "<= 31")) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}

func cIsOverflowGuarded(n *sitter.Node, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil && (strings.Contains(cond.Content(src), "INT_MAX") || strings.Contains(cond.Content(src), "UINT_MAX")) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}

func cIsTruncationGuarded(n *sitter.Node, src []byte) bool {
	curr := n.Parent()
	for curr != nil {
		if curr.Type() == "if_statement" {
			cond := curr.ChildByFieldName("condition")
			if cond != nil && (strings.Contains(cond.Content(src), "SHRT_MAX") || strings.Contains(cond.Content(src), "INT16_MAX") || strings.Contains(cond.Content(src), "UINT8_MAX")) {
				return true
			}
		}
		curr = curr.Parent()
	}
	return false
}
