//go:build cgo

// Package astwalk (cgo build): tree-sitter grammars parse each supported language to count functions and
// compute per-function complexity. Grammars are MIT-licensed C, compiled into this binary only; the server
// and CLI never import this package, they exec the synapse-ast sidecar. Adding a language is one `specs`
// entry. Complexity definitions (deterministic, no LLM):
//
//   - Cyclomatic (McCabe): 1 + one per decision point (if/elif, each loop, each switch case, catch,
//     ternary) + one per boolean operator (&& || / and or). Exact.
//   - Cognitive: starts at 0; each control structure (if, loop, switch, catch, ternary) adds 1 + the
//     current nesting depth and deepens nesting for its body; each else-if and each final else of an if
//     chain adds 1 (no depth surcharge) and its body sits at the same depth as the leading if's body,
//     whatever node shape the grammar uses for `else if` / elif / elsif; each boolean operator adds 1.
//     The same function therefore scores the same in every language that has the construct. Documented
//     deviations from the published definition: boolean operators are counted per-operator (not per
//     like-operator sequence), a nested function is a separate record rather than adding nesting to its
//     parent, and jumps to labels, goto, recursion and preprocessor conditionals add nothing. Remaining
//     per-language differences, such as lambdas without a record, are listed in
//     docs/guide/project-code-quality.md.
package astwalk

import (
	"context"
	"sort"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/c"
	"github.com/smacker/go-tree-sitter/cpp"
	"github.com/smacker/go-tree-sitter/csharp"
	"github.com/smacker/go-tree-sitter/css"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/smacker/go-tree-sitter/html"
	"github.com/smacker/go-tree-sitter/java"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/kotlin"
	"github.com/smacker/go-tree-sitter/php"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/ruby"
	"github.com/smacker/go-tree-sitter/rust"
	"github.com/smacker/go-tree-sitter/scala"
	tsx "github.com/smacker/go-tree-sitter/typescript/tsx"
	typescript "github.com/smacker/go-tree-sitter/typescript/typescript"
)

func set(types ...string) map[string]bool {
	m := make(map[string]bool, len(types))
	for _, t := range types {
		m[t] = true
	}
	return m
}

// spec is a language's tree-sitter grammar plus the node-type classification the metrics need.
type spec struct {
	lang         *sitter.Language
	funcType     map[string]bool // function/method nodes (a metrics record + a nesting boundary)
	cycDecision  map[string]bool // nodes each adding 1 to cyclomatic
	cogIncrement map[string]bool // control structures adding 1+nesting to cognitive and deepening nesting
	cogElse      map[string]bool // else wrappers outside an if chain (loop/try else) adding 1 and deepening nesting
	// ifType, elseIfClause and elseFold describe an if chain so every grammar scores it the same way: the
	// if adds 1+nesting, each else-if and the final else add 1 flat, and every branch body sits one level
	// below the leading if. ifType are the if nodes. elseIfClause are dedicated else-if nodes (Python
	// elif_clause, Ruby elsif, PHP else_if_clause). elseFold are else wrappers that are transparent when
	// their only child is an if (JavaScript `else if`, Kotlin control_structure_body), so the pair counts
	// once as an else-if rather than as an else plus a nested if.
	ifType       map[string]bool
	elseIfClause map[string]bool
	elseFold     map[string]bool
	// boolOpNode/boolOpToken detect a logical-operator node: either the node type itself (Python
	// boolean_operator) or a binary node (JS/Java binary_expression) carrying a && / || child token.
	boolOpNode  map[string]bool
	boolOpBinry map[string]bool
}

// boolTokens are the logical operators; Ruby, PHP and C++ also spell them as the keywords and / or.
var boolTokens = set("&&", "||", "and", "or")

var specs = map[string]spec{
	"Python": {
		lang:         python.GetLanguage(),
		funcType:     set("function_definition"),
		cycDecision:  set("if_statement", "elif_clause", "for_statement", "while_statement", "except_clause", "except_group_clause", "conditional_expression", "case_clause"),
		cogIncrement: set("if_statement", "for_statement", "while_statement", "except_clause", "except_group_clause", "conditional_expression", "match_statement"),
		cogElse:      set("elif_clause", "else_clause"),
		ifType:       set("if_statement"),
		elseIfClause: set("elif_clause"),
		boolOpNode:   set("boolean_operator"),
	},
	"JavaScript": {
		lang:         javascript.GetLanguage(),
		funcType:     set("function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function_declaration", "generator_function"),
		cycDecision:  set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_case", "catch_clause", "ternary_expression"),
		cogIncrement: set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_statement", "catch_clause", "ternary_expression"),
		cogElse:      set("else_clause"),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	// TypeScript and TSX share the JavaScript node vocabulary (a superset), so the metric node sets mirror
	// "JavaScript". Registering them wires the vendored grammars for the JS/TS semantic-facts extractor.
	"TypeScript": {
		lang:         typescript.GetLanguage(),
		funcType:     set("function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function_declaration", "generator_function"),
		cycDecision:  set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_case", "catch_clause", "ternary_expression"),
		cogIncrement: set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_statement", "catch_clause", "ternary_expression"),
		cogElse:      set("else_clause"),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"TSX": {
		lang:         tsx.GetLanguage(),
		funcType:     set("function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function_declaration", "generator_function"),
		cycDecision:  set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_case", "catch_clause", "ternary_expression"),
		cogIncrement: set("if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "switch_statement", "catch_clause", "ternary_expression"),
		cogElse:      set("else_clause"),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"Java": {
		lang:         java.GetLanguage(),
		funcType:     set("method_declaration", "constructor_declaration"),
		cycDecision:  set("if_statement", "for_statement", "enhanced_for_statement", "while_statement", "do_statement", "switch_label", "catch_clause", "ternary_expression"),
		cogIncrement: set("if_statement", "for_statement", "enhanced_for_statement", "while_statement", "do_statement", "switch_expression", "catch_clause", "ternary_expression"),
		cogElse:      set(), // Java `else` is a token inside if_statement, not a node; else-if is a nested if (documented)
		ifType:       set("if_statement"),
		boolOpBinry:  set("binary_expression"),
	},
	// Grammars below are bundled by go-tree-sitter; registering them removes the "needs-grammar" parser
	// prerequisite so contributors can author AST rule packs (#185/#186–#209). Function-count node types
	// are verified by parse_langs_cgo_test.go; complexity node sets follow each grammar and are refined
	// incrementally (per the package doc).
	"Go": {
		lang:         golang.GetLanguage(),
		funcType:     set("function_declaration", "method_declaration", "func_literal"),
		cycDecision:  set("if_statement", "for_statement", "expression_case", "type_case", "communication_case", "select_statement"),
		cogIncrement: set("if_statement", "for_statement", "expression_switch_statement", "type_switch_statement", "select_statement"),
		cogElse:      set(), // Go `else` is an `alternative` field, not a node
		ifType:       set("if_statement"),
		boolOpBinry:  set("binary_expression"),
	},
	"C": {
		lang:         c.GetLanguage(),
		funcType:     set("function_definition"),
		cycDecision:  set("if_statement", "for_statement", "while_statement", "do_statement", "case_statement", "conditional_expression"),
		cogIncrement: set("if_statement", "for_statement", "while_statement", "do_statement", "switch_statement", "conditional_expression"),
		cogElse:      set(),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"C++": {
		lang:         cpp.GetLanguage(),
		funcType:     set("function_definition", "lambda_expression"),
		cycDecision:  set("if_statement", "for_statement", "for_range_loop", "while_statement", "do_statement", "case_statement", "catch_clause", "conditional_expression"),
		cogIncrement: set("if_statement", "for_statement", "for_range_loop", "while_statement", "do_statement", "switch_statement", "catch_clause", "conditional_expression"),
		cogElse:      set(),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"C#": {
		lang:         csharp.GetLanguage(),
		funcType:     set("method_declaration", "constructor_declaration", "local_function_statement", "lambda_expression"),
		cycDecision:  set("if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement", "switch_section", "switch_expression_arm", "catch_clause", "conditional_expression"),
		cogIncrement: set("if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement", "switch_statement", "switch_expression", "catch_clause", "conditional_expression"),
		cogElse:      set("else_clause"),
		ifType:       set("if_statement"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"Rust": {
		lang:         rust.GetLanguage(),
		funcType:     set("function_item", "closure_expression"),
		cycDecision:  set("if_expression", "for_expression", "while_expression", "loop_expression", "match_arm"),
		cogIncrement: set("if_expression", "for_expression", "while_expression", "loop_expression", "match_expression"),
		cogElse:      set("else_clause"),
		ifType:       set("if_expression"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"Ruby": {
		lang:         ruby.GetLanguage(),
		funcType:     set("method", "singleton_method"),
		cycDecision:  set("if", "elsif", "unless", "while", "until", "for", "when", "in_clause", "rescue", "rescue_modifier", "conditional", "if_modifier", "unless_modifier", "while_modifier", "until_modifier"),
		cogIncrement: set("if", "unless", "while", "until", "for", "case", "case_match", "rescue", "rescue_modifier", "conditional", "if_modifier", "unless_modifier", "while_modifier", "until_modifier"),
		cogElse:      set("elsif", "else"),
		ifType:       set("if", "unless"),
		elseIfClause: set("elsif"),
		boolOpBinry:  set("binary"),
	},
	"PHP": {
		lang:         php.GetLanguage(),
		funcType:     set("function_definition", "method_declaration", "arrow_function", "anonymous_function_creation_expression"),
		cycDecision:  set("if_statement", "else_if_clause", "for_statement", "foreach_statement", "while_statement", "do_statement", "case_statement", "match_conditional_expression", "catch_clause", "conditional_expression"),
		cogIncrement: set("if_statement", "for_statement", "foreach_statement", "while_statement", "do_statement", "switch_statement", "match_expression", "catch_clause", "conditional_expression"),
		cogElse:      set("else_if_clause", "else_clause"),
		ifType:       set("if_statement"),
		elseIfClause: set("else_if_clause"),
		elseFold:     set("else_clause"),
		boolOpBinry:  set("binary_expression"),
	},
	"Scala": {
		lang:         scala.GetLanguage(),
		funcType:     set("function_definition"),
		cycDecision:  set("if_expression", "for_expression", "while_expression", "do_while_expression", "case_clause", "catch_clause"),
		cogIncrement: set("if_expression", "for_expression", "while_expression", "do_while_expression", "match_expression", "catch_clause"),
		cogElse:      set(),
		ifType:       set("if_expression"),
		boolOpBinry:  set("infix_expression"),
	},
	"Swift": {
		lang:     swiftLanguage(),
		funcType: set("function_declaration", "protocol_function_declaration", "init_declaration", "deinit_declaration", "subscript_declaration", "lambda_literal"),
		// conjunction_expression/disjunction_expression are counted only by boolOpNode.
		// Including them here would double-count one logical decision.
		cycDecision:  set("if_statement", "for_statement", "while_statement", "repeat_while_statement", "guard_statement", "switch_entry", "catch_block", "ternary_expression"),
		cogIncrement: set("if_statement", "for_statement", "while_statement", "repeat_while_statement", "guard_statement", "switch_statement", "catch_block", "ternary_expression"),
		cogElse:      set("else"),
		ifType:       set("if_statement"),
		boolOpNode:   set("conjunction_expression", "disjunction_expression"),
	},
	"Kotlin": {
		lang:         kotlin.GetLanguage(),
		funcType:     set("function_declaration", "anonymous_function", "lambda_literal"),
		cycDecision:  set("if_expression", "for_statement", "while_statement", "do_while_statement", "when_entry", "catch_block"),
		cogIncrement: set("if_expression", "for_statement", "while_statement", "do_while_statement", "when_expression", "catch_block"),
		cogElse:      set(),
		ifType:       set("if_expression"),
		elseFold:     set("control_structure_body"),
		boolOpBinry:  set("conjunction_expression", "disjunction_expression"),
	},
	// CSS and HTML are markup: no functions/complexity. Registering the grammar enables AST rule authoring
	// (selectors/declarations, elements/attributes) — the metrics maps are intentionally empty.
	"CSS": {
		lang:     css.GetLanguage(),
		funcType: set(),
	},
	"HTML": {
		lang:     html.GetLanguage(),
		funcType: set(),
	},
}

// FunctionsFor parses every supported-language file under root and returns accurate per-language function
// counts.
func FunctionsFor(ctx context.Context, root string) (Result, error) {
	res := Result{Functions: map[string]int{}}
	truncated, err := walkSource(ctx, root, func(_ /*rel*/, lang string, content []byte) {
		sp, ok := specs[lang]
		if !ok {
			return
		}
		root := parseRoot(ctx, sp, content)
		if root == nil {
			return
		}
		res.Functions[lang] += countType(root, sp.funcType)
	})
	if err != nil {
		return Result{}, err
	}
	res.Truncated = truncated
	return res, nil
}

// MetricsFor parses every supported-language file under root and returns one record per function with its
// cyclomatic and cognitive complexity.
func MetricsFor(ctx context.Context, root string) (Metrics, error) {
	var (
		m   Metrics
		err error
	)
	m.Functions = []FunctionMetric{}
	m.Files = []FileMetricCoverage{}
	walkTruncated, err := walkSource(ctx, root, func(rel, lang string, content []byte) {
		sp, ok := specs[lang]
		if !ok {
			m.Files = append(m.Files, FileMetricCoverage{
				File:      rel,
				Language:  lang,
				Supported: false,
				Parsed:    false,
			})
			return
		}
		rootNode := parseRoot(ctx, sp, content)
		if rootNode == nil {
			m.Files = append(m.Files, FileMetricCoverage{
				File:       rel,
				Language:   lang,
				Supported:  true,
				Parsed:     false,
				ParseError: true,
			})
			return
		}
		if rootNode.HasError() {
			m.Files = append(m.Files, FileMetricCoverage{
				File:       rel,
				Language:   lang,
				Supported:  true,
				Parsed:     false,
				ParseError: true,
			})
		} else {
			m.Files = append(m.Files, FileMetricCoverage{
				File:      rel,
				Language:  lang,
				Supported: true,
				Parsed:    true,
			})
		}
		for _, fn := range collectFunctions(rootNode, sp) {
			if fn.HasError() {
				continue
			}
			cyc, cog := complexity(fn, sp, content)
			m.Functions = append(m.Functions, FunctionMetric{
				File:       rel,
				Line:       int(fn.StartPoint().Row) + 1,
				Name:       functionName(fn, content),
				Language:   lang,
				Cyclomatic: cyc,
				Cognitive:  cog,
			})
		}
	})
	if err != nil {
		return Metrics{}, err
	}
	sort.Slice(m.Files, func(i, j int) bool {
		return m.Files[i].File < m.Files[j].File
	})
	// A file that does not parse cleanly is not a stopped walk: its own coverage record says so.
	m.Truncated = walkTruncated
	return m, nil
}

func parseRoot(ctx context.Context, sp spec, content []byte) *sitter.Node {
	p := sitter.NewParser()
	p.SetLanguage(sp.lang)
	tree, err := p.ParseCtx(ctx, nil, content)
	if err != nil || tree == nil {
		return nil
	}
	return tree.RootNode()
}

// countType counts descendants (inclusive) whose type is in want (iterative DFS, hostile-tree safe).
func countType(root *sitter.Node, want map[string]bool) int {
	n := 0
	stack := []*sitter.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if want[node.Type()] {
			n++
		}
		for i := 0; i < int(node.ChildCount()); i++ {
			stack = append(stack, node.Child(i))
		}
	}
	return n
}

// collectFunctions returns every function node under root (iterative DFS).
func collectFunctions(root *sitter.Node, sp spec) []*sitter.Node {
	var out []*sitter.Node
	stack := []*sitter.Node{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if sp.funcType[node.Type()] {
			out = append(out, node)
		}
		for i := 0; i < int(node.ChildCount()); i++ {
			stack = append(stack, node.Child(i))
		}
	}
	return out
}

// functionName returns the function's declared name from src, or a stable synthetic name.
func functionName(fn *sitter.Node, src []byte) string {
	switch fn.Type() {
	case "init_declaration":
		return "<init>"
	case "deinit_declaration":
		return "<deinit>"
	case "subscript_declaration":
		return "<subscript>"
	}
	if name := fn.ChildByFieldName("name"); name != nil {
		return name.Content(src)
	}
	return "<anonymous>"
}

// isBoolOp reports whether n is a logical-operator node for the spec: Python boolean_operator, a JS/Java
// binary node with a && / || operator token child, or a Scala infix node whose operator_identifier
// spells && or || (Scala operators are ordinary identifiers, so only the source text tells them apart).
func isBoolOp(n *sitter.Node, sp spec, src []byte) bool {
	if sp.boolOpNode[n.Type()] {
		return true
	}
	if sp.boolOpBinry[n.Type()] {
		for i := 0; i < int(n.ChildCount()); i++ {
			if boolTokens[n.Child(i).Type()] {
				return true
			}
		}
		if op := n.ChildByFieldName("operator"); op != nil && op.Type() == "operator_identifier" &&
			int(op.EndByte()) <= len(src) && boolTokens[op.Content(src)] {
			return true
		}
	}
	return false
}

// complexity computes (cyclomatic, cognitive) for one function node over its own body, not descending into
// nested functions (which are separate records). See the package doc for the exact rules. Iterative
// (explicit stack of (node, nestingDepth, branch)) so a pathologically deep expression tree in untrusted
// source cannot overflow the goroutine stack – matching countType/collectFunctions. Children are read
// through one tree cursor: tree-sitter's indexed Child and FieldNameForChild each scan from the first
// child, which would make a node with k children (a Python if_statement with k elif clauses, a block
// with k statements) cost O(k^2). Every node is visited once, so the walk is O(nodes).
func complexity(fn *sitter.Node, sp spec, src []byte) (cyc, cog int) {
	cyc = 1
	type frame struct {
		n     *sitter.Node
		depth int
		// branch marks an else / else-if alternative of an if whose own depth is depth: it adds 1 flat
		// and its body sits at depth+1, like the leading if's body.
		branch bool
	}
	var stack []frame
	cur := sitter.NewTreeCursor(fn)
	defer cur.Close()
	push := func(n *sitter.Node, depth int) {
		cur.Reset(n)
		for ok := cur.GoToFirstChild(); ok; ok = cur.GoToNextSibling() {
			stack = append(stack, frame{n: cur.CurrentNode(), depth: depth})
		}
	}
	// pushIfChildren pushes an if (or dedicated else-if) node's children: the condition and consequence
	// one level deeper, the alternatives as branch frames at the if's own depth. A grammar marks the
	// alternative with the `alternative` field, or (Swift, Kotlin) places it after an `else` keyword.
	pushIfChildren := func(n *sitter.Node, depth int) {
		afterElse := false // an `else` keyword leaf was seen and its branch node is still to come
		cur.Reset(n)
		for ok := cur.GoToFirstChild(); ok; ok = cur.GoToNextSibling() {
			c := cur.CurrentNode()
			switch {
			case cur.CurrentFieldName() == "alternative", afterElse && c.IsNamed() && !isComment(c):
				afterElse = false
				stack = append(stack, frame{n: c, depth: depth, branch: true})
			case c.Type() == "else" && c.ChildCount() == 0:
				afterElse = true // the keyword scores through the branch node that follows it
			default:
				stack = append(stack, frame{n: c, depth: depth + 1})
			}
		}
		if afterElse {
			cog++ // `else {}` with an empty body still adds the else
		}
	}
	// soleIfChild returns n's only named child, ignoring comments, when that child is an if node;
	// otherwise nil. It recognizes `else if` written as an else wrapper around a single if.
	soleIfChild := func(n *sitter.Node) *sitter.Node {
		var only *sitter.Node
		cur.Reset(n)
		for ok := cur.GoToFirstChild(); ok; ok = cur.GoToNextSibling() {
			c := cur.CurrentNode()
			if !c.IsNamed() || isComment(c) {
				continue
			}
			if only != nil {
				return nil
			}
			only = c
		}
		if only != nil && sp.ifType[only.Type()] {
			return only
		}
		return nil
	}
	push(fn, 0) // start with the function's children at nesting depth 0
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		c, ct := f.n, f.n.Type()
		if !c.IsNamed() {
			// Keyword and punctuation leaves score nothing. Ruby names its `if`/`elsif`/`else` keywords
			// like the nodes they open, so matching them by type would count every branch twice.
			continue
		}
		if sp.funcType[ct] {
			continue // nested function: its own record, and a nesting boundary – do not descend
		}
		if f.branch {
			if sp.elseFold[ct] {
				if inner := soleIfChild(c); inner != nil { // `else if` wrapper: the inner if scores
					stack = append(stack, frame{n: inner, depth: f.depth, branch: true})
					continue
				}
			}
			if sp.ifType[ct] || sp.elseIfClause[ct] { // else-if: 1 flat, its alternatives continue the chain
				if sp.cycDecision[ct] {
					cyc++
				}
				cog++
				pushIfChildren(c, f.depth)
				continue
			}
			cog++ // final else
			if sp.cogElse[ct] {
				push(c, f.depth+1)
			} else { // no wrapper node: c is the body, such as the loop in `else for (...)`, and scores itself
				stack = append(stack, frame{n: c, depth: f.depth + 1})
			}
			continue
		}
		if isBoolOp(c, sp, src) {
			cyc++
			cog++
			push(c, f.depth)
			continue
		}
		// Ruby parses return(foo rescue 1) as a call to foo whose argument is a bare call named
		// `rescue`; score that keyword call like a rescue modifier, whose handler nests. A receiver
		// puts the method after the call's start (obj.rescue is a real method).
		if sp.cogIncrement["rescue_modifier"] {
			if method := c.ChildByFieldName("method"); method != nil && method.StartByte() == c.StartByte() && method.Content(src) == "rescue" {
				cyc++
				cog += 1 + f.depth
				push(c, f.depth+1)
				continue
			}
		}
		if sp.cycDecision[ct] {
			cyc++
		}
		switch {
		case sp.ifType[ct]:
			cog += 1 + f.depth
			pushIfChildren(c, f.depth)
		case ct == "rescue_modifier":
			// Only the handler nests: the guarded expression sits at the same depth as a begin body.
			cog += 1 + f.depth
			cur.Reset(c)
			for ok := cur.GoToFirstChild(); ok; ok = cur.GoToNextSibling() {
				depth := f.depth
				if cur.CurrentFieldName() == "handler" {
					depth++
				}
				stack = append(stack, frame{n: cur.CurrentNode(), depth: depth})
			}
		case sp.cogIncrement[ct]:
			cog += 1 + f.depth
			push(c, f.depth+1)
		case sp.cogElse[ct] && (ct != "else" || (c.Parent() != nil && c.Parent().Type() == "if_statement")):
			cog++
			push(c, f.depth+1)
		default:
			push(c, f.depth)
		}
	}
	return cyc, cog
}

// isComment reports whether n is a comment node in any supported grammar.
func isComment(n *sitter.Node) bool {
	switch n.Type() {
	case "comment", "line_comment", "block_comment", "multiline_comment":
		return true
	}
	return false
}

// astChildByType returns the first named child of n with the given type, or nil. Shared by the
// per-language quality analyzers.
func astChildByType(n *sitter.Node, t string) *sitter.Node {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if c := n.NamedChild(i); c.Type() == t {
			return c
		}
	}
	return nil
}

// astBlockEmpty reports whether a block / compound-statement body contains no real statements; a
// body holding only comments or bare empty statements (`;`) counts as empty, since neither handles
// the caught error. Shared by the per-language quality analyzers' empty-catch checks.
func astBlockEmpty(body *sitter.Node) bool {
	for i := 0; i < int(body.NamedChildCount()); i++ {
		if t := body.NamedChild(i).Type(); t != "comment" && t != "empty_statement" {
			return false
		}
	}
	return true
}
