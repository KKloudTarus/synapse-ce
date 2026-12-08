//go:build cgo

package astwalk

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/pythonprogram"

	sitter "github.com/smacker/go-tree-sitter"
)

const (
	maxPythonFactNodes           = 2_000_000
	maxPythonFacts               = 4_000_000
	maxBoundedDispatchCandidates = 128
)

// PythonFactsFor extracts a bounded, versioned Python semantic-facts document without importing or
// executing target code. Parser recovery and unresolved dynamic shapes are explicit coverage gaps.
func PythonFactsFor(ctx context.Context, root string) (pythonprogram.Document, error) {
	doc := pythonprogram.Document{SchemaVersion: pythonprogram.SchemaVersion}
	modules := map[string]bool{}
	notebookGaps := map[string]bool{}
	walk, err := walkSourceWithIssues(ctx, root, func(rel, lang string, content []byte) {
		if lang != "Python" {
			return
		}
		doc.FilesSeen++
		rel = filepath.ToSlash(rel)
		if strings.Contains(strings.ToLower(rel), ".ipynb#cell-") {
			base := rel
			if at := strings.Index(strings.ToLower(base), ".ipynb#cell-"); at >= 0 {
				base = base[:at+len(".ipynb")]
			}
			if !notebookGaps[base] {
				notebookGaps[base] = true
				doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{
					Kind: pythonprogram.GapUnsupportedNotebook, Detail: "notebook_cells", Pos: pythonprogram.Position{File: base, Line: 1},
				})
			}
			return
		}
		module, ok := pythonModuleName(rel)
		if !ok {
			doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{
				Kind: pythonprogram.GapUnresolvedImport, Detail: "invalid_module_path", Pos: pythonprogram.Position{File: rel, Line: 1},
			})
			return
		}
		if modules[module] {
			doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{
				Kind: pythonprogram.GapUnresolvedImport, Detail: "ambiguous_module_path", Pos: pythonprogram.Position{File: rel, Line: 1},
			})
			return
		}
		modules[module] = true
		rootNode := parseRoot(ctx, specs["Python"], content)
		if rootNode == nil {
			doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{
				Kind: pythonprogram.GapParseRecovery, Detail: "parse_failed", Pos: pythonprogram.Position{File: rel, Line: 1},
			})
			return
		}
		doc.FilesParsed++
		modulePos := pythonprogram.Position{File: rel, Line: 1}
		moduleID := pythonSymbolID(module, "<module>")
		doc.Modules = append(doc.Modules, pythonprogram.Module{Name: module, File: rel, Pos: modulePos})
		doc.Symbols = append(doc.Symbols, pythonprogram.Symbol{
			ID: moduleID, Module: module, QualifiedName: "<module>", Name: pythonModuleLeaf(module), Kind: pythonprogram.SymbolModule, Pos: modulePos,
		})
		doc.Entrypoints = append(doc.Entrypoints, pythonprogram.EntrypointHint{SymbolID: moduleID, Kind: "module_import", Pos: modulePos})
		extractor := pythonFactExtractor{
			doc: &doc, module: module, file: rel, source: content,
			values: map[string]bool{}, flows: map[string]bool{}, boundedDispatches: map[string]map[string][]pythonprogram.Reference{},
		}
		if rootNode.HasError() {
			extractor.gap(pythonprogram.GapParseRecovery, moduleID, "parser_recovery", rootNode)
		}
		extractor.walk(rootNode, pythonScope{id: moduleID, qualified: "", kind: pythonprogram.SymbolModule})
	}, func(issue sourceIssue) {
		doc.FilesSeen++
		kind := pythonprogram.GapUnreadable
		if issue.Reason == sourceIssueOversized {
			kind = pythonprogram.GapBudget
		}
		if issue.Reason == sourceIssueMalformedNotebook {
			kind = pythonprogram.GapUnsupportedNotebook
		}
		doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{
			Kind: kind, Detail: string(issue.Reason), Pos: pythonprogram.Position{File: filepath.ToSlash(issue.Rel), Line: 1},
		})
	})
	if err != nil {
		return pythonprogram.Document{}, err
	}
	if walk.unreadable {
		doc.Truncated = true
		doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{Kind: pythonprogram.GapUnreadable, Detail: "unreadable_workspace_input"})
	}
	if walk.fileLimit {
		doc.Truncated = true
		doc.CoverageGaps = append(doc.CoverageGaps, pythonprogram.CoverageGap{Kind: pythonprogram.GapBudget, Detail: "file_budget"})
	}
	doc.SortCanonical()
	if err := doc.Validate(); err != nil {
		return pythonprogram.Document{}, fmt.Errorf("validate extracted python facts: %w", err)
	}
	return doc, nil
}

type pythonScope struct {
	id        string
	qualified string
	kind      pythonprogram.SymbolKind
}

type pythonFactExtractor struct {
	doc       *pythonprogram.Document
	module    string
	file      string
	source    []byte
	budgetHit bool
	values    map[string]bool
	flows     map[string]bool
	// boundedDispatches records only names assigned from a literal dictionary's .get(). A later unknown
	// assignment poisons the binding rather than discarding it, so the extractor never misses a possible
	// call target while trying to make unrelated negatives answerable.
	boundedDispatches map[string]map[string][]pythonprogram.Reference
}

func (e *pythonFactExtractor) walk(node *sitter.Node, scope pythonScope) {
	if node == nil || e.budgetHit {
		return
	}
	e.doc.NodesSeen++
	if e.doc.NodesSeen > maxPythonFactNodes || e.factCount() > maxPythonFacts {
		e.doc.Truncated = true
		e.budgetHit = true
		e.gap(pythonprogram.GapBudget, scope.id, "node_or_fact_budget", node)
		return
	}
	switch node.Type() {
	case "decorated_definition":
		e.walkDecorated(node, scope)
		return
	case "function_definition":
		e.walkFunction(node, scope, nil)
		return
	case "class_definition":
		e.walkClass(node, scope, nil)
		return
	case "lambda":
		e.walkLambda(node, scope)
		return
	case "import_statement", "import_from_statement":
		e.importFacts(node, scope)
		return
	case "call":
		e.callFact(node, scope)
	case "assignment", "annotated_assignment", "augmented_assignment", "named_expression":
		e.assignmentFact(node, scope)
	case "for_statement", "for_in_clause":
		e.bindingFact(node, scope, "left", "right")
	case "with_item":
		e.withItemFact(node, scope)
	case "return_statement":
		e.returnFact(node, scope)
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		e.walk(node.NamedChild(i), scope)
	}
}

func (e *pythonFactExtractor) walkDecorated(node *sitter.Node, scope pythonScope) {
	var decorators []pythonprogram.Reference
	var definition *sitter.Node
	for i := 0; i < int(node.NamedChildCount()); i++ {
		child := node.NamedChild(i)
		if child.Type() == "decorator" {
			if child.NamedChildCount() > 0 {
				ref := e.reference(child.NamedChild(0))
				if ref.Kind == pythonprogram.ReferenceUnknown {
					e.gap(pythonprogram.GapUnsupportedDecorator, scope.id, "decorator_shape", child)
				} else {
					decorators = append(decorators, ref)
				}
			}
			e.walk(child, scope) // decorator calls execute in the owning scope
			continue
		}
		if child.Type() == "function_definition" || child.Type() == "class_definition" {
			definition = child
		}
	}
	if definition == nil {
		e.gap(pythonprogram.GapUnsupportedDecorator, scope.id, "missing_definition", node)
		return
	}
	if definition.Type() == "function_definition" {
		e.walkFunction(definition, scope, decorators)
	} else {
		e.walkClass(definition, scope, decorators)
	}
}

func (e *pythonFactExtractor) walkFunction(node *sitter.Node, parent pythonScope, decorators []pythonprogram.Reference) {
	nameNode := node.ChildByFieldName("name")
	if nameNode == nil {
		e.gap(pythonprogram.GapUnresolvedCall, parent.id, "function_without_name", node)
		return
	}
	name := nameNode.Content(e.source)
	qualified := joinPythonQualified(parent.qualified, name)
	id := pythonSymbolID(e.module, qualified)
	kind := pythonprogram.SymbolFunction
	if parent.kind == pythonprogram.SymbolClass {
		kind = pythonprogram.SymbolMethod
	}
	symbol := pythonprogram.Symbol{
		ID: id, Module: e.module, QualifiedName: qualified, Name: name, ParentID: parent.id, Kind: kind,
		Pos: e.position(node), Parameters: e.parameters(node.ChildByFieldName("parameters"), id), Decorators: filterKnownReferences(decorators), Async: pythonNodeHasToken(node, "async"),
	}
	e.doc.Symbols = append(e.doc.Symbols, symbol)
	e.entrypointHints(symbol)
	if params := node.ChildByFieldName("parameters"); params != nil {
		e.walk(params, parent) // default expressions execute in the parent scope
	}
	if body := node.ChildByFieldName("body"); body != nil {
		e.walk(body, pythonScope{id: id, qualified: qualified, kind: kind})
	}
}

func (e *pythonFactExtractor) walkClass(node *sitter.Node, parent pythonScope, decorators []pythonprogram.Reference) {
	nameNode := node.ChildByFieldName("name")
	if nameNode == nil {
		e.gap(pythonprogram.GapUnresolvedCall, parent.id, "class_without_name", node)
		return
	}
	name := nameNode.Content(e.source)
	qualified := joinPythonQualified(parent.qualified, name)
	id := pythonSymbolID(e.module, qualified)
	symbol := pythonprogram.Symbol{
		ID: id, Module: e.module, QualifiedName: qualified, Name: name, ParentID: parent.id,
		Kind: pythonprogram.SymbolClass, Pos: e.position(node), Decorators: filterKnownReferences(decorators),
	}
	if supers := node.ChildByFieldName("superclasses"); supers != nil {
		for i := 0; i < int(supers.NamedChildCount()); i++ {
			base := e.reference(supers.NamedChild(i))
			if base.Kind == pythonprogram.ReferenceUnknown {
				e.gap(pythonprogram.GapUnresolvedValue, parent.id, "class_base", supers.NamedChild(i))
				continue
			}
			symbol.Bases = append(symbol.Bases, base)
		}
	}
	e.doc.Symbols = append(e.doc.Symbols, symbol)
	if supers := node.ChildByFieldName("superclasses"); supers != nil {
		e.walk(supers, parent)
	}
	if body := node.ChildByFieldName("body"); body != nil {
		e.walk(body, pythonScope{id: id, qualified: qualified, kind: pythonprogram.SymbolClass})
	}
}

func (e *pythonFactExtractor) walkLambda(node *sitter.Node, parent pythonScope) {
	pos := e.position(node)
	name := "<lambda@" + strconv.Itoa(pos.Line) + "_" + strconv.Itoa(pos.Column) + ">"
	qualified := joinPythonQualified(parent.qualified, name)
	id := pythonSymbolID(e.module, qualified)
	e.doc.Symbols = append(e.doc.Symbols, pythonprogram.Symbol{
		ID: id, Module: e.module, QualifiedName: qualified, Name: name, ParentID: parent.id,
		Kind: pythonprogram.SymbolLambda, Pos: pos, Parameters: e.parameters(node.ChildByFieldName("parameters"), id),
	})
	if body := node.ChildByFieldName("body"); body != nil {
		e.walk(body, pythonScope{id: id, qualified: qualified, kind: pythonprogram.SymbolLambda})
	}
}

func (e *pythonFactExtractor) importFacts(node *sitter.Node, scope pythonScope) {
	items, ok := parsePythonImport(node.Content(e.source), scope.id, e.position(node))
	if !ok || len(items) == 0 {
		e.gap(pythonprogram.GapUnresolvedImport, scope.id, "import_syntax", node)
		return
	}
	for _, item := range items {
		e.doc.Imports = append(e.doc.Imports, item)
		if item.Wildcard {
			e.gap(pythonprogram.GapWildcardImport, scope.id, "wildcard", node)
		}
	}
}

func (e *pythonFactExtractor) callFact(node *sitter.Node, scope pythonScope) {
	// A literal mapping's .get() is not itself a callable dispatch. Its finite callable values are carried
	// on the later invocation of the bound name; emitting this implementation detail as an unknown call would
	// incorrectly turn that bounded uncertainty into an analysis-wide gap.
	if _, ok := e.literalMappingGet(node); ok {
		return
	}
	calleeNode := node.ChildByFieldName("function")
	callee := e.reference(calleeNode)
	call := pythonprogram.Call{
		ID: pythonFactID(e.file, node), CallerID: scope.id, Callee: callee, ResultID: e.valueFor(node, scope),
		Pos: e.position(node), Await: node.Parent() != nil && node.Parent().Type() == "await",
	}
	if callee.Kind == pythonprogram.ReferenceName && len(callee.Segments) == 1 {
		call.BoundedCallees = e.boundedCallees(scope.id, callee.Segments[0])
	}
	if calleeNode != nil && calleeNode.Type() == "attribute" {
		call.ReceiverValueID = e.valueFor(calleeNode.ChildByFieldName("object"), scope)
	}
	if callee.Kind == pythonprogram.ReferenceUnknown {
		e.gap(pythonprogram.GapUnresolvedCall, scope.id, "call_target", node)
	}
	joined := strings.Join(callee.Segments, ".")
	switch joined {
	case "__import__", "importlib.import_module":
		e.gap(pythonprogram.GapDynamicImport, scope.id, "dynamic_loader", node)
	case "eval", "exec", "compile":
		e.gap(pythonprogram.GapDynamicExecution, scope.id, "dynamic_code", node)
	case "getattr", "setattr", "delattr", "globals", "locals":
		e.gap(pythonprogram.GapDynamicAttribute, scope.id, "dynamic_attribute", node)
	}
	if args := node.ChildByFieldName("arguments"); args != nil && args.Type() == "generator_expression" {
		// f(x for x in r): the sole-argument generator form places the generator_expression directly as the
		// `arguments` node (no argument_list wrapper). It is ONE lazy argument, so model it via valueFor on the
		// genexp node (which bumps loopDepth so its body subscripts widen). Iterating its children here would
		// mistake the genexp body and for-clause for separate arguments and bypass that widening (a false
		// negative when the generator is consumed after a same-key reassignment).
		arg := pythonprogram.Argument{Value: e.reference(args), ValueID: e.valueFor(args, scope), Pos: e.position(args)}
		if arg.Value.Kind == pythonprogram.ReferenceUnknown && arg.ValueID == "" {
			e.gap(pythonprogram.GapUnresolvedValue, scope.id, "call_argument", args)
		}
		call.Arguments = append(call.Arguments, arg)
	} else if args := node.ChildByFieldName("arguments"); args != nil {
		for i := 0; i < int(args.NamedChildCount()); i++ {
			argNode := args.NamedChild(i)
			arg := pythonprogram.Argument{}
			valueNode := argNode
			switch argNode.Type() {
			case "keyword_argument":
				if name := argNode.ChildByFieldName("name"); name != nil {
					arg.Keyword = name.Content(e.source)
				}
				valueNode = argNode.ChildByFieldName("value")
			case "list_splat":
				arg.Star = true
				valueNode = firstNamedChild(argNode)
			case "dictionary_splat":
				arg.Keyword = "**"
				valueNode = firstNamedChild(argNode)
			}
			arg.Value = e.reference(valueNode)
			arg.ValueID = e.valueFor(valueNode, scope)
			arg.Pos = e.position(valueNode)
			if arg.Value.Kind == pythonprogram.ReferenceUnknown && arg.ValueID == "" {
				e.gap(pythonprogram.GapUnresolvedValue, scope.id, "call_argument", argNode)
			}
			call.Arguments = append(call.Arguments, arg)
		}
	}
	e.doc.Calls = append(e.doc.Calls, call)
}

func (e *pythonFactExtractor) assignmentFact(node *sitter.Node, scope pythonScope) {
	left := node.ChildByFieldName("left")
	if left == nil {
		left = node.ChildByFieldName("name")
	}
	right := node.ChildByFieldName("right")
	if right == nil {
		right = node.ChildByFieldName("value")
	}
	targets := e.targets(left)
	if len(targets) == 0 {
		return
	}
	e.observeBoundedDispatchAssignment(scope.id, targets, right)
	// D5.9c: `name = <display>` and `name: T = <display>` freshly bind the whole container, so a display
	// with all-decodable keys can be desugared into per-key writes. Augmented (`+=`) and walrus bindings
	// mutate or bind in an expression context and are left to the sound whole-container path.
	if (node.Type() == "assignment" || node.Type() == "annotated_assignment") &&
		e.tryDisplayFieldSensitive(node, left, right, scope) {
		return
	}
	value := e.reference(right)
	valueID := e.valueFor(right, scope)
	if value.Kind == pythonprogram.ReferenceUnknown && valueID == "" {
		e.gap(pythonprogram.GapUnresolvedValue, scope.id, "assignment_value", node)
	}
	targetIDs := e.bindingValues(left, scope)
	for _, targetID := range targetIDs {
		e.addValueFlow(valueID, targetID, pythonprogram.FlowAssignment, node)
		if node.Type() == "augmented_assignment" {
			e.addValueFlow(e.valueFor(left, scope), targetID, pythonprogram.FlowAssignment, node)
		}
	}
	e.doc.Assignments = append(e.doc.Assignments, pythonprogram.Assignment{
		ScopeID: scope.id, Targets: targets, TargetIDs: targetIDs, Value: value, ValueID: valueID, Pos: e.position(node),
	})
}

// observeBoundedDispatchAssignment recognizes only `name = {"key": local_callable}.get(selector)`.
// The selector may be unknown, but the map is syntactically finite and its callable values are direct local
// names. Any later assignment with another value deliberately poisons the binding: the normal unresolved-call
// path will then retain an analysis-wide coverage gap.
func (e *pythonFactExtractor) observeBoundedDispatchAssignment(scopeID string, targets []pythonprogram.Reference, right *sitter.Node) {
	candidates, bounded := e.literalMappingGet(right)
	if e.boundedDispatches[scopeID] == nil {
		e.boundedDispatches[scopeID] = map[string][]pythonprogram.Reference{}
	}
	for _, target := range targets {
		if target.Kind != pythonprogram.ReferenceName || len(target.Segments) != 1 {
			continue
		}
		name := target.Segments[0]
		prior, seen := e.boundedDispatches[scopeID][name]
		if !bounded || seen && len(prior) == 0 {
			e.boundedDispatches[scopeID][name] = nil
			continue
		}
		e.boundedDispatches[scopeID][name] = mergeBoundedPythonReferences(prior, candidates)
	}
}

func (e *pythonFactExtractor) boundedCallees(scopeID, name string) []pythonprogram.Reference {
	candidates, ok := e.boundedDispatches[scopeID][name]
	if !ok || len(candidates) == 0 {
		return nil
	}
	return append([]pythonprogram.Reference(nil), candidates...)
}

// literalMappingGet returns a finite set of direct callable names only when the expression is a strict
// literal-dictionary `.get()` shape. It intentionally excludes defaults, splats, computed values, and mutable
// map aliases; those shapes retain the ordinary fail-closed unresolved-call coverage gap.
func (e *pythonFactExtractor) literalMappingGet(node *sitter.Node) ([]pythonprogram.Reference, bool) {
	if node == nil || node.Type() != "call" {
		return nil, false
	}
	function := node.ChildByFieldName("function")
	if function == nil || function.Type() != "attribute" {
		return nil, false
	}
	attribute := function.ChildByFieldName("attribute")
	object := function.ChildByFieldName("object")
	if attribute == nil || attribute.Content(e.source) != "get" || object == nil || object.Type() != "dictionary" {
		return nil, false
	}
	arguments := node.ChildByFieldName("arguments")
	if arguments == nil || arguments.NamedChildCount() != 1 {
		return nil, false
	}
	argument := arguments.NamedChild(0)
	if argument == nil || argument.Type() == "keyword_argument" || argument.Type() == "list_splat" || argument.Type() == "dictionary_splat" {
		return nil, false
	}
	if object.NamedChildCount() == 0 || object.NamedChildCount() > maxBoundedDispatchCandidates {
		return nil, false
	}
	candidates := make([]pythonprogram.Reference, 0, object.NamedChildCount())
	seen := map[string]bool{}
	for index := 0; index < int(object.NamedChildCount()); index++ {
		pair := object.NamedChild(index)
		if pair == nil || pair.Type() != "pair" {
			return nil, false
		}
		key := pair.ChildByFieldName("key")
		value := pair.ChildByFieldName("value")
		if key == nil || key.Type() != "string" || value == nil {
			return nil, false
		}
		candidate := e.reference(value)
		if candidate.Kind != pythonprogram.ReferenceName || len(candidate.Segments) != 1 || seen[candidate.Segments[0]] {
			return nil, false
		}
		seen[candidate.Segments[0]] = true
		candidates = append(candidates, candidate)
	}
	if len(candidates) == 0 {
		return nil, false
	}
	return mergeBoundedPythonReferences(nil, candidates), true
}

func mergeBoundedPythonReferences(current, added []pythonprogram.Reference) []pythonprogram.Reference {
	seen := make(map[string]bool, len(current)+len(added))
	out := make([]pythonprogram.Reference, 0, len(current)+len(added))
	for _, candidate := range append(append([]pythonprogram.Reference(nil), current...), added...) {
		if len(candidate.Segments) != 1 || seen[candidate.Segments[0]] {
			continue
		}
		seen[candidate.Segments[0]] = true
		out = append(out, candidate)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Segments[0] < out[j].Segments[0] })
	return out
}

func (e *pythonFactExtractor) bindingFact(node *sitter.Node, scope pythonScope, leftField, rightField string) {
	e.bindingFactNodes(node, scope, node.ChildByFieldName(leftField), node.ChildByFieldName(rightField))
}

// withItemFact records the binding introduced by `with <expr> as <target>:`. In the grammar the
// with_item's `value` field is an as_pattern whose subject is its first named child and whose target is
// the `alias` field (an as_pattern_target); a with_item without an `as` clause binds nothing.
func (e *pythonFactExtractor) withItemFact(node *sitter.Node, scope pythonScope) {
	value := node.ChildByFieldName("value")
	if value == nil || value.Type() != "as_pattern" {
		return
	}
	e.bindingFactNodes(node, scope, value.ChildByFieldName("alias"), value.NamedChild(0))
}

func (e *pythonFactExtractor) bindingFactNodes(node *sitter.Node, scope pythonScope, left, right *sitter.Node) {
	targets := e.targets(left)
	if len(targets) == 0 || right == nil {
		return
	}
	value := e.reference(right)
	valueID := e.valueFor(right, scope)
	if value.Kind == pythonprogram.ReferenceUnknown && valueID == "" {
		e.gap(pythonprogram.GapUnresolvedValue, scope.id, "binding_value", node)
	}
	targetIDs := e.bindingValues(left, scope)
	for _, targetID := range targetIDs {
		e.addValueFlow(valueID, targetID, pythonprogram.FlowAssignment, node)
	}
	e.doc.Assignments = append(e.doc.Assignments, pythonprogram.Assignment{
		ScopeID: scope.id, Targets: targets, TargetIDs: targetIDs, Value: value, ValueID: valueID, Pos: e.position(node),
	})
}

func (e *pythonFactExtractor) returnFact(node *sitter.Node, scope pythonScope) {
	value := pythonprogram.Reference{Kind: pythonprogram.ReferenceLiteral}
	if node.NamedChildCount() > 0 {
		value = e.reference(node.NamedChild(0))
	}
	valueNode := firstNamedChild(node)
	valueID := e.valueFor(valueNode, scope)
	if value.Kind == pythonprogram.ReferenceUnknown && valueID == "" {
		e.gap(pythonprogram.GapUnresolvedValue, scope.id, "return_value", node)
	}
	slotID := scope.id + "#return"
	e.addValue(pythonprogram.Value{
		ID: slotID, ScopeID: scope.id, Kind: pythonprogram.ValueReturn,
		Ref: pythonprogram.Reference{Kind: pythonprogram.ReferenceUnknown}, Pos: e.position(node),
	})
	e.addValueFlow(valueID, slotID, pythonprogram.FlowReturn, node)
	e.doc.Returns = append(e.doc.Returns, pythonprogram.Return{ScopeID: scope.id, Value: value, ValueID: valueID, SlotID: slotID, Pos: e.position(node)})
}

func (e *pythonFactExtractor) valueFor(node *sitter.Node, scope pythonScope) string {
	if node == nil {
		return ""
	}
	id := pythonValueID(e.file, node, "value")
	if e.values[id] {
		return id
	}
	ref := e.reference(node)
	kind := pythonprogram.ValueExpression
	switch {
	case node.Type() == "call":
		kind = pythonprogram.ValueCallResult
	case node.Type() == "identifier" || node.Type() == "attribute":
		kind = pythonprogram.ValueReference
	case ref.Kind == pythonprogram.ReferenceLiteral && node.NamedChildCount() == 0:
		kind = pythonprogram.ValueLiteral
	default:
		ref = pythonprogram.Reference{Kind: pythonprogram.ReferenceExpression}
	}
	e.addValue(pythonprogram.Value{ID: id, ScopeID: scope.id, Kind: kind, Ref: ref, Pos: e.position(node)})

	switch node.Type() {
	case "call":
		// Argument-to-result propagation is function-model/interprocedural behavior, not a syntax flow.
		return id
	case "attribute":
		from := e.valueFor(node.ChildByFieldName("object"), scope)
		e.addValueFlow(from, id, pythonprogram.FlowAttribute, node)
		return id
	case "identifier":
		return id
	case "subscript":
		// A subscript read propagates from its container (sound: any key of a tainted container is tainted)
		// and from the key expression (sound: a tainted key expression taints the result). The container
		// value carries the literal key when it is a simple local name, so the taint engine can refine
		// per-key for a container it proves cannot alias or escape; every other shape leaves it whole.
		container := node.ChildByFieldName("value")
		keyNode := subscriptIndexNode(node)
		e.addValueFlow(e.subscriptContainerValue(container, keyNode, scope), id, pythonprogram.FlowExpression, node)
		if keyNode != nil {
			e.addValueFlow(e.valueFor(keyNode, scope), id, pythonprogram.FlowExpression, node)
		}
		return id
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		child := node.NamedChild(i)
		e.addValueFlow(e.valueFor(child, scope), id, pythonprogram.FlowExpression, node)
	}
	return id
}

func (e *pythonFactExtractor) bindingValues(node *sitter.Node, scope pythonScope) []string {
	if node == nil {
		return nil
	}
	if node.Type() == "subscript" {
		container := node.ChildByFieldName("value")
		if container != nil && container.Type() == "identifier" && !subscriptInReorderingContext(container) {
			// Write to container[key]. Tag the container binding with the literal key so the taint engine
			// can keep the write scoped to that key for a non-escaping local; a dynamic key marks the whole
			// container (the sound widen). Keying the binding on the subscript node makes each write site a
			// distinct definition.
			id := pythonValueID(e.file, node, "binding")
			name := container.Content(e.source)
			v := pythonprogram.Value{
				ID: id, ScopeID: scope.id, Kind: pythonprogram.ValueBinding, Name: name,
				Ref: pythonprogram.Reference{Kind: pythonprogram.ReferenceName, Segments: []string{name}}, Pos: e.position(node),
			}
			if key, dyn := literalSubscriptKey(subscriptIndexNode(node), e.source); dyn {
				v.SubDyn = true
			} else {
				v.SubKey = key
			}
			e.addValue(v)
			return []string{id}
		}
		return e.bindingValues(container, scope)
	}
	ref := e.reference(node)
	if ref.Kind == pythonprogram.ReferenceName || ref.Kind == pythonprogram.ReferenceAttribute {
		id := pythonValueID(e.file, node, "binding")
		name := ref.Segments[len(ref.Segments)-1]
		e.addValue(pythonprogram.Value{ID: id, ScopeID: scope.id, Kind: pythonprogram.ValueBinding, Name: name, Ref: ref, Pos: e.position(node)})
		return []string{id}
	}
	var out []string
	for i := 0; i < int(node.NamedChildCount()); i++ {
		out = append(out, e.bindingValues(node.NamedChild(i), scope)...)
	}
	return out
}

func (e *pythonFactExtractor) addValue(value pythonprogram.Value) {
	if value.ID == "" || e.values[value.ID] {
		return
	}
	e.values[value.ID] = true
	e.doc.Values = append(e.doc.Values, value)
}

// displayFieldEntry is one refinable entry of a display literal: the entry node (a dict `pair` or a
// list/tuple element), the value expression whose taint flows to that key, and the normalized subscript
// key the entry writes.
type displayFieldEntry struct {
	node      *sitter.Node
	valueNode *sitter.Node
	subKey    string
}

// isDisplayLiteral reports whether a node is a dict/list/tuple/set display, used to reject a nested
// display as a display-literal entry value (its own per-key refinement is out of scope and unsound to
// assume, so the outer display widens).
func isDisplayLiteral(n *sitter.Node) bool {
	switch n.Type() {
	case "dictionary", "list", "tuple", "set":
		return true
	}
	return false
}

// isDisplayExtra reports whether a named child of a display is a tree-sitter "extra" node rather than an
// element. tree-sitter-python's named extras are exactly `comment` and `line_continuation`, and either can
// appear between elements (`[a, # note\n b]`). Extras must not consume a positional index, or a list/tuple
// element would be keyed to the wrong subscript and a read would miss the taint filed under it.
func isDisplayExtra(n *sitter.Node) bool {
	switch n.Type() {
	case "comment", "line_continuation":
		return true
	}
	return false
}

// displayFieldEntries returns the refinable entries of a dict/list/tuple display, or ok=false when the
// display must be widened whole: any dictionary_splat/list_splat, any dict key that is not decodable by
// the strict literalSubscriptKey decoder (dynamic/float/bool/escaped/prefixed/byte/tuple key), any key
// that fails ValidSubscriptKey, or any entry value that is itself a nested display. List/tuple elements
// are keyed by their exact position `i:<index>`, matching how an integer-literal read decodes; the
// presence of any splat abandons refinement so positions can never be miscounted.
func (e *pythonFactExtractor) displayFieldEntries(disp *sitter.Node) ([]displayFieldEntry, bool) {
	switch disp.Type() {
	case "dictionary":
		out := make([]displayFieldEntry, 0, disp.NamedChildCount())
		for i := 0; i < int(disp.NamedChildCount()); i++ {
			ch := disp.NamedChild(i)
			if isDisplayExtra(ch) {
				continue
			}
			if ch.Type() != "pair" { // dictionary_splat or any other node: cannot enumerate keys
				return nil, false
			}
			keyNode := ch.ChildByFieldName("key")
			valNode := ch.ChildByFieldName("value")
			if keyNode == nil || valNode == nil || isDisplayLiteral(valNode) {
				return nil, false
			}
			key, dyn := literalSubscriptKey(keyNode, e.source)
			if dyn || !pythonprogram.ValidSubscriptKey(key) {
				return nil, false
			}
			out = append(out, displayFieldEntry{node: ch, valueNode: valNode, subKey: key})
		}
		return out, true
	case "list", "tuple":
		out := make([]displayFieldEntry, 0, disp.NamedChildCount())
		idx := 0 // element index, incremented only for real elements so it tracks the runtime subscript
		for i := 0; i < int(disp.NamedChildCount()); i++ {
			ch := disp.NamedChild(i)
			if isDisplayExtra(ch) {
				continue // a comment/continuation is not an element and must not shift positions
			}
			switch ch.Type() {
			case "list_splat", "list_splat_pattern", "dictionary_splat", "dictionary_splat_pattern":
				return nil, false // a splat shifts every following index: positions are no longer exact
			}
			if isDisplayLiteral(ch) {
				return nil, false
			}
			key := "i:" + strconv.Itoa(idx)
			if !pythonprogram.ValidSubscriptKey(key) {
				return nil, false
			}
			out = append(out, displayFieldEntry{node: ch, valueNode: ch, subKey: key})
			idx++
		}
		return out, true
	}
	return nil, false
}

// tryDisplayFieldSensitive implements D5.9c: when `name = <display>` binds a bare local identifier to a
// dictionary, list, or tuple display whose keys/indices all decode via the strict literalSubscriptKey
// decoder and that has no splat and no nested display, it desugars the display into a born-empty container
// (`name = {}`) plus one keyed write per entry (`name[key] = <value>`). That reproduces D5.9b's born-empty
// invariant, so a later read of a clean key is not tainted by a sibling entry, while any doubt widens.
//
// Soundness: it only ever ADDS per-key structure to a fresh local binding; the taint engine's
// refinableContainers gate still widens the whole container on any bare use, alias, parameter, dynamic
// key, child scope, or coverage gap. Every key is written with the SAME decoder reads use, so a key can
// never be mis-matched to hide a taint; on any undecodable key or splat or nested display the whole
// display widens (the sound over-approximation). Returns true when it emitted the field-sensitive facts.
func (e *pythonFactExtractor) tryDisplayFieldSensitive(node, left, right *sitter.Node, scope pythonScope) bool {
	if left == nil || left.Type() != "identifier" || right == nil {
		return false
	}
	entries, ok := e.displayFieldEntries(right)
	if !ok || len(entries) == 0 {
		return false
	}
	targetIDs := e.bindingValues(left, scope)
	if len(targetIDs) != 1 {
		return false
	}
	name := left.Content(e.source)
	// Born-empty whole binding: a synthetic ValueLiteral RHS so refinableContainers counts it as freshInit.
	birthID := pythonValueID(e.file, right, "displaybirth")
	e.addValue(pythonprogram.Value{
		ID: birthID, ScopeID: scope.id, Kind: pythonprogram.ValueLiteral,
		Ref: pythonprogram.Reference{Kind: pythonprogram.ReferenceLiteral}, Pos: e.position(right),
	})
	e.addValueFlow(birthID, targetIDs[0], pythonprogram.FlowAssignment, node)
	e.doc.Assignments = append(e.doc.Assignments, pythonprogram.Assignment{
		ScopeID: scope.id, Targets: e.targets(left), TargetIDs: targetIDs,
		Value: pythonprogram.Reference{Kind: pythonprogram.ReferenceLiteral}, ValueID: birthID, Pos: e.position(node),
	})
	// One keyed write per entry: its value's taint flows to that key only.
	for _, en := range entries {
		keyedID := pythonValueID(e.file, en.node, "binding")
		e.addValue(pythonprogram.Value{
			ID: keyedID, ScopeID: scope.id, Kind: pythonprogram.ValueBinding, Name: name,
			Ref:    pythonprogram.Reference{Kind: pythonprogram.ReferenceName, Segments: []string{name}},
			SubKey: en.subKey, Pos: e.position(en.node),
		})
		e.addValueFlow(e.valueFor(en.valueNode, scope), keyedID, pythonprogram.FlowAssignment, en.node)
	}
	return true
}

func (e *pythonFactExtractor) addValueFlow(from, to string, kind pythonprogram.ValueFlowKind, node *sitter.Node) {
	if from == "" || to == "" || from == to {
		return
	}
	key := from + "\x00" + to + "\x00" + string(kind)
	if e.flows[key] {
		return
	}
	e.flows[key] = true
	e.doc.Flows = append(e.doc.Flows, pythonprogram.ValueFlow{FromID: from, ToID: to, Kind: kind, Pos: e.position(node)})
}

func (e *pythonFactExtractor) reference(node *sitter.Node) pythonprogram.Reference {
	if node == nil {
		return pythonprogram.Reference{Kind: pythonprogram.ReferenceUnknown}
	}
	switch node.Type() {
	case "identifier":
		return pythonprogram.Reference{Kind: pythonprogram.ReferenceName, Segments: []string{node.Content(e.source)}}
	case "attribute":
		base := e.reference(node.ChildByFieldName("object"))
		attr := node.ChildByFieldName("attribute")
		if attr == nil || (base.Kind != pythonprogram.ReferenceName && base.Kind != pythonprogram.ReferenceAttribute) {
			return pythonprogram.Reference{Kind: pythonprogram.ReferenceUnknown}
		}
		return pythonprogram.Reference{Kind: pythonprogram.ReferenceAttribute, Segments: append(append([]string{}, base.Segments...), attr.Content(e.source))}
	case "call":
		callee := e.reference(node.ChildByFieldName("function"))
		if callee.Kind == pythonprogram.ReferenceUnknown {
			return callee
		}
		callee.Kind = pythonprogram.ReferenceCall
		return callee
	case "parenthesized_expression", "await", "expression_list":
		if node.NamedChildCount() == 1 {
			return e.reference(node.NamedChild(0))
		}
	case "string", "concatenated_string", "integer", "float", "true", "false", "none", "list", "set", "dictionary", "tuple":
		return pythonprogram.Reference{Kind: pythonprogram.ReferenceLiteral}
	}
	return pythonprogram.Reference{Kind: pythonprogram.ReferenceUnknown}
}

func (e *pythonFactExtractor) targets(node *sitter.Node) []pythonprogram.Reference {
	if node == nil {
		return nil
	}
	if node.Type() == "subscript" {
		// Track writes at container granularity. Python permits arbitrary key/index expressions, so
		// field-sensitive identity is not reliable; conservatively tainting the container avoids
		// dropping flows from d[key] = value to later reads from d[other_key].
		return e.targets(node.ChildByFieldName("value"))
	}
	ref := e.reference(node)
	if ref.Kind == pythonprogram.ReferenceName || ref.Kind == pythonprogram.ReferenceAttribute {
		return []pythonprogram.Reference{ref}
	}
	if node.Type() != "pattern_list" && node.Type() != "tuple" && node.Type() != "list" && node.Type() != "list_pattern" && node.Type() != "tuple_pattern" && node.Type() != "as_pattern_target" {
		return nil
	}
	var out []pythonprogram.Reference
	for i := 0; i < int(node.NamedChildCount()); i++ {
		out = append(out, e.targets(node.NamedChild(i))...)
	}
	return out
}

func (e *pythonFactExtractor) parameters(node *sitter.Node, scopeID string) []pythonprogram.Parameter {
	if node == nil {
		return nil
	}
	var out []pythonprogram.Parameter
	keywordOnly := false
	for i := 0; i < int(node.NamedChildCount()); i++ {
		child := node.NamedChild(i)
		kind := pythonprogram.ParameterPositional
		switch child.Type() {
		case "list_splat", "list_splat_pattern":
			kind, keywordOnly = pythonprogram.ParameterVarArgs, true
		case "dictionary_splat", "dictionary_splat_pattern":
			kind = pythonprogram.ParameterKwArgs
		case "keyword_separator":
			keywordOnly = true
			continue
		default:
			if keywordOnly {
				kind = pythonprogram.ParameterKeywordOnly
			}
		}
		name := pythonParameterName(child, e.source)
		if name == "" {
			continue
		}
		valueID := scopeID + "#param:" + strconv.Itoa(len(out)) + ":" + name
		pos := e.position(child)
		e.addValue(pythonprogram.Value{
			ID: valueID, ScopeID: scopeID, Kind: pythonprogram.ValueParameter, Name: name,
			Ref: pythonprogram.Reference{Kind: pythonprogram.ReferenceName, Segments: []string{name}}, Pos: pos,
		})
		out = append(out, pythonprogram.Parameter{Name: name, Kind: kind, ValueID: valueID, Pos: pos})
	}
	return out
}

func (e *pythonFactExtractor) entrypointHints(symbol pythonprogram.Symbol) {
	if symbol.Name == "main" {
		e.doc.Entrypoints = append(e.doc.Entrypoints, pythonprogram.EntrypointHint{SymbolID: symbol.ID, Kind: "conventional_main", Pos: symbol.Pos})
	}
	for _, decorator := range symbol.Decorators {
		if len(decorator.Segments) == 0 {
			continue
		}
		last := decorator.Segments[len(decorator.Segments)-1]
		switch last {
		case "route", "get", "post", "put", "patch", "delete", "options", "head", "websocket", "api_view", "action", "command":
			e.doc.Entrypoints = append(e.doc.Entrypoints, pythonprogram.EntrypointHint{SymbolID: symbol.ID, Kind: "framework_route", Pos: symbol.Pos})
		}
	}
}

func (e *pythonFactExtractor) gap(kind pythonprogram.GapKind, symbolID, detail string, node *sitter.Node) {
	pos := pythonprogram.Position{}
	if node != nil {
		pos = e.position(node)
	}
	for _, existing := range e.doc.CoverageGaps {
		if existing.Kind == kind && existing.SymbolID == symbolID && existing.Detail == detail && existing.Pos == pos {
			return
		}
	}
	e.doc.CoverageGaps = append(e.doc.CoverageGaps, pythonprogram.CoverageGap{Kind: kind, SymbolID: symbolID, Detail: detail, Pos: pos})
}

func (e *pythonFactExtractor) position(node *sitter.Node) pythonprogram.Position {
	if node == nil {
		return pythonprogram.Position{File: e.file, Line: 1}
	}
	point := node.StartPoint()
	return pythonprogram.Position{File: e.file, Line: int(point.Row) + 1, Column: int(point.Column)}
}

func (e *pythonFactExtractor) factCount() int {
	return len(e.doc.Symbols) + len(e.doc.Imports) + len(e.doc.Calls) + len(e.doc.Assignments) + len(e.doc.Returns) +
		len(e.doc.Values) + len(e.doc.Flows) + len(e.doc.CoverageGaps)
}

func pythonModuleName(rel string) (string, bool) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if !strings.HasSuffix(strings.ToLower(rel), ".py") {
		return "", false
	}
	rel = strings.TrimSuffix(rel, filepath.Ext(rel))
	parts := strings.Split(rel, "/")
	if len(parts) > 1 && parts[len(parts)-1] == "__init__" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 {
		return "", false
	}
	for _, part := range parts {
		if !pythonIdentifier(part) {
			return "", false
		}
	}
	return strings.Join(parts, "."), true
}

func pythonIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i, r := range value {
		if r == '_' || unicode.IsLetter(r) || i > 0 && unicode.IsDigit(r) {
			continue
		}
		return false
	}
	return true
}

func pythonModuleLeaf(module string) string {
	if at := strings.LastIndexByte(module, '.'); at >= 0 {
		return module[at+1:]
	}
	return module
}

func pythonSymbolID(module, qualified string) string { return "python:" + module + ":" + qualified }

func joinPythonQualified(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "." + name
}

func pythonFactID(file string, node *sitter.Node) string {
	point := node.StartPoint()
	return file + ":" + strconv.Itoa(int(point.Row)+1) + ":" + strconv.Itoa(int(point.Column))
}

func pythonValueID(file string, node *sitter.Node, role string) string {
	start, end := node.StartPoint(), node.EndPoint()
	return file + ":" + strconv.Itoa(int(start.Row)+1) + ":" + strconv.Itoa(int(start.Column)) + ":" +
		strconv.Itoa(int(end.Row)+1) + ":" + strconv.Itoa(int(end.Column)) + ":" + role
}

func firstNamedChild(node *sitter.Node) *sitter.Node {
	if node == nil || node.NamedChildCount() == 0 {
		return nil
	}
	return node.NamedChild(0)
}

func filterKnownReferences(refs []pythonprogram.Reference) []pythonprogram.Reference {
	out := refs[:0]
	for _, ref := range refs {
		if ref.Kind != pythonprogram.ReferenceUnknown {
			out = append(out, ref)
		}
	}
	return out
}

func pythonNodeHasToken(node *sitter.Node, token string) bool {
	for i := 0; i < int(node.ChildCount()); i++ {
		if node.Child(i).Type() == token {
			return true
		}
	}
	return false
}

func pythonParameterName(node *sitter.Node, source []byte) string {
	if node == nil {
		return ""
	}
	if node.Type() == "identifier" {
		return node.Content(source)
	}
	if name := node.ChildByFieldName("name"); name != nil && name.Type() == "identifier" {
		return name.Content(source)
	}
	stack := []*sitter.Node{node}
	for len(stack) > 0 {
		current := stack[0]
		stack = stack[1:]
		if current.Type() == "identifier" {
			return current.Content(source)
		}
		for i := 0; i < int(current.NamedChildCount()); i++ {
			stack = append(stack, current.NamedChild(i))
		}
	}
	return ""
}

func parsePythonImport(source, scopeID string, pos pythonprogram.Position) ([]pythonprogram.Import, bool) {
	source = stripPythonImportComments(source)
	source = strings.Join(strings.Fields(source), " ")
	if strings.HasPrefix(source, "import ") {
		var out []pythonprogram.Import
		for _, raw := range splitPythonComma(strings.TrimSpace(strings.TrimPrefix(source, "import "))) {
			name, alias := splitPythonAlias(raw)
			if !pythonDottedName(name) || alias != "" && !pythonIdentifier(alias) {
				return nil, false
			}
			out = append(out, pythonprogram.Import{ScopeID: scopeID, Module: name, Alias: alias, Pos: pos})
		}
		return out, len(out) > 0
	}
	if !strings.HasPrefix(source, "from ") {
		return nil, false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(source, "from "))
	marker := strings.Index(rest, " import ")
	if marker < 0 {
		return nil, false
	}
	from, names := strings.TrimSpace(rest[:marker]), strings.TrimSpace(rest[marker+len(" import "):])
	level := 0
	for level < len(from) && from[level] == '.' {
		level++
	}
	module := strings.TrimSpace(from[level:])
	if module != "" && !pythonDottedName(module) {
		return nil, false
	}
	names = strings.TrimSpace(strings.Trim(names, "()"))
	var out []pythonprogram.Import
	for _, raw := range splitPythonComma(names) {
		name, alias := splitPythonAlias(raw)
		wildcard := name == "*"
		if !wildcard && !pythonIdentifier(name) || alias != "" && !pythonIdentifier(alias) {
			return nil, false
		}
		out = append(out, pythonprogram.Import{ScopeID: scopeID, Module: module, Name: name, Alias: alias, Level: level, Wildcard: wildcard, Pos: pos})
	}
	return out, len(out) > 0
}

func stripPythonImportComments(source string) string {
	lines := strings.Split(source, "\n")
	for i, line := range lines {
		if at := strings.IndexByte(line, '#'); at >= 0 {
			line = line[:at]
		}
		lines[i] = strings.TrimSuffix(strings.TrimSpace(line), "\\")
	}
	return strings.Join(lines, " ")
}

func splitPythonComma(value string) []string {
	value = strings.TrimSpace(strings.Trim(value, "()"))
	parts := strings.Split(value, ",")
	out := parts[:0]
	for _, part := range parts {
		if part = strings.TrimSpace(strings.Trim(part, "()")); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitPythonAlias(value string) (name, alias string) {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 3 && fields[1] == "as" {
		return fields[0], fields[2]
	}
	if len(fields) == 1 {
		return fields[0], ""
	}
	return "", ""
}

func pythonDottedName(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if !pythonIdentifier(part) {
			return false
		}
	}
	return true
}

// subscriptIndexNode returns the key/index child of a subscript node: the first named child that is not
// the container ("value" field). Returns nil for a malformed subscript.
func subscriptIndexNode(node *sitter.Node) *sitter.Node {
	if node == nil {
		return nil
	}
	container := node.ChildByFieldName("value")
	for i := 0; i < int(node.NamedChildCount()); i++ {
		ch := node.NamedChild(i)
		if container != nil && ch.StartByte() == container.StartByte() && ch.EndByte() == container.EndByte() {
			continue
		}
		return ch
	}
	return nil
}

// subscriptInReorderingContext reports whether a subscript container node sits inside a construct whose
// execution order differs from its textual order within the same scope: a for/while loop (a body repeats,
// so a textually-later write can execute before a read in the next iteration) or a generator expression (a
// lazy body read executes when the generator is consumed, possibly after a same-key reassignment). The
// position-gated per-literal-key def-use is unsound in both, so a subscript here must widen to
// whole-container taint. This is decided from the AST ancestors, so it holds no matter which traversal path
// reached the subscript. Eager comprehensions read at their textual position and are deliberately excluded
// (the position gate is correct for them). The walk stops at the nearest scope boundary so an enclosing
// loop never taints a nested function/lambda/class local.
func subscriptInReorderingContext(node *sitter.Node) bool {
	for n := node.Parent(); n != nil; n = n.Parent() {
		switch n.Type() {
		case "for_statement", "while_statement", "generator_expression":
			return true
		case "function_definition", "lambda", "class_definition":
			return false
		}
	}
	return false
}

// subscriptContainerValue returns the value id for a subscript's container and, when the container is a
// simple local name, tags that reference value with the literal key (or marks it dynamic). A non-name
// container (an attribute, call result, or nested expression) is handled generically and never refined.
func (e *pythonFactExtractor) subscriptContainerValue(container, keyNode *sitter.Node, scope pythonScope) string {
	if container == nil || container.Type() != "identifier" || subscriptInReorderingContext(container) {
		return e.valueFor(container, scope) // inside a loop/generator: emit a bare use so the container widens (sound)
	}
	id := pythonValueID(e.file, container, "value")
	if e.values[id] {
		return id
	}
	name := container.Content(e.source)
	v := pythonprogram.Value{
		ID: id, ScopeID: scope.id, Kind: pythonprogram.ValueReference, Name: name,
		Ref: pythonprogram.Reference{Kind: pythonprogram.ReferenceName, Segments: []string{name}}, Pos: e.position(container),
	}
	if key, dyn := literalSubscriptKey(keyNode, e.source); dyn {
		v.SubDyn = true
	} else {
		v.SubKey = key
	}
	e.addValue(v)
	return id
}

// literalSubscriptKey decodes a subscript index that is a simple literal (a plain string or an integer),
// returning dynamic=true for everything else. It is deliberately strict: any key it cannot decode with
// certainty (a variable, slice, f-string, escaped or prefixed string, triple-quote, or empty string) is
// reported dynamic so the taint engine widens to whole-container taint, the sound default.
func literalSubscriptKey(node *sitter.Node, src []byte) (string, bool) {
	if node == nil {
		return "", true
	}
	var cand string
	switch node.Type() {
	case "integer":
		// Only plain decimal digits: 0x/0o/0b/underscore forms name the SAME runtime key as a decimal but
		// with different text (d[0] vs d[0x0]), which would break the per-key match and HIDE taint. Python 3
		// forbids leading-zero decimals, so a plain-decimal literal is canonical (same value <=> same text).
		txt := node.Content(src)
		if !isPlainDecimal(txt) {
			return "", true
		}
		// The type tag keeps an int key distinct from a string key of the same text: d[0] and d['0'] are
		// different runtime keys, so they must not share a refined slot.
		cand = "i:" + txt
	case "string":
		inner, dyn := decodeSimplePyString(node, src)
		if dyn {
			return "", true
		}
		cand = "s:" + inner
	default:
		return "", true
	}
	// Never emit a key the trust-boundary validator would reject (overlong or control-char): that would fail
	// the WHOLE facts document and silently drop all Python taint for the scan. Widen instead (sound).
	if !pythonprogram.ValidSubscriptKey(cand) {
		return "", true
	}
	return cand, false
}

// isPlainDecimal reports whether s is a non-empty run of ASCII decimal digits (no base prefix, sign, or
// digit separator), the only integer literal form whose text is a canonical stand-in for its value.
func isPlainDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// decodeSimplePyString extracts the text of a plain single/double-quoted string literal with no prefix,
// escapes, interpolation, or implicit concatenation. It handles both the decomposed grammar
// (string_start/string_content/string_end) and, as a fallback, a raw string node. Anything else -> dynamic.
func decodeSimplePyString(node *sitter.Node, src []byte) (string, bool) {
	var pieces []string
	for i := 0; i < int(node.NamedChildCount()); i++ {
		switch ch := node.NamedChild(i); ch.Type() {
		case "string_content":
			// tree-sitter nests escape_sequence UNDER string_content, so a direct-child check misses it. A
			// piece with any nested child or a backslash carries an escape we do not decode; treat the whole
			// key as dynamic so d['\x61'] does not get a different slot from d['a'] (same runtime key).
			if ch.NamedChildCount() > 0 || strings.ContainsRune(ch.Content(src), '\\') {
				return "", true
			}
			pieces = append(pieces, ch.Content(src))
		case "interpolation", "escape_sequence", "format_specifier":
			return "", true
		}
	}
	raw := node.Content(src)
	if len(raw) < 2 || (raw[0] != '\'' && raw[0] != '"') {
		return "", true // a letter prefix (f/r/b/u...) or a degenerate node
	}
	if len(pieces) == 1 {
		if pieces[0] == "" {
			return "", true
		}
		return pieces[0], false
	}
	if len(pieces) > 1 {
		return "", true // implicit concatenation inside one node
	}
	return decodeRawSimpleString(raw)
}

// decodeRawSimpleString strips a matching single- or double-quote pair from a raw string literal, rejecting
// triple-quotes, escapes, empty keys, and mismatched quotes (all -> dynamic).
func decodeRawSimpleString(raw string) (string, bool) {
	q := raw[0]
	if len(raw) >= 6 && raw[1] == q && raw[2] == q {
		return "", true // triple-quoted
	}
	if raw[len(raw)-1] != q {
		return "", true
	}
	inner := raw[1 : len(raw)-1]
	if inner == "" || strings.ContainsRune(inner, '\\') {
		return "", true
	}
	return inner, false
}
