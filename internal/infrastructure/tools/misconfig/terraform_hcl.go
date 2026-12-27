package misconfig

import (
	"context"
	"fmt"
	"path"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/tryfunc"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Bounded Terraform evaluation.
//
// The rules in terraform.go read one normalized line at a time. This file gives them the EFFECTIVE value
// of each attribute instead of its source spelling: the file is parsed with the same HCL library Terraform
// uses, every attribute expression is evaluated against the module's variables and locals, and each
// attribute whose value is known is rewritten in place as `name = <literal>`. Line numbers are preserved,
// so a finding still points at the line the operator wrote.
//
// The contract is deliberately bounded:
//
//   - Variables resolve from the module's own `variable` defaults, the automatically loaded variable files
//     (terraform.tfvars, *.auto.tfvars, and their .json forms) in Terraform's precedence order, and the
//     inputs a parent module call binds. Nothing else is consulted.
//   - Locals resolve by repeated substitution, bounded by tfMaxEvalRounds.
//   - Functions are a fixed, pure allowlist. No function reads the filesystem, the network, a provider, or
//     the Terraform state.
//   - Anything else (a data source, a resource attribute, a count/each reference, an undeclared variable,
//     a module call that is not a local directory) stays UNKNOWN. An unknown attribute keeps its source
//     text, so a rule can only match what was literally written, and is reported as unresolved.
//
// An unknown value is never guessed, so evaluation can turn a missed finding into a reported one but can
// never manufacture one from a value Terraform would not produce.
const (
	// tfMaxEvalRounds bounds local-value and module-input propagation. Each round resolves one more level
	// of dependency; a configuration that needs more is left unresolved rather than iterated to a fixpoint.
	tfMaxEvalRounds = 8
	// tfMaxInlineLen caps a rewritten literal, so a generated multi-megabyte list cannot be pushed into the
	// normalized source a rule then scans.
	tfMaxInlineLen = 512
	// tfMaxRuleListLen is that cap for a list of network rules. One rule with every attribute set takes about
	// 250 bytes, and a security group holds 60 rules by default.
	tfMaxRuleListLen = 32 << 10
	// tfMaxValueDepth caps nesting inside one rewritten literal.
	tfMaxValueDepth = 6
	// tfMaxScenarios caps the number of extra, manually selected variable-file scenarios evaluated across
	// the whole workspace. Each one re-resolves every module, so the bound is on the workspace, not a
	// per-directory count that would multiply.
	tfMaxScenarios = 8
	// tfCallSiteWorkPerModule bounds the call-site passes by the work they do rather than by their
	// number: each pass costs the size of the subtree it re-resolves and rescans, and the workspace may
	// spend tfCallSiteWorkPerModule module evaluations per module it holds (at least
	// tfMinCallSiteWork). Callers that bind identical inputs share one pass. A pass past the budget is
	// reported as a configuration that was not evaluated.
	tfCallSiteWorkPerModule = 32
	tfMinCallSiteWork       = 256
	// tfMaxScenarioFiles bounds how many variable files one directory retains for evaluation. A file past
	// this bound is counted as skipped rather than discarded silently.
	tfMaxScenarioFiles = 64
	// tfMaxValueBytes caps a single resolved variable, input or local. A target controls its own
	// configuration, so an expression it writes must not be able to grow a value without limit inside the
	// scanner: a value over this size is not stored and stays unknown. Combined with the fixed function
	// table, which contains no width- or count-driven expander, this bounds every allocation evaluation
	// can be made to perform.
	tfMaxValueBytes = 64 << 10
	// tfMaxExprRefs caps how many variable or local references one expression may read. A template or a
	// comprehension concatenates its operands, so without this an otherwise ordinary expression could
	// chain thousands of budget-sized values together in a single evaluation.
	tfMaxExprRefs = 64
	// tfMaxAdmissionDepth bounds the admission walk itself over a JSON configuration, whose arrays and
	// objects nest to whatever depth the target wrote. A structure deeper than this is refused rather than
	// descended, so inspecting an expression cannot cost more than evaluating it would have.
	tfMaxAdmissionDepth = 32
	// tfUnresolvedAttr is what a .tf.json attribute renders as when its value is not known. Dropping the
	// attribute would be read by the rules as an attribute the configuration never set, which is a
	// different claim: "the operator left encryption at the default" rather than "this scanner did not
	// resolve the value". The name stays visible and the value is a token no rule can match against a
	// literal, so presence checks see it and value checks do not fire.
	tfUnresolvedAttr = "unresolved"
)

// boundedFunction wraps f so the projected output size is checked before f executes. Checking the stored
// result afterwards is too late: the allocation the bound exists to prevent has already happened, and a
// small final result (length(...) of a large intermediate) hides it entirely.
//
// A refusal yields an UNKNOWN value rather than an error. The scanner declining to do work is not a
// failure of the configuration, and surfacing it as an expression error let try() swallow it and choose a
// fallback Terraform would never take, turning the scanner's own limit into a confident answer.
func boundedFunction(name string, f function.Function) function.Function {
	refuse := func(args []cty.Value) bool {
		return projectedResultSize(name, args) > tfMaxValueBytes
	}
	return function.New(&function.Spec{
		Params:   f.Params(),
		VarParam: f.VarParam(),
		Type: func(args []cty.Value) (cty.Type, error) {
			if refuse(args) {
				return cty.DynamicPseudoType, nil
			}
			return f.ReturnTypeForValues(args)
		},
		Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
			if refuse(args) {
				return cty.UnknownVal(retType), nil
			}
			return f.Call(args)
		},
	})
}

// projectedResultSize is a conservative upper bound on what a call will produce, computed from the
// arguments alone. Anything not named here cannot produce more than the sum of its inputs.
func projectedResultSize(name string, args []cty.Value) int {
	total := 0
	for _, a := range args {
		total += measuredSize(a)
	}
	switch name {
	case "join":
		// join is VARIADIC: the separator repeats between every pair of the COMBINED elements of every
		// list that follows. Projecting only the first list omitted that multiplication entirely.
		if len(args) >= 2 {
			sep := measuredSize(args[0])
			items, elements := 0, 0
			for _, list := range args[1:] {
				items += measuredSize(list)
				elements += elementCount(list)
			}
			if elements > 1 {
				return items + sep*(elements-1)
			}
			return items
		}
	case "split":
		// The result is the input plus per-element overhead, and the element count is the number of
		// separator occurrences. Counting them is cheap and avoids refusing ordinary splits on a long
		// string that contains no separator at all.
		if len(args) == 2 && args[0].IsKnown() && !args[0].IsNull() && args[1].IsKnown() && !args[1].IsNull() &&
			args[0].Type() == cty.String && args[1].Type() == cty.String {
			input := args[1].AsString()
			sep := args[0].AsString()
			var elements int
			if sep == "" {
				elements = len(input)
			} else {
				elements = strings.Count(input, sep) + 1
			}
			return len(input) + elements*16
		}
		return total * 24
	case "jsonencode":
		// Escaping and punctuation can expand the rendering several times over.
		return total*6 + 64
	}
	return total
}

// measuredSize is the byte size of v, saturating just past the budget so an oversized value costs no
// more to measure than an acceptable one.
func measuredSize(v cty.Value) int {
	n, ok := tfValueSize(v, tfMaxValueBytes)
	if !ok {
		return tfMaxValueBytes + 1
	}
	return n
}

func elementCount(v cty.Value) int {
	if !v.IsKnown() || v.IsNull() {
		return 0
	}
	t := v.Type()
	if !t.IsListType() && !t.IsSetType() && !t.IsTupleType() {
		return 0
	}
	return v.LengthInt()
}

// tfEvaluable reports whether an expression's cost can be bounded BEFORE it is evaluated. One that cannot
// stays unknown, which keeps it out of the rules and into the unresolved report.
//
// A syntactic reference count bounds a template, whose operands are written out one by one. It says
// nothing about a comprehension: a `for` repeats its body once per element at RUNTIME, so a single
// written interpolation can be emitted thousands of times and nested loops multiply that again. The cost
// of such a construct is not knowable from the source, so it is refused rather than evaluated.
func tfEvaluable(expr hcl.Expression, referenceCount int, ctx *hcl.EvalContext) bool {
	if referenceCount > tfMaxExprRefs {
		return false
	}
	return tfBoundedExpr(expr, 0, ctx)
}

// tfEval is the one place a target-controlled expression is evaluated. Admission runs first, so every
// surface the scanner reads, native attributes, .tf.json attributes, variable defaults, variable files and
// policy documents, is held to the same contract; a check added at one call site leaves the others open.
//
// A refused expression yields an UNKNOWN value and no diagnostic. An error is what Terraform raises for a
// broken configuration, and try(expr, fallback) is right to answer one with the fallback, which would
// print this scanner's own limit as a verdict about the target.
// References outside the supported context also stay unknown before evaluation: try() must not catch
// a scanner limitation as though Terraform itself could not read a valid resource or data source.
// Calls outside the supported function context are also refused before try can catch a missing-function
// diagnostic and turn a scanner limitation into a concrete fallback.
func tfEval(expr hcl.Expression, ctx *hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	references := expr.Variables()
	if !tfEvaluable(expr, len(references), ctx) {
		return cty.DynamicVal, nil
	}
	for _, reference := range references {
		switch reference.RootName() {
		case "var", "local":
			continue
		case "each":
			// Bound only while one for_each instance is evaluated, and then wholly known. Anywhere else
			// it stays unknown, so try() cannot take a fallback for it.
			if ctx != nil && ctx.Variables != nil {
				if _, bound := ctx.Variables["each"]; bound {
					continue
				}
			}
		}
		value, diags := reference.TraverseAbs(ctx)
		// The external context models policy-document strings, not full provider objects. Do not infer
		// object attributes from that partial projection through keys or jsonencode.
		if diags.HasErrors() || value.Type() != cty.String {
			return cty.DynamicVal, nil
		}
	}
	return expr.Value(ctx)
}

// tfBoundedExpr walks an expression of either syntax.
//
// A .tf.json attribute carries no AST of its own. hcl/json parses each string as a native template at
// Value() time, so the wrapper's type says nothing about what evaluating it will run, and admitting an
// expression because it is not hclsyntax.Expression admits every loop a JSON configuration can write.
// Containers are walked through the exported accessors, which expose an interpolated object key as well
// as its value, and each leaf is read back with a NIL context, which hcl/json defines as "return the
// string verbatim, do not interpolate", then parsed as the template it is about to become.
func tfBoundedExpr(expr hcl.Expression, depth int, ctx *hcl.EvalContext) bool {
	if depth > tfMaxAdmissionDepth {
		return false
	}
	if node, ok := expr.(hclsyntax.Expression); ok {
		return tfBoundedSyntax(node, ctx)
	}
	if items, diags := hcl.ExprList(expr); !diags.HasErrors() {
		for _, item := range items {
			if !tfBoundedExpr(item, depth+1, ctx) {
				return false
			}
		}
		return true
	}
	if pairs, diags := hcl.ExprMap(expr); !diags.HasErrors() {
		for _, pair := range pairs {
			if !tfBoundedExpr(pair.Key, depth+1, ctx) || !tfBoundedExpr(pair.Value, depth+1, ctx) {
				return false
			}
		}
		return true
	}
	raw, diags := expr.Value(nil)
	if diags.HasErrors() || !raw.IsKnown() || raw.IsNull() {
		return false
	}
	if raw.Type() != cty.String {
		// A number or a bool is a literal with nothing to run. Anything else is a shape this walk does
		// not understand, and an expression nobody inspected is not admitted.
		return raw.Type().IsPrimitiveType()
	}
	rng := expr.Range()
	tmpl, diags := hclsyntax.ParseTemplate([]byte(raw.AsString()), rng.Filename, rng.Start)
	if diags.HasErrors() {
		return false
	}
	return tfBoundedSyntax(tmpl, ctx)
}

// tfBoundedSyntax refuses runtime-sized constructs and functions outside the evaluation context.
// A nil context checks cost only, so lowering can distinguish an existing bound diagnostic from UNKNOWN.
func tfBoundedSyntax(node hclsyntax.Expression, ctx *hcl.EvalContext) bool {
	bounded := true
	diags := hclsyntax.VisitAll(node, func(n hclsyntax.Node) hcl.Diagnostics {
		switch n := n.(type) {
		case *hclsyntax.ForExpr, *hclsyntax.TemplateJoinExpr:
			bounded = false
		case *hclsyntax.FunctionCallExpr:
			if ctx != nil {
				if _, supported := ctx.Functions[n.Name]; !supported {
					bounded = false
				}
			}
		}
		return nil
	})
	return bounded && !diags.HasErrors()
}

// tfValueWithinBudget reports whether v fits in budget bytes, walking only until the budget is exceeded so
// a large value costs no more to reject than a small one does to accept.
func tfValueWithinBudget(v cty.Value, budget int) bool {
	_, ok := tfValueSize(v, budget)
	return ok
}

func tfValueSize(v cty.Value, budget int) (int, bool) {
	if !v.IsKnown() || v.IsNull() {
		return 0, true
	}
	t := v.Type()
	switch {
	case t == cty.String:
		n := len(v.AsString())
		return n, n <= budget
	case t == cty.Bool, t == cty.Number:
		return 8, budget >= 8
	case t.IsListType(), t.IsSetType(), t.IsTupleType(), t.IsObjectType(), t.IsMapType():
		total := 0
		for it := v.ElementIterator(); it.Next(); {
			kv, ev := it.Element()
			if kv.Type() == cty.String && kv.IsKnown() && !kv.IsNull() {
				total += len(kv.AsString())
			}
			n, ok := tfValueSize(ev, budget-total)
			total += n + 16
			if !ok || total > budget {
				return total, false
			}
		}
		return total, total <= budget
	}
	return 0, true
}

// Terraform length counts grapheme clusters in strings and elements in collections.
var terraformLengthFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "value", Type: cty.DynamicPseudoType, AllowDynamicType: true, AllowUnknown: true}},
	Type:   function.StaticReturnType(cty.Number),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		if args[0].Type() == cty.String {
			return stdlib.StrlenFunc.Call(args)
		}
		if args[0].Type().IsObjectType() {
			return args[0].Length(), nil
		}
		return stdlib.LengthFunc.Call(args)
	},
})

// strContainsFunc is Terraform's strcontains: a substring test on two strings. The collection-membership
// function it was bound to errors on strings, and a try() around it then took a fallback Terraform never
// takes.
var strContainsFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "str", Type: cty.String},
		{Name: "substr", Type: cty.String},
	},
	Type: function.StaticReturnType(cty.Bool),
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		return cty.BoolVal(strings.Contains(args[0].AsString(), args[1].AsString())), nil
	},
})

// toListFunc is Terraform's tolist: a genuine conversion to a list, including of an empty collection. The
// coalesce-list function it was bound to rejects an empty input, which again diverted try() to a fallback.
var toListFunc = function.New(&function.Spec{
	Params: []function.Parameter{{Name: "v", Type: cty.DynamicPseudoType, AllowDynamicType: true, AllowNull: true}},
	Type: func(args []cty.Value) (cty.Type, error) {
		// A null or unknown input has no length to inspect; Terraform's own conversion preserves null,
		// so asking for one here turned a true expression into a function error and sent try() to a
		// fallback.
		if args[0].IsNull() {
			return cty.List(cty.String), nil
		}
		// An unknown input establishes no element type. Inventing one lets a comparison against a list of
		// another type become definitely false, which is a certainty the input does not support.
		if !args[0].IsKnown() {
			if t := args[0].Type(); t.IsListType() || t.IsSetType() {
				return cty.List(t.ElementType()), nil
			}
			return cty.List(cty.DynamicPseudoType), nil
		}
		if t := args[0].Type(); (t.IsTupleType() && t.Length() == 0) || ((t.IsSetType() || t.IsListType()) && args[0].LengthInt() == 0) {
			return cty.List(cty.String), nil
		}
		converted, err := convert.Convert(args[0], cty.List(cty.DynamicPseudoType))
		if err != nil {
			return cty.NilType, err
		}
		return converted.Type(), nil
	},
	Impl: func(args []cty.Value, retType cty.Type) (cty.Value, error) {
		if args[0].IsNull() {
			return cty.NullVal(retType), nil
		}
		if !args[0].IsKnown() {
			return cty.UnknownVal(retType), nil
		}
		if retType.IsListType() && args[0].LengthInt() == 0 {
			return cty.ListValEmpty(retType.ElementType()), nil
		}
		return convert.Convert(args[0], retType)
	},
})

// tfSource is one parsed Terraform configuration file.
type tfSource struct {
	rel  string
	data []byte
	file *hcl.File
	// json is true for a .tf.json file, which is rendered to HCL rather than rewritten in place.
	json bool
}

// tfModule is one directory. A Terraform module is a directory, so that is the unit of variable scope.
type tfModule struct {
	dir     string
	sources []*tfSource
	// defaults are the module's own `variable "x" { default = ... }` values.
	defaults map[string]cty.Value
	// fileVars are the automatically loaded variable files, with precedence already applied.
	fileVars map[string]cty.Value
	// scenarios are manually selected variable files (`-var-file`), each evaluated as its own overlay.
	scenarios []tfScenario
	// droppedScenarios counts variable files the LOAD bound refused to retain. They are work that was not
	// done just as surely as the ones the evaluation budget skips, so they reach the same coverage gap.
	droppedScenarios int
	// contributions are the inputs each parent call site binds, keyed by that site's identity. Keying by
	// site is what separates one call whose value is refined across resolution rounds from two different
	// calls that genuinely disagree: only the second is a conflict.
	contributions map[string]map[string]cty.Value
	// declaredVars names every `variable` block, whether or not a value was found for it. A declared
	// variable with no value is UNKNOWN rather than absent, so an expression that reads it propagates
	// uncertainty instead of behaving as though the variable did not exist.
	declaredVars map[string]bool
	// varTypes holds each declared variable's type constraint; resolved values are converted to it.
	varTypes   map[string]cty.Type
	vars       map[string]cty.Value
	locals     map[string]cty.Value
	localAttrs []*hclsyntax.Attribute
	calls      []*hclsyntax.Block
	ctx        *hcl.EvalContext
	// pinnedSite, when set, restricts the module's inputs to that one call site's contribution. Each call
	// site is a configuration an operator applies, so a module whose callers disagree is also evaluated
	// once per caller and the findings are unioned (see scanCallSites).
	pinnedSite string
	// insidePins, when set during a call-site pass, restricts a descendant of the pinned module to the
	// contributions of callers inside the pinned subtree, so it is evaluated as part of that caller's
	// configuration rather than merged with callers that reach it another way.
	insidePins map[string]bool
}

// tfScenario is one manually selected variable file.
type tfScenario struct {
	name string
	vars map[string]cty.Value
}

// parseTFSource parses one .tf or .tf.json file. A file that does not parse returns nil, and the caller
// falls back to scanning its raw text, so a syntax error never hides the rules.
func parseTFSource(rel string, data []byte) *tfSource {
	p := hclparse.NewParser()
	isJSON := strings.HasSuffix(strings.ToLower(rel), ".tf.json")
	var f *hcl.File
	var diags hcl.Diagnostics
	if isJSON {
		f, diags = p.ParseJSON(data, rel)
	} else {
		f, diags = p.ParseHCL(data, rel)
	}
	if diags.HasErrors() || f == nil || f.Body == nil {
		return nil
	}
	return &tfSource{rel: rel, data: data, file: f, json: isJSON}
}

// isTFVarsFileName recognises a Terraform variable-values file in either syntax.
func isTFVarsFileName(name string) bool {
	l := strings.ToLower(name)
	return strings.HasSuffix(l, ".tfvars") || strings.HasSuffix(l, ".tfvars.json")
}

// tfVarFileRank orders the automatically loaded variable files the way Terraform does: terraform.tfvars
// first, then terraform.tfvars.json, then every *.auto.tfvars / *.auto.tfvars.json in lexical order. A
// later file overrides an earlier one. A file that Terraform loads only when it is named on the command
// line returns false and is evaluated as a separate scenario instead.
func tfVarFileRank(name string) (int, bool) {
	l := strings.ToLower(name)
	switch l {
	case "terraform.tfvars":
		return 0, true
	case "terraform.tfvars.json":
		return 1, true
	}
	if strings.HasSuffix(l, ".auto.tfvars") || strings.HasSuffix(l, ".auto.tfvars.json") {
		return 2, true
	}
	return 0, false
}

// tfFunctions is the pure, fixed function table expressions are evaluated against. Every entry is a value
// transformation: none reads a file, a provider, the network, or the Terraform state, so evaluating an
// expression can never have an effect outside the scan.
//
// No entry expands its output beyond the size of its inputs. format, formatlist and indent are deliberately
// absent: their width and count parameters let a one-line configuration ask for an arbitrarily large string,
// and that allocation happens inside the scanner before any limit on the rendered result could reject it.
// An expression that calls one of them does not evaluate, so the attribute keeps its source text.
func tfFunctions() map[string]function.Function {
	bounded := map[string]function.Function{}
	for name, f := range rawTFFunctions() {
		bounded[name] = boundedFunction(name, f)
	}
	return bounded
}

func rawTFFunctions() map[string]function.Function {
	return map[string]function.Function{
		"abs":          stdlib.AbsoluteFunc,
		"ceil":         stdlib.CeilFunc,
		"chomp":        stdlib.ChompFunc,
		"coalesce":     stdlib.CoalesceFunc,
		"coalescelist": stdlib.CoalesceListFunc,
		"compact":      stdlib.CompactFunc,
		"concat":       stdlib.ConcatFunc,
		"contains":     stdlib.ContainsFunc,
		"distinct":     stdlib.DistinctFunc,
		"element":      stdlib.ElementFunc,
		"flatten":      stdlib.FlattenFunc,
		"floor":        stdlib.FloorFunc,
		"join":         stdlib.JoinFunc,
		"jsondecode":   stdlib.JSONDecodeFunc,
		"jsonencode":   stdlib.JSONEncodeFunc,
		"keys":         stdlib.KeysFunc,
		"length":       terraformLengthFunc,
		"lookup":       stdlib.LookupFunc,
		"lower":        stdlib.LowerFunc,
		"max":          stdlib.MaxFunc,
		"merge":        stdlib.MergeFunc,
		"min":          stdlib.MinFunc,
		"reverse":      stdlib.ReverseListFunc,
		"setunion":     stdlib.SetUnionFunc,
		"slice":        stdlib.SliceFunc,
		"sort":         stdlib.SortFunc,
		"split":        stdlib.SplitFunc,
		"strcontains":  strContainsFunc,
		"title":        stdlib.TitleFunc,
		"tolist":       toListFunc,
		"tomap":        toMapFunc,
		"toset":        toSetFunc,
		"trimspace":    stdlib.TrimSpaceFunc,
		"try":          tryfunc.TryFunc,
		"upper":        stdlib.UpperFunc,
		"values":       stdlib.ValuesFunc,
		"zipmap":       stdlib.ZipmapFunc,
	}
}

func tfEvalContextFor(vars, locals map[string]cty.Value) *hcl.EvalContext {
	return &hcl.EvalContext{
		Variables: map[string]cty.Value{
			"var":   tfObject(vars),
			"local": tfObject(locals),
		},
		Functions: tfFunctions(),
	}
}

// withPolicyData binds the module's aws_iam_policy_document data sources, so a resource that references one
// is assessed against the document it will carry. No other data source is bound: every other data.* read
// stays unknown.
func (m *tfModule) withPolicyData(ctx *hcl.EvalContext) *hcl.EvalContext {
	data, _ := tfPolicyDocData(m, ctx)
	if data == cty.NilVal {
		return ctx
	}
	// EXTEND the context that was supplied. Rebuilding it from the resolved maps discarded the
	// unknown-aware bindings, so a declared variable with no value looked absent again the moment a
	// module happened to contain a policy document.
	out := &hcl.EvalContext{Variables: make(map[string]cty.Value, len(ctx.Variables)+1), Functions: ctx.Functions}
	for k, v := range ctx.Variables {
		out.Variables[k] = v
	}
	out.Variables["data"] = data
	return out
}

func tfObject(m map[string]cty.Value) cty.Value {
	if len(m) == 0 {
		return cty.EmptyObjectVal
	}
	clean := make(map[string]cty.Value, len(m))
	for k, v := range m {
		if v == cty.NilVal {
			continue
		}
		clean[k] = v
	}
	if len(clean) == 0 {
		return cty.EmptyObjectVal
	}
	return cty.ObjectVal(clean)
}

// collectDeclarations reads the module's `variable` defaults and remembers its `locals` and `module`
// blocks for the resolution rounds.
func (m *tfModule) collectDeclarations(ctx context.Context) error {
	m.defaults = map[string]cty.Value{}
	m.declaredVars = map[string]bool{}
	m.varTypes = map[string]cty.Type{}
	empty := tfEvalContextFor(nil, nil)
	for _, src := range m.sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		body, ok := src.file.Body.(*hclsyntax.Body)
		if !ok {
			// A .tf.json module: read its variable defaults and locals through the generic body API.
			if err := m.collectJSONDeclarations(ctx, src); err != nil {
				return err
			}
			continue
		}
		for _, blk := range body.Blocks {
			if err := ctx.Err(); err != nil {
				return err
			}
			switch {
			case blk.Type == "variable" && len(blk.Labels) == 1:
				m.declaredVars[blk.Labels[0]] = true
				if ty, ok := tfDeclaredType(blk); ok {
					m.varTypes[blk.Labels[0]] = ty
				}
				if attr, ok := blk.Body.Attributes["default"]; ok {
					v, d := tfEval(attr.Expr, empty)
					tfBindOrUnknown(m.defaults, blk.Labels[0], v, d)
				}
			case blk.Type == "locals":
				for _, attr := range blk.Body.Attributes {
					m.localAttrs = append(m.localAttrs, attr)
				}
			case blk.Type == "module" && len(blk.Labels) == 1:
				m.calls = append(m.calls, blk)
			}
		}
	}
	sort.Slice(m.localAttrs, func(i, j int) bool {
		return m.localAttrs[i].SrcRange.Start.Byte < m.localAttrs[j].SrcRange.Start.Byte
	})
	return ctx.Err()
}

// collectJSONDeclarations reads `variable` defaults from a .tf.json module file.
func (m *tfModule) collectJSONDeclarations(ctx context.Context, src *tfSource) error {
	content, _, _ := src.file.Body.PartialContent(tfRootSchema)
	empty := tfEvalContextFor(nil, nil)
	for _, blk := range content.Blocks {
		if err := ctx.Err(); err != nil {
			return err
		}
		if blk.Type != "variable" || len(blk.Labels) != 1 {
			continue
		}
		if m.declaredVars == nil {
			m.declaredVars = map[string]bool{}
		}
		m.declaredVars[blk.Labels[0]] = true
		attrs, _ := blk.Body.JustAttributes()
		if attr, ok := attrs["default"]; ok {
			v, d := tfEval(attr.Expr, empty)
			tfBindOrUnknown(m.defaults, blk.Labels[0], v, d)
		}
	}
	return ctx.Err()
}

// tfRootSchema is the subset of Terraform's top-level block grammar this scanner reads. It exists for the
// JSON syntax, where blocks are otherwise indistinguishable from object attributes.
var tfRootSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "resource", LabelNames: []string{"type", "name"}},
		{Type: "data", LabelNames: []string{"type", "name"}},
		{Type: "module", LabelNames: []string{"name"}},
		{Type: "variable", LabelNames: []string{"name"}},
		{Type: "output", LabelNames: []string{"name"}},
		{Type: "provider", LabelNames: []string{"name"}},
		{Type: "locals"},
		{Type: "terraform"},
	},
}

// tfBindOrUnknown records name at the precedence level being read, even when its value is not usable.
//
// A refused or oversized assignment is still an assignment. Dropping the name lets a LOWER-precedence
// value take its place, the module's own default or, for a module call, the child's default, and the
// attribute reading it then resolves to a value the operator overrode. That converts "this scanner did
// not resolve the override" into a confident verdict, in whichever direction the default happens to
// point: the refused override that is really false silently passes, and the one that is really true
// reports a finding the configuration does not have.
//
// An expression that FAILED rather than being refused is left out. That is a configuration Terraform
// itself rejects, and it has no value at any precedence.
func tfBindOrUnknown(into map[string]cty.Value, name string, v cty.Value, d hcl.Diagnostics) {
	if d.HasErrors() {
		return
	}
	if !v.IsWhollyKnown() || !tfValueWithinBudget(v, tfMaxValueBytes) {
		v = cty.DynamicVal
	}
	into[name] = v
}

// resolveVars applies Terraform's precedence: a parent module call's input beats an automatically loaded
// variable file, which beats the module's own default.
func (m *tfModule) resolveVars(ctx context.Context, extra map[string]cty.Value) (map[string]cty.Value, error) {
	out := make(map[string]cty.Value, len(m.defaults)+len(m.fileVars)+len(extra))
	for k, v := range m.defaults {
		out[k] = v
	}
	// Terraform loads automatic variable files for the root module only. A pass pinned to one caller
	// evaluates the module as that caller's child, so its own terraform.tfvars does not apply there.
	if (m.pinnedSite == "" && m.insidePins == nil) || m.pinnedSite == tfRootSite {
		for k, v := range m.fileVars {
			out[k] = v
		}
	}
	for k, v := range extra {
		out[k] = v
	}
	inputs, conflict, err := m.effectiveInputs(ctx, out)
	if err != nil {
		return nil, err
	}
	for k, v := range inputs {
		out[k] = v
	}
	// A variable that DIFFERENT call sites bind differently has no single effective value.
	for k := range conflict {
		delete(out, k)
	}
	return out, ctx.Err()
}

// effectiveInputs compares each site's effective bindings, including defaults and variable files for
// omitted inputs. A missing required input is unknown rather than another site's explicit value.
func (m *tfModule) effectiveInputs(ctx context.Context, fallback map[string]cty.Value) (map[string]cty.Value, map[string]bool, error) {
	out := map[string]cty.Value{}
	conflict := map[string]bool{}
	present := map[string]int{}
	record := func(k string, v cty.Value) {
		if conflict[k] {
			return
		}
		if prev, seen := out[k]; seen && !prev.RawEquals(v) {
			conflict[k] = true
			return
		}
		out[k] = v
	}
	contributions := m.contributions
	switch {
	case m.pinnedSite == tfRootSite:
		contributions = nil // the root applied directly: its defaults and variable files only
	case m.pinnedSite != "":
		if pinned, ok := m.contributions[m.pinnedSite]; ok {
			contributions = map[string]map[string]cty.Value{m.pinnedSite: pinned}
		}
	case m.insidePins != nil:
		contributions = map[string]map[string]cty.Value{}
		for site, inputs := range m.contributions {
			if m.insidePins[site] {
				contributions[site] = inputs
			}
		}
	}
	for _, inputs := range contributions {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		for k, v := range inputs {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			if m.declaredVars[k] {
				present[k]++
			}
			record(k, v)
		}
	}
	if len(contributions) > 0 {
		for k := range m.declaredVars {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			if present[k] == len(contributions) || conflict[k] {
				continue
			}
			v, ok := fallback[k]
			if !ok {
				v = cty.DynamicVal
			}
			record(k, v)
		}
	}
	return out, conflict, nil
}

// tfResolveLocals evaluates local values by repeated substitution. A local that still fails to evaluate
// after tfMaxEvalRounds (a cycle, or a reference outside the supported contract) stays absent, so every
// expression that reads it keeps its source text.
func tfResolveLocals(ctx context.Context, attrs []*hclsyntax.Attribute, vars map[string]cty.Value) (map[string]cty.Value, error) {
	locals := map[string]cty.Value{}
	for round := 0; round < tfMaxEvalRounds; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		progress := false
		// A local that is declared but not resolved YET is unknown, not missing. Presenting it as missing
		// let try() take a fallback on the first round and froze that answer, because the local was then
		// recorded as resolved and never revisited.
		view := make(map[string]cty.Value, len(attrs))
		for _, attr := range attrs {
			view[attr.Name] = cty.DynamicVal
		}
		for k, v := range locals {
			view[k] = v
		}
		evalCtx := tfEvalContextFor(vars, view)
		for _, attr := range attrs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if _, done := locals[attr.Name]; done {
				continue
			}
			v, d := tfEval(attr.Expr, evalCtx)
			if d.HasErrors() || !v.IsWhollyKnown() || !tfValueWithinBudget(v, tfMaxValueBytes) {
				continue
			}
			locals[attr.Name] = v
			progress = true
		}
		if !progress {
			break
		}
	}
	return locals, nil
}

// evaluate resolves the module's variables and locals, optionally with one manually selected variable file
// layered on top, and stores the context its expressions are evaluated in.
func (m *tfModule) evaluate(ctx context.Context, extra map[string]cty.Value) error {
	var err error
	m.vars, err = m.resolveVars(ctx, extra)
	if err != nil {
		return err
	}
	tfConvertDeclared(m.vars, m.varTypes)
	// Locals are resolved against the SAME unknown-aware variable view the final attributes use. Handing
	// local resolution the raw map let a declared variable with no value look absent, so try() resolved
	// to its fallback and that answer was then stored; a later unknown-aware context cannot undo it.
	m.locals, err = tfResolveLocals(ctx, m.localAttrs, m.unknownAwareVars())
	if err != nil {
		return err
	}
	varView, localView := m.unknownAwareView()
	m.ctx = m.withPolicyData(tfEvalContextFor(varView, localView))
	return ctx.Err()
}

// unknownAwareVars presents every declared variable, with the ones that did not resolve marked unknown.
func (m *tfModule) unknownAwareVars() map[string]cty.Value {
	vars := make(map[string]cty.Value, len(m.declaredVars)+len(m.vars))
	for name := range m.declaredVars {
		vars[name] = cty.DynamicVal
	}
	for k, v := range m.vars {
		vars[k] = v
	}
	return vars
}

// unknownAwareView presents every declared variable and local, with the ones that did not resolve marked
// unknown. An expression reading one then yields an unknown value rather than an error, so uncertainty
// propagates through try() and the conditional instead of being mistaken for an absent name.
func (m *tfModule) unknownAwareView() (vars, locals map[string]cty.Value) {
	vars = m.unknownAwareVars()
	locals = make(map[string]cty.Value, len(m.localAttrs)+len(m.locals))
	for _, attr := range m.localAttrs {
		locals[attr.Name] = cty.DynamicVal
	}
	for k, v := range m.locals {
		locals[k] = v
	}
	return vars, locals
}

// moduleCallInputs evaluates one `module` block's input attributes in the PARENT's context and returns the
// child directory it targets. A module whose source is not a local directory binds nothing.
func (m *tfModule) moduleCallInputs(ctx context.Context, blk *hclsyntax.Block, initialize bool) (childDir string, inputs map[string]cty.Value, ok bool, err error) {
	srcAttr, has := blk.Body.Attributes["source"]
	if !has {
		return "", nil, false, nil
	}
	sv, d := tfEval(srcAttr.Expr, m.ctx)
	if d.HasErrors() || !sv.IsWhollyKnown() || sv.Type() != cty.String {
		return "", nil, false, nil
	}
	rel := sv.AsString()
	if !strings.HasPrefix(rel, "./") && !strings.HasPrefix(rel, "../") {
		return "", nil, false, nil // a registry or VCS module: not a directory in this workspace
	}
	// path.Clean yields "." for the repository root, which is also the key the root module is stored
	// under (path.Dir of a top-level file). Mapping it to anything else left every call into the root
	// module unbound, so a module repository's examples never reached the module they instantiate.
	child := path.Clean(path.Join(m.dir, rel))
	inputs = map[string]cty.Value{}
	for name, attr := range blk.Body.Attributes {
		if err := ctx.Err(); err != nil {
			return "", nil, false, err
		}
		switch name {
		case "source", "version", "providers", "count", "for_each", "depends_on":
			continue
		}
		if initialize {
			inputs[name] = cty.DynamicVal
			continue
		}
		v, d := tfEval(attr.Expr, m.ctx)
		tfBindOrUnknown(inputs, name, v, d)
	}
	return child, inputs, true, nil
}

// bindInputsFrom records one call site's inputs on the child module, REPLACING whatever that same site
// contributed in an earlier resolution round. A value refined as the parent's own variables settle is the
// same binding becoming accurate, not a second opinion; only a different site disagreeing is a conflict.
func (m *tfModule) bindInputsFrom(site string, inputs map[string]cty.Value) {
	if m.contributions == nil {
		m.contributions = map[string]map[string]cty.Value{}
	}
	m.contributions[site] = inputs
}

// tfRenderValue writes a known cty value as the HCL literal the rules will read. It refuses anything that
// would disturb the normalized source the rules scan line by line: a value containing a brace or a newline
// keeps its source text instead.
func tfRenderValue(v cty.Value) (string, bool) { return tfRenderValueWithin(v, tfMaxInlineLen) }

func tfRenderValueWithin(v cty.Value, limit int) (string, bool) {
	var b strings.Builder
	if !tfWriteValue(&b, v, 0) {
		return "", false
	}
	s := b.String()
	if len(s) > limit {
		return "", false
	}
	return s, true
}

func tfWriteValue(b *strings.Builder, v cty.Value, depth int) bool {
	if depth > tfMaxValueDepth || !v.IsKnown() {
		return false
	}
	if v.IsNull() {
		b.WriteString("null")
		return true
	}
	t := v.Type()
	switch {
	case t == cty.String:
		s := v.AsString()
		if strings.ContainsAny(s, "{}\n\r") {
			return false
		}
		fmt.Fprintf(b, "%q", s)
		return true
	case t == cty.Bool:
		if v.True() {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
		return true
	case t == cty.Number:
		b.WriteString(v.AsBigFloat().Text('f', -1))
		return true
	case t.IsListType(), t.IsSetType(), t.IsTupleType():
		b.WriteByte('[')
		first := true
		for it := v.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			if !first {
				b.WriteString(", ")
			}
			first = false
			if !tfWriteValue(b, ev, depth+1) {
				return false
			}
		}
		b.WriteByte(']')
		return true
	case t.IsObjectType(), t.IsMapType():
		b.WriteString("{ ")
		first := true
		for it := v.ElementIterator(); it.Next(); {
			kv, ev := it.Element()
			if !first {
				b.WriteString(", ")
			}
			first = false
			k := kv.AsString()
			if tfIsIdentifier(k) {
				b.WriteString(k)
			} else {
				fmt.Fprintf(b, "%q", k)
			}
			b.WriteString(" = ")
			if !tfWriteValue(b, ev, depth+1) {
				return false
			}
		}
		b.WriteString(" }")
		return true
	}
	return false
}

func tfIsIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// lowerTFSource rewrites one parsed file so every attribute whose value is known carries that value. It
// returns the normalized source with the original line numbering, and the attributes it could not resolve.
func lowerTFSource(src *tfSource, ctx *hcl.EvalContext) (string, []string) {
	return lowerTFSourceInstance(src, ctx, nil, nil)
}

// lowerTFSourceInstance is lowerTFSource with one top-level block, target, evaluated in instCtx.
func lowerTFSourceInstance(src *tfSource, ctx *hcl.EvalContext, target *hclsyntax.Block, instCtx *hcl.EvalContext) (string, []string) {
	if src.json {
		return renderTFJSON(src, ctx)
	}
	body, ok := src.file.Body.(*hclsyntax.Body)
	if !ok {
		return string(src.data), nil
	}
	type repl struct {
		start, end int
		text       string
		newlines   int
	}
	var reps []repl
	var unresolved []string
	// Only an attribute of a resource, data or module block carries a configuration VALUE. A variable's
	// `type = list(string)`, a validation's condition and a lifecycle's ignore_changes are grammar, not
	// values, so leaving them unevaluated is not a gap and reporting them would bury the ones that are.
	//
	// When target is set, that one top-level block is evaluated in instCtx instead, the context of one of
	// its for_each instances (tfForEachInstances).
	var walk func(b *hclsyntax.Body, carriesValues bool, ctx *hcl.EvalContext)
	walk = func(b *hclsyntax.Body, carriesValues bool, ctx *hcl.EvalContext) {
		for _, attr := range b.Attributes {
			// A list of rule objects keeps its layout, so a finding points at the line of the field. Only the
			// values inside it are replaced.
			ruleList := carriesValues && tfRuleListNames[attr.Name]
			if objects := tfRuleObjects(attr); ruleList && objects != nil {
				for _, item := range objects {
					rng, references := item.Range(), len(item.Variables())
					if references == 0 && rng.Start.Line != rng.End.Line || !tfEvaluable(item, references, nil) {
						continue // a literal list over several lines keeps the line of each entry
					}
					v, diags := tfEval(item, ctx)
					if diags.HasErrors() || !v.IsWhollyKnown() {
						continue
					}
					text, ok := tfRenderValueWithin(v, tfMaxRuleListLen)
					if !ok {
						if references > 0 { // a literal is read as it is written
							unresolved = append(unresolved, fmt.Sprintf("%s:%d: %s", src.rel, attr.Expr.Range().Start.Line, attr.Name))
						}
						continue
					}
					reps = append(reps, repl{rng.Start.Byte, rng.End.Byte, text, rng.End.Line - rng.Start.Line})
				}
			}
			rng := attr.Expr.Range()
			if rng.Start.Byte < 0 || rng.End.Byte > len(src.data) || rng.End.Byte < rng.Start.Byte {
				continue
			}
			source := string(src.data[rng.Start.Byte:rng.End.Byte])
			references := attr.Expr.Variables()
			// The nil context selects the bound-specific diagnostic. tfEval checks
			// admission again with the real context before evaluating the expression.
			if !tfEvaluable(attr.Expr, len(references), nil) {
				unresolved = append(unresolved, fmt.Sprintf("%s:%d: %s (reference bound)", src.rel, rng.Start.Line, attr.Name))
				continue
			}
			v, diags := tfEval(attr.Expr, ctx)
			if diags.HasErrors() || !v.IsWhollyKnown() {
				if carriesValues {
					unresolved = append(unresolved, fmt.Sprintf("%s:%d: %s", src.rel, rng.Start.Line, attr.Name))
				}
				continue
			}
			if ruleList && tfRuleObjects(attr) != nil {
				continue // replaced value by value above
			}
			limit := tfMaxInlineLen
			if _, inPlace := attr.Expr.(*hclsyntax.TupleConsExpr); ruleList && !inPlace {
				limit = tfMaxRuleListLen // a list written in place keeps its lines when it is long
			}
			text, ok := tfRenderValueWithin(v, limit)
			if !ok && ruleList && len(references) > 0 {
				unresolved = append(unresolved, fmt.Sprintf("%s:%d: %s", src.rel, rng.Start.Line, attr.Name))
			}
			if !ok || text == source {
				continue
			}
			reps = append(reps, repl{rng.Start.Byte, rng.End.Byte, text, rng.End.Line - rng.Start.Line})
		}
		for _, blk := range b.Blocks {
			if blk.Body == nil {
				continue
			}
			nested := carriesValues
			switch blk.Type {
			case "resource", "data", "module":
				nested = true
			case "variable", "output", "terraform", "provider", "locals", "lifecycle", "validation", "moved", "import", "check":
				nested = false
			}
			blkCtx := ctx
			if target != nil && b == body {
				if blk != target {
					continue // an instance pass reads its own block only; the rest of the file is masked
				}
				blkCtx = instCtx
			}
			walk(blk.Body, nested, blkCtx)
		}
	}
	walk(body, false, ctx)
	if len(reps) == 0 {
		return string(src.data), unresolved
	}
	sort.Slice(reps, func(i, j int) bool { return reps[i].start < reps[j].start })
	out := make([]byte, 0, len(src.data))
	end := 0
	for _, r := range reps {
		// The replacement carries the newlines the original expression spanned, so every later line keeps
		// its number and a finding still points at the line the operator wrote.
		out = append(append(out, src.data[end:r.start]...), r.text...)
		out = append(out, strings.Repeat("\n", r.newlines)...)
		end = r.end
	}
	return string(append(out, src.data[end:]...)), unresolved
}

// renderTFJSON writes a .tf.json file as equivalent HCL, placing each construct on the line its JSON
// counterpart starts on so findings keep their location. An attribute whose value cannot be evaluated
// within the bounded contract is omitted and reported as unresolved, never guessed.
func renderTFJSON(src *tfSource, ctx *hcl.EvalContext) (string, []string) {
	total := strings.Count(string(src.data), "\n") + 2
	r := &tfLineWriter{lines: make([]string, total+1)}
	var unresolved []string
	content, _, _ := src.file.Body.PartialContent(tfRootSchema)
	for _, blk := range content.Blocks {
		if blk.Type != "resource" && blk.Type != "module" && blk.Type != "data" {
			continue
		}
		head := blk.Type
		for _, l := range blk.Labels {
			head += fmt.Sprintf(" %q", l)
		}
		at := r.put(blk.DefRange.Start.Line, head+" {")
		attrs, _ := blk.Body.JustAttributes()
		names := make([]string, 0, len(attrs))
		for n := range attrs {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			return attrs[names[i]].Range.Start.Byte < attrs[names[j]].Range.Start.Byte
		})
		last := at
		for _, n := range names {
			attr := attrs[n]
			line := attr.Range.Start.Line
			if line <= at {
				line = at + 1
			}
			v, diags := tfEval(attr.Expr, ctx)
			rendered := false
			if !diags.HasErrors() && v.IsWhollyKnown() {
				used, ok := r.emitValue(n, v, line)
				rendered = ok
				if ok && used > last {
					last = used
				}
			}
			if rendered {
				continue
			}
			unresolved = append(unresolved, fmt.Sprintf("%s:%d: %s", src.rel, attr.Range.Start.Line, n))
			if used := r.put(line, n+" = "+tfUnresolvedAttr); used > last {
				last = used
			}
		}
		r.put(last+1, "}")
	}
	return r.String(), unresolved
}

// tfLineWriter places generated HCL on specific lines, moving a construct forward only when the line it
// asked for is already taken.
type tfLineWriter struct {
	lines []string
}

func (w *tfLineWriter) put(line int, text string) int {
	if line < 1 {
		line = 1
	}
	for line >= len(w.lines) {
		w.lines = append(w.lines, "")
	}
	for w.lines[line] != "" {
		line++
		for line >= len(w.lines) {
			w.lines = append(w.lines, "")
		}
	}
	w.lines[line] = text
	return line
}

// emitValue writes one attribute. An object becomes a nested block and a list of objects becomes repeated
// blocks, so a JSON `"ingress": {"cidr_blocks": [...]}` reads to the rules exactly as the HCL form does.
func (w *tfLineWriter) emitValue(name string, v cty.Value, line int) (int, bool) {
	t := v.Type()
	switch {
	case !v.IsNull() && (t.IsObjectType() || t.IsMapType()):
		at := w.put(line, name+" {")
		last := at
		for it := v.ElementIterator(); it.Next(); {
			kv, ev := it.Element()
			if used, ok := w.emitValue(kv.AsString(), ev, last+1); ok && used > last {
				last = used
			}
		}
		return w.put(last+1, "}"), true
	case !v.IsNull() && (t.IsTupleType() || t.IsListType() || t.IsSetType()) && tfAllObjects(v):
		last := line
		for it := v.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			if used, ok := w.emitValue(name, ev, last); ok {
				last = used
			}
		}
		return last, true
	}
	text, ok := tfRenderValue(v)
	if !ok {
		return line - 1, false
	}
	return w.put(line, name+" = "+text), true
}

func tfAllObjects(v cty.Value) bool {
	n := 0
	for it := v.ElementIterator(); it.Next(); {
		_, ev := it.Element()
		if ev.IsNull() {
			return false
		}
		et := ev.Type()
		if !et.IsObjectType() && !et.IsMapType() {
			return false
		}
		n++
	}
	return n > 0
}

func (w *tfLineWriter) String() string {
	if len(w.lines) == 0 {
		return ""
	}
	return strings.Join(w.lines[1:], "\n")
}

// tfInputFile is one Terraform file read during the walk, kept for the second pass.
type tfInputFile struct {
	rel  string
	data []byte
}

// tfWorkspace is every Terraform module in the scanned tree, resolved together so a child module sees the
// inputs its parent binds.
type tfWorkspace struct {
	modules map[string]*tfModule
	// raw holds the files that did not parse; they are scanned as plain text, exactly as before.
	raw []tfInputFile
	// partial names the directories with a Terraform file that was not read, and truncated says that the walk
	// stopped early, so any directory can lack a file.
	partial   map[string]bool
	truncated bool
	// skippedCallSites counts call-site passes the call-site work budget refused. Each is a
	// configuration that was not evaluated, so the scanner reports it as a coverage gap.
	skippedCallSites []string
	// instancePasses counts for_each instance scans against tfMaxInstancePasses; skippedInstances names
	// the blocks ("file:line") whose instances were not all evaluated.
	instancePasses   int
	skippedInstances map[string]bool
}

// tfRootSite pins the repository root to the configuration in which it is applied directly, with no
// caller. A module repository's root is both: its examples call it, and it is published and applied
// with its own defaults, so binding the examples must not retire the defaults' findings.
const tfRootSite = "<root>"

// tfSameInputs reports whether two call sites bind the same inputs to the same values.
func tfSameInputs(a, b map[string]cty.Value) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || !av.RawEquals(bv) {
			return false
		}
	}
	return true
}

// tfCallSite is one module call whose inputs differ from another caller's.
type tfCallSite struct {
	dir  string // the called module's directory
	site string // the contribution key, "<parent dir>#<call index>"
}

// conflictingCallSites lists, in a stable order, every call site of a module whose callers disagree on at
// least one input. A module with one caller, or whose callers agree, is fully described by the merged
// pass and needs no per-site pass. A call whose own count or for_each is known to create no instance
// configures nothing and is left out. A repository root that has callers is also listed once as
// tfRootSite, the configuration in which it is applied directly.
func (ws *tfWorkspace) conflictingCallSites(ctx context.Context) ([]tfCallSite, error) {
	var out []tfCallSite
	if root, ok := ws.modules["."]; ok && len(root.contributions) > 0 {
		out = append(out, tfCallSite{dir: ".", site: tfRootSite})
	}
	for _, dir := range ws.sortedDirs() {
		m := ws.modules[dir]
		if len(m.contributions) < 2 {
			continue
		}
		fallback := make(map[string]cty.Value, len(m.defaults)+len(m.fileVars))
		for k, v := range m.defaults {
			fallback[k] = v
		}
		for k, v := range m.fileVars {
			fallback[k] = v
		}
		_, conflict, err := m.effectiveInputs(ctx, fallback)
		if err != nil {
			return nil, err
		}
		if len(conflict) == 0 {
			continue
		}
		keys := make([]string, 0, len(m.contributions))
		for k := range m.contributions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var kept []string
		for _, k := range keys {
			if ws.callCreatesNothing(k) {
				continue
			}
			// A caller that binds exactly what an earlier caller binds is the same configuration.
			duplicate := false
			for _, prev := range kept {
				if tfSameInputs(m.contributions[prev], m.contributions[k]) {
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			kept = append(kept, k)
			out = append(out, tfCallSite{dir: dir, site: k})
		}
	}
	return out, ctx.Err()
}

// callCreatesNothing reports whether the module call a contribution key names declares a count of 0 or an
// empty for_each in its parent's resolved context. Anything not known to be empty creates something.
func (ws *tfWorkspace) callCreatesNothing(site string) bool {
	i := strings.LastIndexByte(site, '#')
	if i < 0 {
		return false
	}
	parent, ok := ws.modules[site[:i]]
	if !ok || parent.ctx == nil {
		return false
	}
	var idx int
	if _, err := fmt.Sscanf(site[i+1:], "%d", &idx); err != nil || idx < 0 || idx >= len(parent.calls) {
		return false
	}
	return tfBlockCreatesNothing(parent.calls[idx].Body, parent.ctx)
}

// tfBlockCreatesNothing reports whether a resource or module body's count is a known 0 or its for_each a
// known empty collection.
func tfBlockCreatesNothing(body *hclsyntax.Body, ctx *hcl.EvalContext) bool {
	if body == nil {
		return false
	}
	var count, forEach hcl.Expression
	if attr, ok := body.Attributes["count"]; ok {
		count = attr.Expr
	}
	if attr, ok := body.Attributes["for_each"]; ok {
		forEach = attr.Expr
	}
	return tfCreatesNothing(count, forEach, ctx)
}

// tfCreatesNothing is tfBlockCreatesNothing over the count and for_each expressions of either syntax.
func tfCreatesNothing(count, forEach hcl.Expression, ctx *hcl.EvalContext) bool {
	if count != nil {
		v, d := tfEval(count, ctx)
		if !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull() && v.Type() == cty.Number {
			return v.Equals(cty.Zero).True()
		}
		return false
	}
	if forEach != nil {
		v, d := tfEval(forEach, ctx)
		if !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull() && v.CanIterateElements() {
			return v.LengthInt() == 0
		}
	}
	return false
}

// subtree is dir plus every workspace module reachable from it through local module calls.
func (ws *tfWorkspace) subtree(dir string) map[string]bool {
	out := map[string]bool{dir: true}
	queue := []string{dir}
	for len(queue) > 0 {
		m, ok := ws.modules[queue[0]]
		queue = queue[1:]
		if !ok {
			continue
		}
		for _, blk := range m.calls {
			srcAttr, has := blk.Body.Attributes["source"]
			if !has {
				continue
			}
			sv, d := tfEval(srcAttr.Expr, m.ctx)
			if d.HasErrors() || !sv.IsWhollyKnown() || sv.Type() != cty.String {
				continue
			}
			rel := sv.AsString()
			if !strings.HasPrefix(rel, "./") && !strings.HasPrefix(rel, "../") {
				continue
			}
			child := path.Clean(path.Join(m.dir, rel))
			if _, exists := ws.modules[child]; exists && !out[child] {
				out[child] = true
				queue = append(queue, child)
			}
		}
	}
	return out
}

// snapshotContributions copies the call-site bindings of every module in sub. bindInputsFrom replaces a
// site's map rather than mutating it, so a shallow copy is a faithful snapshot.
func (ws *tfWorkspace) snapshotContributions(sub map[string]bool) map[string]map[string]map[string]cty.Value {
	out := make(map[string]map[string]map[string]cty.Value, len(sub))
	for dir := range sub {
		m := ws.modules[dir]
		c := make(map[string]map[string]cty.Value, len(m.contributions))
		for k, v := range m.contributions {
			c[k] = v
		}
		out[dir] = c
	}
	return out
}

// restoreContributions puts a snapshot back and re-evaluates those modules, returning the subtree to the
// merged resolution the next call-site pass starts from.
func (ws *tfWorkspace) restoreContributions(ctx context.Context, sub map[string]bool, saved map[string]map[string]map[string]cty.Value) error {
	for _, dir := range ws.sortedDirs() {
		if !sub[dir] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		m := ws.modules[dir]
		m.contributions = saved[dir]
		m.insidePins = nil
		if err := m.evaluate(ctx, nil); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// resolveSubtree re-resolves only the modules in sub, propagating inputs along the calls between them
// within the same round bound resolveAll uses. Modules outside sub keep their resolution, and the
// bindings they contribute into sub are left as they are, so a call-site pass costs the subtree rather
// than the workspace.
func (ws *tfWorkspace) resolveSubtree(ctx context.Context, sub map[string]bool) error {
	var dirs []string
	for _, dir := range ws.sortedDirs() {
		if sub[dir] {
			dirs = append(dirs, dir)
		}
	}
	for round := 0; round < tfMaxEvalRounds; round++ {
		for _, dir := range dirs {
			if err := ctx.Err(); err != nil {
				return err
			}
			m := ws.modules[dir]
			if err := m.evaluate(ctx, nil); err != nil {
				return err
			}
			for i, blk := range m.calls {
				child, inputs, ok, err := m.moduleCallInputs(ctx, blk, false)
				if err != nil {
					return err
				}
				if !ok || !sub[child] {
					continue
				}
				cm, exists := ws.modules[child]
				if !exists {
					continue
				}
				site := fmt.Sprintf("%s#%d", m.dir, i)
				if tfBlockCreatesNothing(blk.Body, m.ctx) {
					// Under the pinned configuration this call creates no instance, so it configures
					// nothing in the child. The snapshot restores the merged binding afterwards.
					delete(cm.contributions, site)
					continue
				}
				cm.bindInputsFrom(site, inputs)
			}
		}
	}
	for _, dir := range dirs {
		if err := ws.modules[dir].evaluate(ctx, nil); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// usesBucketFacts reports whether any file of the module declares an S3 bucket resource, whose versioning
// findings are reconciled across the module's files by tfBucketFacts.
func (m *tfModule) usesBucketFacts() bool {
	for _, src := range m.sources {
		if strings.Contains(string(src.data), "aws_s3_bucket") {
			return true
		}
	}
	return false
}

// pinInside restricts every module of sub below root to the callers inside sub. The site keys are read
// from the calls themselves, so a binding that resolveSubtree later removes simply drops out.
func (ws *tfWorkspace) pinInside(root string, sub map[string]bool) {
	for dir := range sub {
		if dir != root {
			ws.modules[dir].insidePins = map[string]bool{}
		}
	}
	for dir := range sub {
		m := ws.modules[dir]
		for i, blk := range m.calls {
			child, ok := ws.localCallTarget(m, blk)
			if !ok || child == root || !sub[child] {
				continue
			}
			ws.modules[child].insidePins[fmt.Sprintf("%s#%d", m.dir, i)] = true
		}
	}
}

// localCallTarget returns the workspace module a call's literal local source names.
func (ws *tfWorkspace) localCallTarget(m *tfModule, blk *hclsyntax.Block) (string, bool) {
	srcAttr, has := blk.Body.Attributes["source"]
	if !has {
		return "", false
	}
	sv, d := tfEval(srcAttr.Expr, m.ctx)
	if d.HasErrors() || !sv.IsWhollyKnown() || sv.Type() != cty.String {
		return "", false
	}
	rel := sv.AsString()
	if !strings.HasPrefix(rel, "./") && !strings.HasPrefix(rel, "../") {
		return "", false
	}
	child := path.Clean(path.Join(m.dir, rel))
	_, exists := ws.modules[child]
	return child, exists
}

// liveSubtree is the part of sub the pinned caller actually instantiates: root, and every module reached
// from it through calls that are not known to create nothing under the pass's resolution.
func (ws *tfWorkspace) liveSubtree(root string, sub map[string]bool) map[string]bool {
	out := map[string]bool{root: true}
	queue := []string{root}
	for len(queue) > 0 {
		m := ws.modules[queue[0]]
		queue = queue[1:]
		for _, blk := range m.calls {
			child, ok := ws.localCallTarget(m, blk)
			if !ok || !sub[child] || out[child] || tfBlockCreatesNothing(blk.Body, m.ctx) {
				continue
			}
			out[child] = true
			queue = append(queue, child)
		}
	}
	return out
}

// tfLineSpan is an inclusive range of source lines.
type tfLineSpan struct{ start, end int }

// tfDisabledSpans returns the line spans of the resource, data and module blocks in src whose count or
// for_each is known to create no instance under ctx. It is applied only in a call-site pass, where the
// pinned caller's inputs are the whole configuration: there a resource that caller does not create has no
// misconfiguration to report. The merged pass never drops anything this way.
func tfDisabledSpans(src *tfSource, ctx *hcl.EvalContext) []tfLineSpan {
	if src == nil || src.file == nil {
		return nil
	}
	if src.json {
		return tfDisabledJSONSpans(src, ctx)
	}
	body, ok := src.file.Body.(*hclsyntax.Body)
	if !ok {
		return nil
	}
	var out []tfLineSpan
	for _, blk := range body.Blocks {
		switch blk.Type {
		case "resource", "data", "module":
		default:
			continue
		}
		if tfBlockCreatesNothing(blk.Body, ctx) {
			r := blk.Range()
			out = append(out, tfLineSpan{start: r.Start.Line, end: r.End.Line})
		}
	}
	return out
}

// tfDisabledJSONSpans is tfDisabledSpans for a .tf.json file. renderTFJSON places a block's header on
// the line its JSON definition starts and each attribute on its own JSON line, closing the block on the
// line after the last attribute, so that range covers every finding the block can produce.
func tfDisabledJSONSpans(src *tfSource, ctx *hcl.EvalContext) []tfLineSpan {
	content, _, _ := src.file.Body.PartialContent(tfRootSchema)
	var out []tfLineSpan
	for _, blk := range content.Blocks {
		if blk.Type != "resource" && blk.Type != "module" && blk.Type != "data" {
			continue
		}
		attrs, _ := blk.Body.JustAttributes()
		var count, forEach hcl.Expression
		end := blk.DefRange.End.Line
		for name, attr := range attrs {
			switch name {
			case "count":
				count = attr.Expr
			case "for_each":
				forEach = attr.Expr
			}
			if attr.Range.End.Line > end {
				end = attr.Range.End.Line
			}
		}
		if tfCreatesNothing(count, forEach, ctx) {
			out = append(out, tfLineSpan{start: blk.DefRange.Start.Line, end: end + 1})
		}
	}
	return out
}

// tfDropDisabledIn removes the findings in file rel that sit inside one of the disabled spans.
func tfDropDisabledIn(in []ports.MisconfigRawFinding, rel string, spans []tfLineSpan) []ports.MisconfigRawFinding {
	if len(spans) == 0 {
		return in
	}
	out := in[:0]
	for _, f := range in {
		drop := false
		for _, s := range spans {
			if f.File == rel && f.Line >= s.start && f.Line <= s.end {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, f)
		}
	}
	return out
}

// buildTFWorkspace parses every Terraform file, applies variable-file precedence per module, and
// propagates module-call inputs down the tree within the bounded number of rounds.
func buildTFWorkspace(ctx context.Context, configs, varFiles []tfInputFile) (*tfWorkspace, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ws := &tfWorkspace{modules: map[string]*tfModule{}}
	moduleFor := func(dir string) *tfModule {
		m, ok := ws.modules[dir]
		if !ok {
			m = &tfModule{dir: dir}
			ws.modules[dir] = m
		}
		return m
	}
	for _, f := range configs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src := parseTFSource(f.rel, f.data)
		if src == nil {
			ws.raw = append(ws.raw, f)
			continue
		}
		m := moduleFor(path.Dir(f.rel))
		m.sources = append(m.sources, src)
	}
	// Variable files, in Terraform's own precedence order. A file Terraform loads only when it is named on
	// the command line is kept as a separate scenario instead of being silently applied.
	type ranked struct {
		rank int
		name string
		vars map[string]cty.Value
	}
	auto := map[string][]ranked{}
	for _, f := range varFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src := parseTFSource(strings.TrimSuffix(f.rel, ".tfvars")+".tf", f.data)
		if strings.HasSuffix(strings.ToLower(f.rel), ".json") {
			src = parseTFSource(f.rel+".tf.json", f.data)
		}
		if src == nil {
			continue
		}
		vals := map[string]cty.Value{}
		attrs, _ := src.file.Body.JustAttributes()
		empty := tfEvalContextFor(nil, nil)
		for name, attr := range attrs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			v, d := tfEval(attr.Expr, empty)
			tfBindOrUnknown(vals, name, v, d)
		}
		dir := path.Dir(f.rel)
		m := moduleFor(dir)
		base := path.Base(f.rel)
		if rank, ok := tfVarFileRank(base); ok {
			auto[dir] = append(auto[dir], ranked{rank: rank, name: base, vars: vals})
			continue
		}
		if len(m.scenarios) < tfMaxScenarioFiles {
			m.scenarios = append(m.scenarios, tfScenario{name: base, vars: vals})
		} else {
			m.droppedScenarios++
		}
	}
	for dir, files := range auto {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sort.Slice(files, func(i, j int) bool {
			if files[i].rank != files[j].rank {
				return files[i].rank < files[j].rank
			}
			return files[i].name < files[j].name
		})
		m := moduleFor(dir)
		m.fileVars = map[string]cty.Value{}
		for _, f := range files {
			for k, v := range f.vars {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				m.fileVars[k] = v
			}
		}
	}
	for _, m := range ws.modules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := m.collectDeclarations(ctx); err != nil {
			return nil, err
		}
	}
	if err := ws.resolveAll(ctx, nil); err != nil {
		return nil, err
	}
	return ws, nil
}

// sortedDirs lists the workspace's module directories in a stable order.
func (ws *tfWorkspace) sortedDirs() []string {
	dirs := make([]string, 0, len(ws.modules))
	for dir := range ws.modules {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	return dirs
}

// resolveAll resolves every module in the workspace under one configuration, where extra optionally layers
// a manually selected variable file onto the named directory. Each round resolves one more level of the
// module tree: a parent's own variables settle, its calls bind the children's inputs, and the next round
// evaluates those children. Resolving the WHOLE workspace per configuration is what carries a variable-file
// scenario down a module edge; resolving only the directory that owns the file left every descendant on the
// default binding.
func (ws *tfWorkspace) resolveAll(ctx context.Context, extra map[string]map[string]cty.Value) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dirs := ws.sortedDirs()
	for _, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return err
		}
		ws.modules[dir].contributions = map[string]map[string]cty.Value{}
	}
	// Register every known call site before propagating values. An explicit input is unknown until its
	// parent has been evaluated; it must not temporarily expose the child's lower-precedence default.
	// Evaluate source expressions in the same context as normal resolution, without propagating inputs.
	for _, dir := range dirs {
		if err := ws.modules[dir].evaluate(ctx, extra[dir]); err != nil {
			return err
		}
	}
	for _, dir := range dirs {
		m := ws.modules[dir]
		for i, blk := range m.calls {
			if err := ctx.Err(); err != nil {
				return err
			}
			child, inputs, ok, err := m.moduleCallInputs(ctx, blk, true)
			if err != nil {
				return err
			}
			if ok {
				if cm, exists := ws.modules[child]; exists {
					cm.bindInputsFrom(fmt.Sprintf("%s#%d", m.dir, i), inputs)
				}
			}
		}
	}
	for round := 0; round < tfMaxEvalRounds; round++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, dir := range dirs {
			m := ws.modules[dir]
			if err := m.evaluate(ctx, extra[dir]); err != nil {
				return err
			}
			for i, blk := range m.calls {
				if err := ctx.Err(); err != nil {
					return err
				}
				child, inputs, ok, err := m.moduleCallInputs(ctx, blk, false)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
				if cm, exists := ws.modules[child]; exists {
					cm.bindInputsFrom(fmt.Sprintf("%s#%d", m.dir, i), inputs)
				}
			}
		}
	}
	for _, dir := range dirs {
		if err := ws.modules[dir].evaluate(ctx, extra[dir]); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// tfRowKey is the identity under which the passes of a scan report a finding once.
func tfRowKey(f ports.MisconfigRawFinding) string {
	return fmt.Sprintf("%s|%s|%d|%s", f.RuleID, f.File, f.Line, f.ListItem)
}

// tfListPort says what a finding of a rule list opens, such as tcp port 22 for IPv4, and in which list of its file.
type tfListPort struct {
	resource, list string
	families       []string
	opened         string
}

// name says what the finding opens without the place of the rule in the list, such as "ingress IPv4 tcp port 22".
func (p tfListPort) name() string {
	var families []string
	for _, family := range p.families {
		short, _, _ := strings.Cut(family, " (")
		families = append(families, short)
	}
	return fmt.Sprintf("%s %s %s", p.list, strings.Join(families, " and "), p.opened)
}

// keys has one entry for each address family, so a rule that opens both covers a rule that opens one of them.
func (p tfListPort) keys(f ports.MisconfigRawFinding) []string {
	var out []string
	for _, family := range p.families {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s|%s|%s", f.RuleID, f.File, p.resource, p.list, family, p.opened))
	}
	return out
}

// tfOpenPorts keeps what the rule lists of a scan open, so each configuration adds only what is new.
type tfOpenPorts struct {
	pass  int             // the configuration being scanned, from 1
	first map[string]int  // rule and line to the pass that reported it first
	opens map[string]int  // tfListPort key to the pass that reported it first
	lines map[string]bool // the same key with the line
}

// add records a finding of the current pass. It returns false if the same list already reports what the finding opens,
// on the same line or in an earlier pass. Rules on lines of their own in one configuration keep their findings. The
// first pass that reports a line keeps the identities of the scanner, and what a later one adds is named by what it
// opens, because its place in the list differs between callers.
func (o *tfOpenPorts) add(f *ports.MisconfigRawFinding, port tfListPort, listed bool) bool {
	line := fmt.Sprintf("%s|%s|%d", f.RuleID, f.File, f.Line)
	if _, ok := o.first[line]; !ok {
		o.first[line] = o.pass
	}
	if !listed {
		return true
	}
	covered := true
	keys := port.keys(*f)
	for _, key := range keys {
		pass, ok := o.opens[key]
		covered = covered && (ok && pass != o.pass || o.lines[fmt.Sprintf("%s|%d", key, f.Line)])
	}
	if covered {
		return false
	}
	for _, key := range keys {
		if _, ok := o.opens[key]; !ok {
			o.opens[key] = o.pass
		}
		o.lines[fmt.Sprintf("%s|%d", key, f.Line)] = true
	}
	if o.first[line] != o.pass {
		f.ListItem = port.name()
	}
	return true
}

// scanWorkspace returns the findings for every Terraform file in the tree, plus the attributes evaluation
// could not resolve. A module that carries manually selected variable files is also evaluated under each
// of them, because each is a configuration an operator applies; the findings are unioned, never averaged.
func (ws *tfWorkspace) scanWorkspace(ctx context.Context) ([]ports.MisconfigRawFinding, []string, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, 0, err
	}
	var out []ports.MisconfigRawFinding
	var unresolved []string
	seen := map[string]bool{}
	// Two configurations can open different ports through one rule list, such as ingress = var.r.
	openPorts := tfOpenPorts{first: map[string]int{}, opens: map[string]int{}, lines: map[string]bool{}}
	opened := tfOpened{lists: map[string]map[string]bool{}, rows: map[string]map[string]bool{}}
	baseText := map[string]string{}
	baseSpans := map[string]tfPolicySpans{}
	baseRecorded := map[string]bool{}
	dirs := ws.sortedDirs()
	for _, dir := range dirs {
		m := ws.modules[dir]
		sort.Slice(m.sources, func(i, j int) bool { return m.sources[i].rel < m.sources[j].rel })
	}
	// scanPass scans every module under the configuration already resolved into each module's context.
	// only, when non-nil, limits the pass to those directories; a call-site pass sets it, and it also
	// drops findings on resources the pinned configuration does not create.
	scanPass := func(only map[string]bool) error {
		openPorts.pass++
		for _, dir := range dirs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if only != nil && !only[dir] {
				continue
			}
			m := ws.modules[dir]
			var facts tfBucketFacts
			record := newTFOpenRecord()
			var batch []ports.MisconfigRawFinding
			// Policy documents are assessed as statements, not as lines. The spans they occupy are kept so
			// the line rules do not report the same wildcard tokens under weaker reasoning.
			sites, policyUnresolved, spans := tfCollectPolicySites(m, m.ctx)
			for _, site := range sites {
				if err := ctx.Err(); err != nil {
					return err
				}
				spans.add(site.file, site.line, site.endLine)
				batch = append(batch, site.assess()...)
			}
			if only == nil {
				unresolved = append(unresolved, policyUnresolved...)
			}
			texts := make([]string, len(m.sources))
			unchanged := only != nil && reflect.DeepEqual(spans, baseSpans[dir])
			for i, src := range m.sources {
				if err := ctx.Err(); err != nil {
					return err
				}
				text, un := lowerTFSource(src, m.ctx)
				texts[i] = text
				if only == nil {
					unresolved = append(unresolved, un...)
				}
				if base, ok := baseText[src.rel]; !ok || base != text {
					unchanged = false
				}
			}
			if only == nil && !baseRecorded[dir] {
				// The first merged pass is the baseline a call-site pass is compared against.
				baseRecorded[dir] = true
				baseSpans[dir] = spans
				for i, src := range m.sources {
					baseText[src.rel] = texts[i]
				}
			}
			// A module whose normalized source and policy spans match the baseline yields exactly the
			// baseline's line findings, which are already recorded, so the line rules are not run again.
			// Without S3 bucket resources no finding depends on another file of the module, so the same
			// holds file by file once the spans match.
			perFile := only != nil && !unchanged && reflect.DeepEqual(spans, baseSpans[dir]) && !m.usesBucketFacts()
			if !unchanged {
				for i, src := range m.sources {
					if perFile && baseText[src.rel] == texts[i] {
						continue
					}
					batch = append(batch, scanTerraformText(src.rel, texts[i], true, &facts, spans, record)...)
				}
			}
			batch = facts.apply(batch)
			// Instances are scanned in every pass. The normalized text says nothing about an instance's
			// context: an attribute mixing each with a caller's variable stays unresolved in the text
			// while its instances resolve differently per caller.
			for _, src := range m.sources {
				batch = append(batch, ws.scanInstances(src, m.ctx, spans, record)...)
			}
			if only != nil {
				for _, src := range m.sources {
					batch = tfDropDisabledIn(batch, src.rel, tfDisabledSpans(src, m.ctx))
				}
			}
			for _, f := range batch {
				port, listed := record.lists[tfRowKey(f)]
				openings := record.openings[tfOpeningKey(f)]
				if !openPorts.add(&f, port, listed) {
					continue
				}
				opened.add(f, openings, seen[tfRowKey(f)])
				if seen[tfRowKey(f)] {
					continue
				}
				seen[tfRowKey(f)] = true
				out = append(out, f)
			}
		}
		return ctx.Err()
	}
	if err := scanPass(nil); err != nil {
		return nil, nil, 0, err
	}
	// Default EBS encryption has to hold in every evaluated configuration, so it is read under the base
	// resolution and again under each variable-file scenario, and only what all of them cover is kept.
	ebsCovered := ws.ebsDefaultCovered()
	// The call sites are read from the base resolution, before any variable-file scenario rebinds them.
	callSites, err := ws.conflictingCallSites(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	// Every manually selected variable file is a configuration an operator applies, so each is resolved as
	// its own whole-workspace pass and the findings are unioned. The bound is on the workspace.
	budget := tfMaxScenarios
	skipped := 0
	for _, dir := range dirs {
		skipped += ws.modules[dir].droppedScenarios
		for _, sc := range ws.modules[dir].scenarios {
			if err := ctx.Err(); err != nil {
				return nil, nil, 0, err
			}
			if budget <= 0 {
				// A scenario the cap refused is work that was NOT done. It is reported as a coverage gap
				// rather than passing silently, because the configuration it describes was never scanned.
				skipped++
				continue
			}
			budget--
			if err := ws.resolveAll(ctx, map[string]map[string]cty.Value{dir: sc.vars}); err != nil {
				return nil, nil, 0, err
			}
			ebsCovered = tfIntersect(ebsCovered, ws.ebsDefaultCovered(), false)
			if err := scanPass(nil); err != nil {
				return nil, nil, 0, err
			}
		}
	}
	// A module whose callers bind different inputs has no single effective value for those inputs, so the
	// merged pass above leaves them unknown. Each call site is still a configuration an operator applies:
	// the module (and the modules it calls) is resolved once per site, pinned to that site's inputs, and
	// the findings are unioned. A site whose own count or for_each creates no instance is skipped.
	siteBudget := max(tfMinCallSiteWork, tfCallSiteWorkPerModule*len(ws.modules))
	if len(callSites) > 0 && budget < tfMaxScenarios {
		// A variable-file scenario left its own bindings in place; the call-site passes start from the base.
		if err := ws.resolveAll(ctx, nil); err != nil {
			return nil, nil, 0, err
		}
	}
	// Cheapest first, so the budget evaluates as many configurations as it can and the ones it skips are
	// the most expensive, not whichever sort last.
	cost := map[string]int{}
	for _, cs := range callSites {
		if _, ok := cost[cs.dir]; !ok {
			cost[cs.dir] = len(ws.subtree(cs.dir))
		}
	}
	sort.SliceStable(callSites, func(i, j int) bool { return cost[callSites[i].dir] < cost[callSites[j].dir] })
	for _, cs := range callSites {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		sub := ws.subtree(cs.dir)
		if siteBudget < len(sub) {
			ws.skippedCallSites = append(ws.skippedCallSites, cs.site+" -> "+cs.dir)
			continue
		}
		siteBudget -= len(sub)
		saved := ws.snapshotContributions(sub)
		ws.modules[cs.dir].pinnedSite = cs.site
		ws.pinInside(cs.dir, sub)
		err := ws.resolveSubtree(ctx, sub)
		if err == nil {
			err = scanPass(ws.liveSubtree(cs.dir, sub))
		}
		ws.modules[cs.dir].pinnedSite = ""
		if err == nil {
			err = ws.restoreContributions(ctx, sub, saved)
		}
		if err != nil {
			return nil, nil, 0, err
		}
	}
	out = ws.dropForwardedRules(out, opened)
	for _, f := range ws.raw {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		var facts tfBucketFacts
		out = append(out, facts.apply(scanTerraformText(f.rel, string(f.data), false, &facts, nil, nil))...)
	}
	out = dropEBSDefaultEncrypted(out, ebsCovered)
	sort.Strings(unresolved)
	return out, slices.Compact(unresolved), skipped, ctx.Err()
}
