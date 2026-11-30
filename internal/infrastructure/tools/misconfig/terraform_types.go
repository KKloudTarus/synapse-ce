package misconfig

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	"github.com/zclconf/go-cty/cty/function"
)

// Collection conversions and declared variable types.
//
// for_each iterates a map or a set, and a configuration usually gets one by converting: toset(var.names),
// or a variable declared `type = set(string)` whose default is written as a list. Without the conversion
// the value is a tuple, which for_each does not accept, so its instances were never evaluated.

// tfCollectionConversion is Terraform's toset or tomap: a genuine conversion, an empty input included,
// that keeps null as null and an unknown input unknown.
func tfCollectionConversion(target func(cty.Type) cty.Type, empty func(cty.Type) cty.Value) function.Function {
	return function.New(&function.Spec{
		Params: []function.Parameter{{Name: "v", Type: cty.DynamicPseudoType, AllowDynamicType: true, AllowNull: true, AllowUnknown: true}},
		Type: func(args []cty.Value) (cty.Type, error) {
			if args[0].IsNull() || !args[0].IsKnown() {
				return target(cty.DynamicPseudoType), nil
			}
			if args[0].CanIterateElements() && args[0].LengthInt() == 0 {
				return target(cty.String), nil
			}
			converted, err := convert.Convert(args[0], target(cty.DynamicPseudoType))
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
			if args[0].CanIterateElements() && args[0].LengthInt() == 0 {
				return empty(cty.String), nil
			}
			return convert.Convert(args[0], retType)
		},
	})
}

var (
	toSetFunc = tfCollectionConversion(cty.Set, cty.SetValEmpty)
	toMapFunc = tfCollectionConversion(cty.Map, cty.MapValEmpty)
)

// tfDeclaredType reads a variable block's type constraint. An absent or unreadable constraint is `any`,
// which converts nothing.
func tfDeclaredType(blk *hclsyntax.Block) (cty.Type, bool) {
	attr, ok := blk.Body.Attributes["type"]
	if !ok {
		return cty.NilType, false
	}
	ty, _, diags := typeexpr.TypeConstraintWithDefaults(attr.Expr)
	if diags.HasErrors() || ty == cty.DynamicPseudoType {
		return cty.NilType, false
	}
	return ty, true
}

// tfConvertDeclared converts each resolved variable to its declared type, as Terraform does before any
// expression reads it. A value that does not convert is left as it is; Terraform would reject the
// configuration, and the scanner does not invent the value it would have had.
func tfConvertDeclared(vars map[string]cty.Value, types map[string]cty.Type) {
	for name, ty := range types {
		v, ok := vars[name]
		if !ok || !v.IsWhollyKnown() {
			continue
		}
		if converted, err := convert.Convert(v, ty); err == nil {
			vars[name] = converted
		}
	}
}

// tfNameSites lists skipped call sites for the coverage note, at most ten, then a count of the rest.
func tfNameSites(sites []string) string {
	const shown = 10
	if len(sites) <= shown {
		return strings.Join(sites, ", ")
	}
	return strings.Join(sites[:shown], ", ") + fmt.Sprintf(" and %d more", len(sites)-shown)
}
