package misconfig

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// for_each instance evaluation.
//
// A resource with for_each is one block in the source and one resource per key in the configuration. Its
// attributes typically read each.value, which the module context cannot know, so the merged scan leaves
// them as written. When the for_each collection itself resolves to a known map or set, every instance is
// evaluated on its own: the block is lowered with each bound to that instance, the rest of the file is
// masked, and the block's findings are unioned with the merged scan's. A map entry is therefore judged as
// the attributes the resource builds from it, with the resource's own direction and type, and an entry
// the resource never reads produces nothing.

const (
	// tfMaxForEachInstances bounds the instances evaluated for one block. A larger collection keeps the
	// merged reading only and is counted as not evaluated.
	tfMaxForEachInstances = 256
	// tfMaxInstancePasses bounds instance evaluations across the workspace.
	tfMaxInstancePasses = 4096
)

// tfInstance is one for_each instance of a top-level block.
type tfInstance struct {
	block      *hclsyntax.Block
	ctx        *hcl.EvalContext
	start, end int // the block's line span
	key        string
}

// tfForEachInstances lists the instances of every top-level resource or data block in src whose for_each
// resolves under ctx. tooMany holds the start line of each block whose collection exceeded
// tfMaxForEachInstances.
func tfForEachInstances(src *tfSource, ctx *hcl.EvalContext) (out []tfInstance, tooMany []int) {
	if src == nil || src.json || src.file == nil || ctx == nil {
		return nil, nil
	}
	body, ok := src.file.Body.(*hclsyntax.Body)
	if !ok {
		return nil, nil
	}
	for _, blk := range body.Blocks {
		if blk.Type != "resource" && blk.Type != "data" {
			continue
		}
		attr, has := blk.Body.Attributes["for_each"]
		if !has {
			continue
		}
		v, d := tfEval(attr.Expr, ctx)
		if d.HasErrors() || !v.IsWhollyKnown() || v.IsNull() || !v.CanIterateElements() {
			continue
		}
		t := v.Type()
		isMap := t.IsMapType() || t.IsObjectType()
		if !isMap && !t.IsSetType() {
			continue // Terraform accepts only a map or a set of strings
		}
		r := blk.Range()
		if v.LengthInt() > tfMaxForEachInstances {
			tooMany = append(tooMany, r.Start.Line)
			continue
		}
		for it := v.ElementIterator(); it.Next(); {
			k, ev := it.Element()
			key := k
			if !isMap {
				if ev.Type() != cty.String {
					break
				}
				key = ev
			}
			if key.Type() != cty.String {
				continue
			}
			vars := make(map[string]cty.Value, len(ctx.Variables)+1)
			for name, val := range ctx.Variables {
				vars[name] = val
			}
			vars["each"] = cty.ObjectVal(map[string]cty.Value{"key": key, "value": ev})
			out = append(out, tfInstance{
				block: blk,
				key:   key.AsString(),
				ctx:   &hcl.EvalContext{Variables: vars, Functions: ctx.Functions},
				start: r.Start.Line,
				end:   r.End.Line,
			})
		}
	}
	return out, tooMany
}

// scanInstances scans every for_each instance of src's blocks within the workspace budget. A block whose
// collection is too large, or an instance past the budget, is counted as not evaluated. It returns the
// instance findings and the line spans of blocks whose instances were all evaluated.
func (ws *tfWorkspace) scanInstances(src *tfSource, ctx *hcl.EvalContext, spans tfPolicySpans, claimedOpen map[string]string) ([]ports.MisconfigRawFinding, []tfLineSpan) {
	insts, tooMany := tfForEachInstances(src, ctx)
	if ws.skippedInstances == nil {
		ws.skippedInstances = map[string]bool{}
	}
	for _, line := range tooMany {
		ws.skippedInstances[fmt.Sprintf("%s:%d", src.rel, line)] = true
	}
	var out []ports.MisconfigRawFinding
	blockDone := map[tfLineSpan]bool{}
	blockSkipped := map[tfLineSpan]bool{}
	for _, inst := range insts {
		span := tfLineSpan{start: inst.start, end: inst.end}
		if ws.instancePasses >= tfMaxInstancePasses {
			ws.skippedInstances[fmt.Sprintf("%s:%d", src.rel, inst.start)] = true
			blockSkipped[span] = true
			continue
		}
		ws.instancePasses++
		blockDone[span] = true
		found := scanTFInstance(src, inst, spans)
		for i := range found {
			if !isTFOpenNetworkRule(found[i].RuleID) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%d", found[i].RuleID, found[i].File, found[i].Line)
			if prev, exists := claimedOpen[key]; !exists {
				claimedOpen[key] = inst.key
			} else if prev != inst.key {
				if found[i].ListItem == "" {
					found[i].ListItem = fmt.Sprintf("for_each %q", inst.key)
				} else {
					found[i].ListItem = fmt.Sprintf("for_each %q %s", inst.key, found[i].ListItem)
				}
			}
		}
		out = append(out, found...)
	}
	var expanded []tfLineSpan
	for span := range blockDone {
		if !blockSkipped[span] {
			expanded = append(expanded, span)
		}
	}
	return out, expanded
}

// scanTFInstance scans one instance: its block lowered under the instance context, every other line
// blank so line numbers hold. S3 versioning is reconciled across a module's files by tfBucketFacts, which
// an instance scan does not see, so that rule is left to the merged scan.
func scanTFInstance(src *tfSource, inst tfInstance, spans tfPolicySpans) []ports.MisconfigRawFinding {
	text, _ := lowerTFSourceInstance(src, inst.ctx, inst.block, inst.ctx)
	lines := strings.Split(text, "\n")
	for i := range lines {
		if n := i + 1; n < inst.start || n > inst.end {
			lines[i] = ""
		}
	}
	var facts tfBucketFacts
	found := scanTerraformText(src.rel, strings.Join(lines, "\n"), true, &facts, spans)
	out := found[:0]
	for _, f := range found {
		if f.RuleID != "terraform-s3-no-versioning" {
			f.Description += fmt.Sprintf(" (for_each instance %q)", inst.key)
			out = append(out, f)
		}
	}
	return out
}
