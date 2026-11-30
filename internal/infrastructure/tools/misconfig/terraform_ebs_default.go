package misconfig

import (
	"path"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// EBS encryption by default.
//
// aws_ebs_encryption_by_default turns on account-level EBS encryption, after which every new volume is
// encrypted whatever its own encrypted attribute says. The volume rules judge one resource at a time, so
// the setting is recorded per configuration: a root module (a directory nothing calls) together with the
// local modules it instantiates. A directory's unencrypted-volume findings are dropped only when every
// root that may instantiate it certainly enables the setting, and only when that holds in every evaluated
// configuration (the base and each variable-file scenario). A shared module called both from a root that
// enables it and from one that does not keeps its findings.
//
// "Certainly enables" means the resource, and every module call on the path to it, is known to create an
// instance, and enabled is true or unset (the provider default). An explicit false, an unresolved value,
// or a count or for_each that is unknown or empty enables nothing.

var tfEBSDefaultCovered = map[string]bool{
	"terraform-ebs-unencrypted":             true,
	"terraform-instance-volume-unencrypted": true,
}

// enablesEBSDefaultEncryption reports whether module m certainly declares an enabled
// aws_ebs_encryption_by_default.
func (m *tfModule) enablesEBSDefaultEncryption() bool {
	for _, src := range m.sources {
		body, ok := src.file.Body.(*hclsyntax.Body)
		if !ok {
			continue // a .tf.json declaration is not read, so it suppresses nothing
		}
		for _, blk := range body.Blocks {
			if blk.Type != "resource" || len(blk.Labels) != 2 || blk.Labels[0] != "aws_ebs_encryption_by_default" {
				continue
			}
			if !tfBlockCreatesSomething(blk.Body, m.ctx) {
				continue
			}
			attr, has := blk.Body.Attributes["enabled"]
			if !has {
				return true
			}
			v, d := tfEval(attr.Expr, m.ctx)
			if !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull() && v.Type() == cty.Bool && v.True() {
				return true
			}
		}
	}
	return false
}

// tfBlockCreatesSomething reports whether a resource or module body is known to create at least one
// instance: no count and no for_each, a count known to be positive, or a for_each known to be non-empty.
func tfBlockCreatesSomething(body *hclsyntax.Body, ctx *hcl.EvalContext) bool {
	if attr, ok := body.Attributes["count"]; ok {
		v, d := tfEval(attr.Expr, ctx)
		return !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull() && v.Type() == cty.Number && v.GreaterThan(cty.Zero).True()
	}
	if attr, ok := body.Attributes["for_each"]; ok {
		v, d := tfEval(attr.Expr, ctx)
		return !d.HasErrors() && v.IsWhollyKnown() && !v.IsNull() && v.CanIterateElements() && v.LengthInt() > 0
	}
	return true
}

// reach returns root and the modules reachable from it through local calls. With certain set, only calls
// known to create an instance are followed; otherwise every call not known to create nothing is.
func (ws *tfWorkspace) reach(root string, certain bool) map[string]bool {
	out := map[string]bool{root: true}
	queue := []string{root}
	for len(queue) > 0 {
		m := ws.modules[queue[0]]
		queue = queue[1:]
		for _, blk := range m.calls {
			child, ok := ws.localCallTarget(m, blk)
			if !ok || out[child] {
				continue
			}
			if certain && !tfBlockCreatesSomething(blk.Body, m.ctx) {
				continue
			}
			if !certain && tfBlockCreatesNothing(blk.Body, m.ctx) {
				continue
			}
			out[child] = true
			queue = append(queue, child)
		}
	}
	return out
}

// ebsDefaultCovered returns the directories whose volumes are encrypted by default under the workspace's
// current resolution.
func (ws *tfWorkspace) ebsDefaultCovered() map[string]bool {
	enabling := map[string]bool{}
	for dir, m := range ws.modules {
		if m.enablesEBSDefaultEncryption() {
			enabling[dir] = true
		}
	}
	if len(enabling) == 0 {
		return nil
	}
	// For each directory: may some root reach it, and does every root that may reach it enable the default?
	reached := map[string]bool{}
	unprotected := map[string]bool{}
	for dir, m := range ws.modules {
		if len(m.contributions) > 0 {
			continue // not a root
		}
		enabled := false
		for d := range ws.reach(dir, true) {
			if enabling[d] {
				enabled = true
				break
			}
		}
		for d := range ws.reach(dir, false) {
			reached[d] = true
			if !enabled {
				unprotected[d] = true
			}
		}
	}
	covered := map[string]bool{}
	for d := range reached {
		if !unprotected[d] {
			covered[d] = true
		}
	}
	return covered
}

// tfIntersect keeps the keys present in both sets. A nil first set means nothing was recorded yet.
func tfIntersect(acc, next map[string]bool, first bool) map[string]bool {
	if first {
		return next
	}
	out := map[string]bool{}
	for k := range acc {
		if next[k] {
			out[k] = true
		}
	}
	return out
}

// dropEBSDefaultEncrypted removes the unencrypted-volume findings of covered directories.
func dropEBSDefaultEncrypted(in []ports.MisconfigRawFinding, covered map[string]bool) []ports.MisconfigRawFinding {
	if len(covered) == 0 {
		return in
	}
	out := in[:0]
	for _, f := range in {
		if tfEBSDefaultCovered[f.RuleID] && covered[path.Dir(f.File)] {
			continue
		}
		out = append(out, f)
	}
	return out
}
