package misconfig

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// tfRuleListNames are the network rule blocks that a provider also accepts as an attribute, a list of
// objects: ingress = [{ ... }, { ... }].
var tfRuleListNames = map[string]bool{"ingress": true, "egress": true, "security_rule": true}

var (
	tfRuleListOpen = regexp.MustCompile(`^(ingress|egress|security_rule)\s*=[^="]*[\[{(]`)
	// tfValueBlockOpen opens a block whose values take effect only where a resource uses them.
	tfValueBlockOpen = regexp.MustCompile(`^(locals|variable|output)\b[^={]*\{`)
	tfRuleObjectKey  = regexp.MustCompile(`^"?([A-Za-z_][A-Za-z0-9_]*)"?\s*[:=]\s*`)
)

// tfRuleObjects returns the values to resolve one by one in an ingress or egress list written as a list of
// objects: each value of each object, or each entry of a value that is a list, so every entry keeps its line,
// and each entry that is not written as an object. It returns nil for any other attribute. security_rule is left out: its findings already sit on the line of the whole list.
func tfRuleObjects(attr *hclsyntax.Attribute) []hclsyntax.Expression {
	list, ok := attr.Expr.(*hclsyntax.TupleConsExpr)
	if !ok || attr.Name == "security_rule" {
		return nil
	}
	values := []hclsyntax.Expression{}
	for _, entry := range list.Exprs {
		object, ok := entry.(*hclsyntax.ObjectConsExpr)
		if !ok {
			values = append(values, entry)
			continue
		}
		for _, item := range object.Items {
			if entries, ok := item.ValueExpr.(*hclsyntax.TupleConsExpr); ok {
				values = append(values, entries.Exprs...)
				continue
			}
			values = append(values, item.ValueExpr)
		}
	}
	return values
}

// tfReportedList returns the resource and the rule list that an open-network finding names, as "type.name|ingress".
func tfReportedList(f ports.MisconfigRawFinding) (string, bool) {
	switch f.RuleID {
	case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
	default:
		return "", false
	}
	resource, rest, _ := strings.Cut(strings.TrimPrefix(f.Resource, "Terraform "), ", ")
	list, _, ok := strings.Cut(rest, " block at line ")
	return resource + "|" + list, ok
}

// tfUnusedInputs proves non-use only for declared inputs in fully parsed native
// modules. Include nested and dynamic blocks, even when the scanner cannot
// evaluate their expressions. Indirect variable lookups keep the fallback.
func tfUnusedInputs(m *tfModule) map[string]bool {
	declared, read := map[string]bool{}, map[string]bool{}
	for _, src := range m.sources {
		body, ok := src.file.Body.(*hclsyntax.Body)
		if !ok {
			return nil
		}
		for _, b := range body.Blocks {
			if b.Type == "variable" && len(b.Labels) == 1 {
				declared[b.Labels[0]] = true
			}
		}
		indirect := false
		hclsyntax.VisitAll(body, func(n hclsyntax.Node) hcl.Diagnostics {
			expr, ok := n.(*hclsyntax.ScopeTraversalExpr)
			if !ok || expr.Traversal.RootName() != "var" {
				return nil
			}
			if len(expr.Traversal) > 1 {
				if attr, ok := expr.Traversal[1].(hcl.TraverseAttr); ok {
					read[attr.Name] = true
					return nil
				}
			}
			indirect = true
			return nil
		})
		if indirect {
			return nil
		}
	}
	for name := range read {
		delete(declared, name)
	}
	return declared
}

// dropForwardedRules suppresses duplicate caller findings when the receiving
// rule list reports the opening, and arguments proven unused. Unresolved and
// dynamic uses retain the caller fallback.
func (ws *tfWorkspace) dropForwardedRules(in []ports.MisconfigRawFinding) []ports.MisconfigRawFinding {
	if len(ws.skippedCallSites) > 0 {
		return in // a caller was not evaluated, so its rules may be reported nowhere else
	}
	reported := map[string]bool{}
	for _, f := range in {
		if list, ok := tfReportedList(f); ok {
			reported[f.File+"|"+list] = true
		}
	}
	unused := map[string]map[string]bool{}
	for _, f := range ws.raw {
		unused[path.Dir(f.rel)] = nil
	}
	forwarded := map[string][]tfLineSpan{}
	for _, m := range ws.modules {
		for _, call := range m.calls {
			child, ok := ws.localCallTarget(m, call)
			if !ok {
				continue
			}
			if _, checked := unused[child]; !checked {
				unused[child] = tfUnusedInputs(ws.modules[child])
			}
			for name, attr := range call.Body.Attributes {
				if unused[child][name] || ws.reportsInput(child, name, reported, map[string]bool{}) {
					r := attr.Range()
					forwarded[r.Filename] = append(forwarded[r.Filename], tfLineSpan{r.Start.Line, r.End.Line})
				}
			}
		}
	}
	return slices.DeleteFunc(in, func(f ports.MisconfigRawFinding) bool {
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			return slices.ContainsFunc(forwarded[f.File], func(s tfLineSpan) bool { return f.Line >= s.start && f.Line <= s.end })
		}
		return false
	})
}

// reportsInput says whether a reported rule list takes the input name of the module dir, directly or through the
// modules it calls.
func (ws *tfWorkspace) reportsInput(dir, name string, reported, seen map[string]bool) bool {
	if seen[dir+"|"+name] {
		return false
	}
	seen[dir+"|"+name] = true
	reads := func(expr hcl.Expression) bool {
		return slices.ContainsFunc(expr.Variables(), func(t hcl.Traversal) bool {
			if len(t) < 2 || t.RootName() != "var" {
				return false
			}
			attr, ok := t[1].(hcl.TraverseAttr)
			return ok && attr.Name == name
		})
	}
	m := ws.modules[dir]
	for _, src := range m.sources {
		content, _, _ := src.file.Body.PartialContent(tfRootSchema)
		for _, blk := range content.Blocks {
			if blk.Type != "resource" || len(blk.Labels) != 2 {
				continue
			}
			attrs, _ := blk.Body.JustAttributes()
			for list, attr := range attrs {
				if tfRuleListNames[list] && reported[src.rel+"|"+blk.Labels[0]+"."+blk.Labels[1]+"|"+list] && reads(attr.Expr) {
					return true
				}
			}
		}
	}
	for _, call := range m.calls {
		child, ok := ws.localCallTarget(m, call)
		if !ok {
			continue
		}
		for input, attr := range call.Body.Attributes {
			if reads(attr.Expr) && ws.reportsInput(child, input, reported, seen) {
				return true
			}
		}
	}
	return false
}

// tfPlace says where a piece of text that the line rules read comes from.
type tfPlace struct {
	line   int    // 1-indexed line of the file
	first  bool   // the first piece of that line
	folded bool   // the line holds several pieces
	list   string // the rule list the piece lies in, "" outside one
	object int    // 1-indexed object of that list
}

// tfUnfoldRuleLists puts each field of a network rule list on a line of its own, the way the block form is
// written, because the line rules read one attribute for each line. Every other line stays as it is. The comments
// inside a list are removed from source too. A file that did not parse stays as it is, because its lists have no
// certain end.
func tfUnfoldRuleLists(source []string, parsed bool) ([]string, []tfPlace) {
	lines, places := make([]string, 0, len(source)), make([]tfPlace, 0, len(source))
	list, object := "", 0
	var open []byte // the brackets open inside the list
	objects := 0    // how many of them are braces
	inValues := false
	var plain []string // source without its comments, made for the first list
	inObject := func() bool { return objects == 1 && open[len(open)-1] == '{' }
	for i, raw := range source {
		if list != "" {
			raw = plain[i]
		}
		trimmed := strings.TrimSpace(stripHCLComment(raw))
		if tfResourceOpen.MatchString(trimmed) || tfModuleOpen.MatchString(trimmed) {
			list, inValues = "", false // a bracket in a heredoc can leave the list open
		}
		if list == "" {
			inValues = inValues || tfValueBlockOpen.MatchString(trimmed)
			// A resource written on one line holds its one attribute after the header.
			attribute := strings.TrimSpace(trimmed[len(tfResourceOpen.FindString(trimmed)):])
			m := tfRuleListOpen.FindStringSubmatch(attribute)
			if m == nil || inValues || !parsed {
				lines, places = append(lines, raw), append(places, tfPlace{line: i + 1, first: true})
				continue
			}
			list, object, open, objects = m[1], 0, nil, 0
			if plain == nil {
				plain = tfWithoutComments(source)
			}
		}
		line := plain[i]
		source[i] = line
		from, begin, field := len(lines), 0, len(open) > 0 && inObject()
		cut := func(end int) {
			text := strings.TrimSpace(line[begin:end])
			begin = end
			if field {
				text = tfRuleObjectKey.ReplaceAllString(text, "$1 = ")
			}
			if field = len(open) > 0 && inObject(); text != "" {
				lines = append(lines, text)
				places = append(places, tfPlace{line: i + 1, first: len(lines) == from+1, list: list, object: object})
			}
		}
		if begin = len(tfResourceOpen.FindString(line)); begin > 0 {
			lines, places = append(lines, line[:begin]), append(places, tfPlace{line: i + 1, first: true})
		}
		mask := tfBraceMask(strings.ReplaceAll(line, "/*", "  "))
		for j := begin; j < len(mask); j++ {
			switch c := mask[j]; c {
			case '[', '(', '{':
				open = append(open, c)
				if c != '{' {
					continue
				}
				if objects++; objects == 1 {
					object++
					cut(j + 1)
				}
			case ']', ')', '}':
				if len(open) == 0 {
					continue
				}
				if c == '}' && inObject() {
					cut(j)
				}
				if open[len(open)-1] == '{' {
					objects--
				}
				open = open[:len(open)-1]
			case ',':
				if len(open) > 0 && inObject() {
					cut(j + 1)
				}
			}
		}
		cut(len(line))
		if len(lines) == from {
			lines, places = append(lines, ""), append(places, tfPlace{line: i + 1, first: true, list: list, object: object})
		}
		for k := from; k < len(places); k++ {
			places[k].folded = len(places)-from > 1
		}
		if len(open) == 0 {
			list = ""
		}
	}
	return lines, places
}

// tfWithoutComments blanks the comments of a file. The lexer finds them, so a comment mark inside a string, a
// template or a heredoc stays.
func tfWithoutComments(source []string) []string {
	text := []byte(strings.Join(source, "\n"))
	tokens, _ := hclsyntax.LexConfig(text, "", hcl.InitialPos)
	for _, token := range tokens {
		blank := "[](){}" // a bracket in a string or a heredoc opens nothing
		switch token.Type {
		case hclsyntax.TokenComment:
			blank = ""
		case hclsyntax.TokenStringLit, hclsyntax.TokenQuotedLit:
		default:
			continue
		}
		for i := token.Range.Start.Byte; i < token.Range.End.Byte; i++ {
			if text[i] != '\n' && (blank == "" || strings.IndexByte(blank, text[i]) >= 0) {
				text[i] = ' '
			}
		}
	}
	return strings.Split(string(text), "\n")
}
