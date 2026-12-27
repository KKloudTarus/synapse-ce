package misconfig

import (
	"path"
	"regexp"
	"slices"
	"strconv"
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

// A list can report only some of its objects. Compare the rule and its
// canonical opening, independently of where the object appeared in a list.
type tfReportedOpening struct{ rule, opening string }
type tfReportedOpenings map[tfReportedOpening]bool

type tfForwardedInput struct {
	tfLineSpan
	unused, direct bool
	targets        []tfReportedOpenings
}

// dropForwardedRules removes the open-network findings on an input of a module call if a rule list of the called
// module reports the same opening, or if the module never reads the input. Any other input keeps its
// finding, because nothing else would show the open rule: a module outside the workspace, for example, or one that
// reads the input in a dynamic block.
func (ws *tfWorkspace) dropForwardedRules(in []ports.MisconfigRawFinding, openings map[string]string) []ports.MisconfigRawFinding {
	reported := map[string]tfReportedOpenings{}
	openLines := map[string][]int{}
	for _, f := range in {
		if list, ok := tfReportedList(f); ok {
			key := f.File + "|" + list
			if reported[key] == nil {
				reported[key] = tfReportedOpenings{}
			}
			if opening := openings[tfRowKey(f)]; opening != "" {
				reported[key][tfReportedOpening{f.RuleID, opening}] = true
			}
		}
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			openLines[f.File] = append(openLines[f.File], f.Line)
		}
	}
	if len(ws.skippedCallSites) > 0 {
		reported = nil // a caller was not evaluated, so its rules may be reported nowhere else
	}
	uses := map[string]*tfInputUses{}
	forwarded := map[string][]tfForwardedInput{}
	for _, m := range ws.modules {
		for _, call := range m.calls {
			child, ok := ws.localCallTarget(m, call)
			if !ok {
				continue
			}
			for name, attr := range call.Body.Attributes {
				r := attr.Range()
				if !slices.ContainsFunc(openLines[r.Filename], func(line int) bool { return line >= r.Start.Line && line <= r.End.Line }) {
					continue
				}
				input := tfForwardedInput{tfLineSpan: tfLineSpan{r.Start.Line, r.End.Line}, unused: ws.ignoresInput(child, name, uses, map[string]bool{})}
				if !input.unused && reported != nil {
					ws.collectReportedLists(child, name, true, reported, map[string]bool{}, &input)
				}
				if input.unused || len(input.targets) > 0 {
					forwarded[r.Filename] = append(forwarded[r.Filename], input)
				}
			}
		}
	}
	return slices.DeleteFunc(in, func(f ports.MisconfigRawFinding) bool {
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			opening := openings[tfRowKey(f)]
			return slices.ContainsFunc(forwarded[f.File], func(s tfForwardedInput) bool {
				if f.Line < s.start || f.Line > s.end {
					return false
				}
				if s.unused {
					return true
				}
				// Generic arguments have no list attribution. Only a whole-value
				// passthrough can establish that the child consumed their entire list.
				if opening == "" {
					return s.direct
				}
				return slices.ContainsFunc(s.targets, func(list tfReportedOpenings) bool { return list[tfReportedOpening{f.RuleID, opening}] })
			})
		}
		return false
	})
}

// collectReportedLists follows each forwarding edge once per mode, retaining
// references to the reported sets rather than copying a child list per caller.
func (ws *tfWorkspace) collectReportedLists(dir, name string, direct bool, reported map[string]tfReportedOpenings, seen map[string]bool, input *tfForwardedInput) {
	key := dir + "|" + name
	if direct {
		key += "|direct"
	}
	if seen[key] {
		return
	}
	seen[key] = true
	whole := func(expr hcl.Expression, src *tfSource) bool {
		// A direct JSON reference is a single interpolation, not a native traversal.
		if src != nil && src.json {
			raw, err := strconv.Unquote(string(expr.Range().SliceBytes(src.data)))
			return err == nil && strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") && strings.TrimSpace(raw[2:len(raw)-1]) == "var."+name
		}

		t, d := hcl.AbsTraversalForExpr(expr)
		return !d.HasErrors() && len(t) == 2
	}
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
				target := reported[src.rel+"|"+blk.Labels[0]+"."+blk.Labels[1]+"|"+list]
				if tfRuleListNames[list] && target != nil && reads(attr.Expr) {
					input.targets = append(input.targets, target)
					input.direct = input.direct || direct && whole(attr.Expr, src)
				}
			}
		}
	}
	for _, call := range m.calls {
		child, ok := ws.localCallTarget(m, call)
		if !ok {
			continue
		}
		for arg, attr := range call.Body.Attributes {
			if reads(attr.Expr) {
				ws.collectReportedLists(child, arg, direct && whole(attr.Expr, nil), reported, seen, input)
			}
		}
	}
}

// tfInputUses says how a module uses its variables.
type tfInputUses struct {
	read    map[string]bool // the variables read anywhere but in the input of a local module
	unknown bool            // some code of the module was not read, or it reads a variable that cannot be named
	passed  map[string][]tfPassedInput
}

// tfPassedInput is an input of a local module that takes a variable of its caller.
type tfPassedInput struct{ dir, name string }

// ignoresInput says whether the module dir declares the input name and provably never reads it, directly or through
// the modules it passes the input to.
func (ws *tfWorkspace) ignoresInput(dir, name string, uses map[string]*tfInputUses, seen map[string]bool) bool {
	if seen[dir+"|"+name] {
		return true
	}
	seen[dir+"|"+name] = true
	u, ok := uses[dir]
	if !ok {
		u = ws.inputUses(dir)
		uses[dir] = u
	}
	if u.unknown || u.read[name] || !ws.modules[dir].declaredVars[name] {
		return false
	}
	return !slices.ContainsFunc(u.passed[name], func(p tfPassedInput) bool { return !ws.ignoresInput(p.dir, p.name, uses, seen) })
}

// inputUses walks the code of a module once.
func (ws *tfWorkspace) inputUses(dir string) *tfInputUses {
	u := &tfInputUses{read: map[string]bool{}, passed: map[string][]tfPassedInput{}}
	u.unknown = ws.truncated || ws.partial[dir] || slices.ContainsFunc(ws.raw, func(f tfInputFile) bool { return path.Dir(f.rel) == dir })
	note := func(t hcl.Traversal, use func(name string)) {
		if t.RootName() != "var" {
			return
		}
		if len(t) > 1 {
			if attr, ok := t[1].(hcl.TraverseAttr); ok {
				use(attr.Name)
				return
			}
		}
		u.unknown = true
	}
	visit := func(node hclsyntax.Node, use func(name string)) {
		_ = hclsyntax.VisitAll(node, func(n hclsyntax.Node) hcl.Diagnostics {
			if ref, ok := n.(*hclsyntax.ScopeTraversalExpr); ok {
				note(ref.Traversal, use)
			}
			return nil
		})
	}
	read := func(name string) { u.read[name] = true }
	m := ws.modules[dir]
	for _, src := range m.sources {
		body, ok := src.file.Body.(*hclsyntax.Body)
		if !ok { // a .tf.json file
			attrs, _ := src.file.Body.JustAttributes()
			for _, attr := range attrs {
				for _, t := range attr.Expr.Variables() {
					note(t, read)
				}
			}
			continue
		}
		for _, blk := range body.Blocks {
			child, local := "", false
			if blk.Type == "module" {
				child, local = ws.localCallTarget(m, blk)
			}
			if !local {
				visit(blk.Body, read)
				continue
			}
			for input, attr := range blk.Body.Attributes {
				visit(attr.Expr, func(name string) { u.passed[name] = append(u.passed[name], tfPassedInput{child, input}) })
			}
			for _, inner := range blk.Body.Blocks {
				visit(inner.Body, read)
			}
		}
	}
	return u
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
