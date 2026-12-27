package misconfig

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"sort"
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

// tfOpenRecord receives what the open-network findings of one pass open.
type tfOpenRecord struct {
	lists    map[string]tfListPort // the findings of the rule lists, by tfRowKey
	openings map[string][]string   // "family|protocol and ports" of every finding, by tfOpeningKey
}

func newTFOpenRecord() *tfOpenRecord {
	return &tfOpenRecord{lists: map[string]tfListPort{}, openings: map[string][]string{}}
}

// tfOpeningKey tells apart the findings of a line that name different openings, such as those of two instances.
func tfOpeningKey(f ports.MisconfigRawFinding) string { return tfRowKey(f) + "|" + f.Description }

// note records what the finding f on text opens. A finding without an attribution stands for all rules of its kind
// that are written as objects on the line.
func (r *tfOpenRecord) note(f ports.MisconfigRawFinding, text string, net *tfNetAttribution) {
	if !tfOpenNetworkRule(f.RuleID) {
		return
	}
	var openings []string
	add := func(line string, specs []tfPortSpec) {
		for _, family := range tfNetFamilies(line) {
			for _, spec := range specs {
				openings = append(openings, family+"|"+spec.effect())
			}
		}
	}
	if net != nil {
		add(text, net.specs)
	} else {
		for _, fields := range tfInlineObjects(text) {
			side, egress := tfInlineAzureSide(fields)
			if side == "" || egress != (f.RuleID == "terraform-open-egress") {
				continue
			}
			var spec tfPortSpec
			for _, field := range fields {
				tfNetReadAttr(&spec, field)
			}
			add(side, []tfPortSpec{spec})
		}
	}
	r.openings[tfOpeningKey(f)] = openings
}

func tfOpenNetworkRule(id string) bool {
	return id == "terraform-open-cidr" || id == "terraform-open-egress" || id == "terraform-azure-nsg-open"
}

// tfOpened is what the open-network findings of all passes open: those that name a rule list by "file|type.name|list",
// and every one by tfRowKey.
type tfOpened struct{ lists, rows map[string]map[string]bool }

// add records the openings of a finding. repeated says that an earlier finding has its row, so it is not reported
// itself and its openings only add to what that row stands for.
func (o tfOpened) add(f ports.MisconfigRawFinding, openings []string, repeated bool) {
	if !tfOpenNetworkRule(f.RuleID) {
		return
	}
	put := func(m map[string]map[string]bool, key, value string) {
		if m[key] == nil {
			m[key] = map[string]bool{}
		}
		m[key][value] = true
	}
	list, listed := tfReportedList(f)
	for _, opening := range openings {
		put(o.rows, tfRowKey(f), opening)
		if listed && !repeated {
			family, _, _ := strings.Cut(opening, "|")
			put(o.lists, f.File+"|"+list, tfListRule(list, f.RuleID)+opening)
			put(o.lists, f.File+"|"+list, tfListRule(list, f.RuleID)+family)
		}
	}
}

// tfListRule is the part of an opening that tells the directions of a list apart. The name of an ingress or egress
// list has the direction, so a caller that does not state one still matches.
func tfListRule(list, rule string) string {
	if strings.HasSuffix(list, "|security_rule") {
		return rule + "|"
	}
	return ""
}

// dropForwardedRules removes an open-network finding on an input of a module call if a rule list of the called module
// takes that input and reports everything the finding opens, or if the module never reads the input. Any other finding
// stays, because nothing else would show the open rule: a module outside the workspace, for example, one that reads
// the input in a dynamic block, or a list with an entry that could not be evaluated.
func (ws *tfWorkspace) dropForwardedRules(in []ports.MisconfigRawFinding, opened tfOpened) []ports.MisconfigRawFinding {
	type input struct {
		tfLineSpan
		child, name string
	}
	inputs := map[string][]input{}
	for _, m := range ws.modules {
		for _, call := range m.calls {
			if child, ok := ws.localCallTarget(m, call); ok {
				for name, attr := range call.Body.Attributes {
					r := attr.Range()
					inputs[r.Filename] = append(inputs[r.Filename], input{tfLineSpan{r.Start.Line, r.End.Line}, child, name})
				}
			}
		}
	}
	// The attributes of a file do not overlap, so one search finds the input a line lies in.
	for _, file := range inputs {
		slices.SortFunc(file, func(a, b input) int { return cmp.Or(a.start-b.start, a.end-b.end) })
	}
	uses := map[string]*tfInputUses{}
	lists := map[[2]string][]tfInputList{}
	return slices.DeleteFunc(in, func(f ports.MisconfigRawFinding) bool {
		if !tfOpenNetworkRule(f.RuleID) {
			return false
		}
		file := inputs[f.File]
		from := sort.Search(len(file), func(i int) bool { return file[i].end >= f.Line })
		to := from
		for to < len(file) && file[to].start <= f.Line {
			to++
		}
		return slices.ContainsFunc(file[from:to], func(i input) bool {
			if ws.ignoresInput(i.child, i.name, uses, map[string]bool{}) {
				return true
			}
			if len(ws.skippedCallSites) > 0 {
				return false // a caller was not evaluated, so its rules may be reported nowhere else
			}
			key := [2]string{i.child, i.name}
			if _, ok := lists[key]; !ok {
				lists[key] = ws.inputLists(i.child, i.name, tfCIDRAttrAssign.MatchString(i.name+" ="), map[string]bool{})
			}
			openings := opened.rows[tfRowKey(f)]
			for opening := range openings {
				family, _, _ := strings.Cut(opening, "|")
				if !slices.ContainsFunc(lists[key], func(l tfInputList) bool {
					reported, rule := opened.lists[l.key], tfListRule(l.key, f.RuleID)
					return reported[rule+opening] || l.ranges && reported[rule+family]
				}) {
					return false
				}
			}
			return len(openings) > 0
		})
	})
}

// tfInputList is a rule list that takes an input of a module, as "file|type.name|list". ranges says that the input is
// only the range of its rules, whose protocol and ports the call does not know, and that every rule takes it as it is.
type tfInputList struct {
	key    string
	ranges bool
}

// inputLists finds the rule lists that take the input name of the module dir, directly or through the modules it calls.
func (ws *tfWorkspace) inputLists(dir, name string, ranges bool, seen map[string]bool) []tfInputList {
	if seen[dir+"|"+name] {
		return nil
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
	// asIs says whether a value takes the input without a function that could leave it unresolved.
	asIs := func(expr hcl.Expression) bool {
		entries := []hclsyntax.Expression{}
		if list, ok := expr.(*hclsyntax.TupleConsExpr); ok {
			entries = list.Exprs
		} else if value, ok := expr.(hclsyntax.Expression); ok {
			entries = append(entries, value)
		} else {
			return false
		}
		return !slices.ContainsFunc(entries, func(e hclsyntax.Expression) bool {
			_, plain := e.(*hclsyntax.ScopeTraversalExpr)
			return !plain && reads(e)
		})
	}
	rulesTakeItAsIs := func(expr hcl.Expression) bool {
		list, ok := expr.(*hclsyntax.TupleConsExpr)
		return ok && !slices.ContainsFunc(list.Exprs, func(e hclsyntax.Expression) bool {
			if !reads(e) {
				return false
			}
			object, ok := e.(*hclsyntax.ObjectConsExpr)
			return !ok || slices.ContainsFunc(object.Items, func(i hclsyntax.ObjectConsItem) bool { return !asIs(i.ValueExpr) })
		})
	}
	var out []tfInputList
	m := ws.modules[dir]
	for _, src := range m.sources {
		content, _, _ := src.file.Body.PartialContent(tfRootSchema)
		for _, blk := range content.Blocks {
			if blk.Type != "resource" || len(blk.Labels) != 2 {
				continue
			}
			attrs, _ := blk.Body.JustAttributes()
			for list, attr := range attrs {
				if tfRuleListNames[list] && reads(attr.Expr) {
					out = append(out, tfInputList{src.rel + "|" + blk.Labels[0] + "." + blk.Labels[1] + "|" + list, ranges && rulesTakeItAsIs(attr.Expr)})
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
			if reads(attr.Expr) {
				out = append(out, ws.inputLists(child, input, ranges && asIs(attr.Expr), seen)...)
			}
		}
	}
	return out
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
