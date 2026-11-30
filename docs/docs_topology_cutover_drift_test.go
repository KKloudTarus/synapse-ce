package docs_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The topology cutover runbook (#1559 section 7) names variables, metrics, Helm values, Terraform
// inputs, units, command flags and log lines that an operator types or greps for during a cutover.
// Each test below extracts one kind of name from the runbook and checks it against the file that
// defines it, so a rename in code fails here instead of during an incident.

const cutoverDoc = "guide/topology-cutover.md"

var (
	codeBlock      = regexp.MustCompile("(?s)```[a-z]*\n(.*?)```")
	backticked     = regexp.MustCompile("`([^`\n]+)`")
	metricRef      = regexp.MustCompile(`\bsynapse_[a-z0-9_]+\b`)
	helmSet        = regexp.MustCompile(`--set(?:-string)?\s+([A-Za-z0-9_.]+)=`)
	helmDotted     = regexp.MustCompile(`^([a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+)(?::\s.*)?$`)
	helmAssign     = regexp.MustCompile(`^([a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+)=\S+$`)
	helmKeyValue   = regexp.MustCompile(`^([a-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)*):\s\S+$`)
	tfVarFlag      = regexp.MustCompile(`-var\s+([a-z_]+)=`)
	tfOutput       = regexp.MustCompile(`output\s+-raw\s+([a-z_]+)`)
	tfName         = regexp.MustCompile(`^(worker_[a-z_]+)(?:\s*=.*)?$`)
	tfDeclaration  = regexp.MustCompile(`(?m)^(variable|output)\s+"([a-z_]+)"`)
	unitRef        = regexp.MustCompile(`\bsynapse-[a-z-]+@?\.(?:service|path)\b`)
	journalUnit    = regexp.MustCompile(`-u\s+(synapse-[a-z-]+)`)
	grepPattern    = regexp.MustCompile(`grep\s+'([^']+)'`)
	binaryCall     = regexp.MustCompile(`(?:^|[\s/])(synapse-[a-z-]+)(?:\s+([a-z][a-z-]*))?((?:\s+-{1,2}[a-z][a-z-]*(?:\s+(?:"[^"]*"|<[^>]*>|[^\s-][^\s]*))?)+)`)
	subcommandCall = regexp.MustCompile(`(?:^|[\s/])(synapse-[a-z-]+)\s+([a-z][a-z-]*)(?:\s|$)`)
	proseFlag      = regexp.MustCompile(`^-([a-z][a-z-]*)$`)
	flagName       = regexp.MustCompile(`\s-{1,2}([a-z][a-z-]*)`)
	leaseRef       = regexp.MustCompile("`<resource>(-[a-z-]+)`")
	fileName       = regexp.MustCompile(`\.(?:env|ya?ml|md|tf|sh|json|go|service|path)$`)
	metricSuffixes = []string{"_bucket", "_count", "_sum"}
)

func cutoverText(t *testing.T) string {
	t.Helper()
	return readFile(t, filepath.Join(repoRoot(t), "docs", cutoverDoc))
}

func codeBlocks(doc string) []string {
	var out []string
	for _, m := range codeBlock.FindAllStringSubmatch(doc, -1) {
		out = append(out, m[1])
	}
	return out
}

func spans(doc string) []string {
	var out []string
	for _, m := range backticked.FindAllStringSubmatch(doc, -1) {
		out = append(out, strings.TrimSpace(m[1]))
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// readTree concatenates every regular file under dir whose name passes keep.
func readTree(t *testing.T, dir string, keep func(path string) bool) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !keep(path) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		b.Write(data)
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return b.String()
}

func anyFile(string) bool { return true }

func TestCutoverRunbookIsPublished(t *testing.T) {
	cfg := loadMkdocs(t, repoRoot(t))
	if !navMarkdownTargets(t, cfg)["topology-cutover.md"] {
		t.Fatal("topology-cutover.md is missing from the mkdocs nav")
	}
}

func TestCutoverRunbookEnvExists(t *testing.T) {
	root := repoRoot(t)
	known := map[string]bool{}
	for name := range productionEnv(t, root) {
		known[name] = true
	}
	// Shell scripts, units, env files, chart templates and Terraform user data read the rest.
	for _, dir := range []string{"packaging", filepath.Join("deploy", "helm", "synapse", "templates"), filepath.Join("deploy", "aws", "staging")} {
		for _, name := range envRef.FindAllString(readTree(t, filepath.Join(root, dir), anyFile), -1) {
			known[name] = true
		}
	}
	missing := map[string]bool{}
	for _, name := range envRef.FindAllString(cutoverText(t), -1) {
		if !known[name] {
			missing[name] = true
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s names variables nothing reads: %v", cutoverDoc, sortedKeys(missing))
	}
}

func TestCutoverRunbookMetricsExist(t *testing.T) {
	root := repoRoot(t)
	known := registeredMetricNames(t, root)
	if !known["synapse_worker_singleton_leader"] || !known["synapse_job_queue_queued"] {
		t.Fatalf("metric extraction found %d names and misses the worker or queue series; fix registeredMetricNames", len(known))
	}
	missing := map[string]bool{}
	for _, name := range metricRef.FindAllString(cutoverText(t), -1) {
		// A trailing underscore is a family wildcard such as synapse_job_queue_*.
		if known[name] || strings.HasSuffix(name, "_") {
			continue
		}
		base := name
		for _, suffix := range metricSuffixes {
			base = strings.TrimSuffix(base, suffix)
		}
		if !known[base] {
			missing[name] = true
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s names metrics no collector registers: %v", cutoverDoc, sortedKeys(missing))
	}
}

// registeredMetricNames collects metric names from non-test Go code: whole "synapse_*" literals, and
// Opts literals that compose a name from Namespace, Subsystem and Name.
func registeredMetricNames(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		walkProductionGoFiles(t, filepath.Join(root, dir), func(path string) {
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			consts := allStringConsts(file)
			ast.Inspect(file, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.BasicLit:
					if value, ok := stringValue(n, consts); ok && metricRef.MatchString(value) && metricRef.FindString(value) == value {
						out[value] = true
					}
				case *ast.CompositeLit:
					parts := map[string]string{}
					for _, elt := range n.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, ok := kv.Key.(*ast.Ident)
						if !ok || (key.Name != "Namespace" && key.Name != "Subsystem" && key.Name != "Name") {
							continue
						}
						if value, ok := stringValue(kv.Value, consts); ok {
							parts[key.Name] = value
						}
					}
					if parts["Name"] != "" && parts["Namespace"] != "" {
						name := parts["Namespace"]
						if parts["Subsystem"] != "" {
							name += "_" + parts["Subsystem"]
						}
						out[name+"_"+parts["Name"]] = true
					}
				}
				return true
			})
		})
	}
	return out
}

// allStringConsts collects string constants declared anywhere in a file, function bodies included.
func allStringConsts(file *ast.File) map[string]string {
	out := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		gen, ok := node.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			return true
		}
		for _, spec := range gen.Specs {
			valueSpec, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range valueSpec.Names {
				if i < len(valueSpec.Values) {
					if value, ok := stringValue(valueSpec.Values[i], nil); ok {
						out[name.Name] = value
					}
				}
			}
		}
		return true
	})
	return out
}

func stringValue(expr ast.Expr, consts map[string]string) (string, bool) {
	switch v := expr.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(v.Value)
		return s, err == nil
	case *ast.Ident:
		s, ok := consts[v.Name]
		return s, ok
	}
	return "", false
}

func TestCutoverRunbookHelmValuesExist(t *testing.T) {
	root := repoRoot(t)
	var values map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, filepath.Join(root, "deploy", "helm", "synapse", "values.yaml"))), &values); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	doc := cutoverText(t)
	keys := map[string]bool{}
	for _, m := range helmSet.FindAllStringSubmatch(doc, -1) {
		keys[m[1]] = true
	}
	for _, span := range spans(doc) {
		if fileName.MatchString(span) {
			continue // worker.env, values-production.yaml: a file, not a value path
		}
		for _, re := range []*regexp.Regexp{helmDotted, helmKeyValue, helmAssign} {
			if m := re.FindStringSubmatch(span); m != nil {
				if _, top := values[strings.SplitN(m[1], ".", 2)[0]]; top {
					keys[m[1]] = true
				}
			}
		}
	}
	if !keys["singletonOwner"] || !keys["controlImage.digest"] || !keys["api.metrics.enabled"] {
		t.Fatalf("Helm key extraction found %v and misses keys the runbook sets; fix the extractor", sortedKeys(keys))
	}
	missing := map[string]bool{}
	for key := range keys {
		if !valuesHasPath(values, strings.Split(key, ".")) {
			missing[key] = true
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s names Helm values absent from values.yaml: %v", cutoverDoc, sortedKeys(missing))
	}
}

func valuesHasPath(node map[string]any, path []string) bool {
	value, ok := node[path[0]]
	if !ok {
		return false
	}
	if len(path) == 1 {
		return true
	}
	child, ok := value.(map[string]any)
	return ok && valuesHasPath(child, path[1:])
}

func TestCutoverRunbookTerraformNamesExist(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "deploy", "aws", "staging")
	terraform := readTree(t, dir, func(p string) bool { return strings.HasSuffix(p, ".tf") })
	usage := readTree(t, dir, func(p string) bool { return strings.HasSuffix(p, ".tf") && filepath.Base(p) != "variables.tf" })
	declared := map[string]string{}
	for _, m := range tfDeclaration.FindAllStringSubmatch(terraform, -1) {
		declared[m[2]] = m[1]
	}
	doc := cutoverText(t)
	names := map[string]bool{}
	for _, re := range []*regexp.Regexp{tfVarFlag, tfOutput} {
		for _, m := range re.FindAllStringSubmatch(doc, -1) {
			names[m[1]] = true
		}
	}
	for _, span := range spans(doc) {
		if m := tfName.FindStringSubmatch(span); m != nil {
			names[m[1]] = true
		}
	}
	if !names["worker_profile"] || !names["worker_autoscaling_group_name"] {
		t.Fatalf("Terraform extraction found %v; fix the extractor", sortedKeys(names))
	}
	missing := map[string]bool{}
	for name := range names {
		switch declared[name] {
		case "":
			missing[name] = true
		case "variable":
			// A declared variable nothing reads changes nothing when an operator sets it. variables.tf
			// is left out: its validation blocks reference every variable they validate.
			if !strings.Contains(usage, "var."+name) {
				missing[name+" (declared, never used)"] = true
			}
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s names Terraform variables or outputs that deploy/aws/staging does not declare or use: %v", cutoverDoc, sortedKeys(missing))
	}
}

func TestCutoverRunbookUnitsExist(t *testing.T) {
	root := repoRoot(t)
	doc := cutoverText(t)
	units := map[string]bool{}
	for _, name := range unitRef.FindAllString(doc, -1) {
		units[name] = true
	}
	for _, m := range journalUnit.FindAllStringSubmatch(doc, -1) {
		units[m[1]+".service"] = true
	}
	missing := map[string]bool{}
	for unit := range units {
		if _, err := os.Stat(filepath.Join(root, "packaging", "systemd", unit)); err != nil {
			missing[unit] = true
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s names units packaging/systemd does not ship: %v", cutoverDoc, sortedKeys(missing))
	}
}

func TestCutoverRunbookCommandFlagsExist(t *testing.T) {
	root := repoRoot(t)
	checked := 0
	missing := map[string]bool{}
	for _, block := range codeBlocks(cutoverText(t)) {
		for _, line := range strings.Split(block, "\n") {
			for _, m := range binaryCall.FindAllStringSubmatch(line, -1) {
				dir := filepath.Join(root, "cmd", m[1])
				if _, err := os.Stat(dir); err != nil {
					continue // a unit or package name, not a command
				}
				defined := definedFlags(t, dir)
				for _, f := range flagName.FindAllStringSubmatch(m[3], -1) {
					checked++
					if !defined[f[1]] {
						missing[m[1]+" -"+f[1]] = true
					}
				}
			}
		}
	}
	// A flag named in prose, such as `-tenants`, names no command, so it must be defined by one.
	anyCommand := definedFlags(t, filepath.Join(root, "cmd"))
	for _, span := range spans(cutoverText(t)) {
		if m := proseFlag.FindStringSubmatch(span); m != nil {
			checked++
			if !anyCommand[m[1]] {
				missing[span] = true
			}
		}
	}
	if checked == 0 {
		t.Fatal("no command flags extracted; fix the extractor")
	}
	if len(missing) > 0 {
		t.Fatalf("%s passes flags the commands do not define: %v", cutoverDoc, sortedKeys(missing))
	}
}

// TestCutoverRunbookSubcommandsExist: a word after a command in a code block, such as verify-objects, must be
// a string literal of that command's code, so a renamed subcommand fails here.
func TestCutoverRunbookSubcommandsExist(t *testing.T) {
	root := repoRoot(t)
	checked := 0
	missing := map[string]bool{}
	for _, block := range codeBlocks(cutoverText(t)) {
		for _, line := range strings.Split(block, "\n") {
			for _, m := range subcommandCall.FindAllStringSubmatch(line, -1) {
				dir := filepath.Join(root, "cmd", m[1])
				if _, err := os.Stat(dir); err != nil {
					continue
				}
				checked++
				if !strings.Contains(readTree(t, dir, isProductionGo), `"`+m[2]+`"`) {
					missing[m[1]+" "+m[2]] = true
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no subcommands extracted; fix the extractor")
	}
	if len(missing) > 0 {
		t.Fatalf("%s runs subcommands the commands do not define: %v", cutoverDoc, sortedKeys(missing))
	}
}

// TestCutoverRunbookGapsListOnlyOpenWork: a gap closed in code leaves the "Not covered yet" section, and the
// runbook names what closed it, which the other tests check against the code.
func TestCutoverRunbookGapsListOnlyOpenWork(t *testing.T) {
	doc := cutoverText(t)
	start := strings.Index(doc, "## Not covered yet")
	if start < 0 {
		t.Fatal("the runbook has no Not covered yet section")
	}
	open := doc[start:]
	if next := strings.Index(open[len("## "):], "\n## "); next >= 0 {
		open = open[:next+len("## ")]
	}
	for _, closed := range []struct{ stale, closedBy string }{
		{"No command reads back captured source", "synapse-source-backfill verify-objects"},
		{"No command retires an analysis whose local capture is lost", "synapse-source-backfill retire-lost"},
		{"has no Terraform or secret input", "worker_project_source_store"},
		{"does not wait for the control lease", "waiting for the control singleton owner to stop before campaigning"},
		{"do not\n  watch it afterwards", "the control singleton owner took its lease; stopping the API singletons until it stops"},
		{"lets both owners run", "opens only after two consecutive checks find it free"},
	} {
		if strings.Contains(open, closed.stale) {
			t.Errorf("Not covered yet still lists a closed gap: %q", closed.stale)
		}
		if !strings.Contains(doc, closed.closedBy) {
			t.Errorf("the runbook does not name %q, which closed %q", closed.closedBy, closed.stale)
		}
	}
	for _, stale := range []string{"No command marks such an analysis as lost", "A worker under `legacy` does not wait", "opens for\ngood on the first check"} {
		if strings.Contains(doc, stale) {
			t.Errorf("the runbook still describes a closed gap as open: %q", stale)
		}
	}
}

func isProductionGo(path string) bool {
	return strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
}

func TestCutoverRunbookLogLinesExist(t *testing.T) {
	root := repoRoot(t)
	var source strings.Builder
	for _, message := range loggerMessages(t, root) {
		source.WriteString(message)
		source.WriteByte('\n')
	}
	source.WriteString(readTree(t, filepath.Join(root, "packaging", "scripts"), anyFile))
	code := source.String()

	doc := cutoverText(t)
	lines := map[string]bool{}
	for _, m := range grepPattern.FindAllStringSubmatch(doc, -1) {
		if !strings.HasPrefix(m[1], "^") {
			lines[m[1]] = true
		}
	}
	inLogTable := false
	for _, row := range strings.Split(doc, "\n") {
		switch {
		case strings.HasPrefix(row, "| Log line"):
			inLogTable = true
		case !strings.HasPrefix(row, "|"):
			inLogTable = false
		case inLogTable && !strings.HasPrefix(row, "| ---"):
			if m := backticked.FindStringSubmatch(row); m != nil {
				lines[m[1]] = true
			}
		}
	}
	if !lines["launch gate check"] || !lines["no control worker holds the singleton lease"] {
		t.Fatalf("log line extraction found %v; fix the extractor", sortedKeys(lines))
	}
	missing := map[string]bool{}
	for line := range lines {
		if !strings.Contains(code, line) {
			missing[line] = true
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%s greps for log lines no process writes: %v", cutoverDoc, sortedKeys(missing))
	}
}

// loggerNames are the slog methods whose string arguments are log messages.
var loggerNames = map[string]bool{"Debug": true, "Info": true, "Warn": true, "Error": true, "Log": true,
	"DebugContext": true, "InfoContext": true, "WarnContext": true, "ErrorContext": true}

// loggerMessages returns the string literals passed to a logger call in non-test Go code. Comments,
// metric help text and error strings are excluded, so a renamed log message fails the test.
func loggerMessages(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, dir := range []string{"internal", "cmd"} {
		walkProductionGoFiles(t, filepath.Join(root, dir), func(path string) {
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || !loggerNames[sel.Sel.Name] {
					return true
				}
				for _, arg := range call.Args {
					if value, ok := stringValue(arg, nil); ok {
						out = append(out, value)
					}
				}
				return true
			})
		})
	}
	return out
}

// flagDefiners are the flag package calls that define a flag; the *Var forms take the name second.
var flagDefiners = map[string]int{"String": 0, "Bool": 0, "Int": 0, "Int64": 0, "Uint": 0, "Uint64": 0,
	"Float64": 0, "Duration": 0, "Func": 0, "StringVar": 1, "BoolVar": 1, "IntVar": 1, "Int64Var": 1,
	"UintVar": 1, "Uint64Var": 1, "Float64Var": 1, "DurationVar": 1, "Var": 1}

// definedFlags returns the flag names defined by flag package calls in the non-test Go files under dir.
func definedFlags(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	walkProductionGoFiles(t, dir, func(path string) {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		consts := allStringConsts(file)
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			index, ok := flagDefiners[sel.Sel.Name]
			if !ok || len(call.Args) <= index+1 {
				return true
			}
			if name, ok := stringValue(call.Args[index], consts); ok {
				out[name] = true
			}
			return true
		})
	})
	return out
}

func TestCutoverRunbookLeaseNamesExist(t *testing.T) {
	root := repoRoot(t)
	var source strings.Builder
	for _, dir := range []string{"cmd", filepath.Join("internal", "platform", "config")} {
		walkGoFiles(t, filepath.Join(root, dir), false, func(_, content string) { source.WriteString(content) })
	}
	code := source.String()
	found := 0
	for _, m := range leaseRef.FindAllStringSubmatch(cutoverText(t), -1) {
		found++
		if !strings.Contains(code, strconv.Quote(m[1])) {
			t.Errorf("%s names lease suffix %q that no worker or config code builds", cutoverDoc, m[1])
		}
	}
	if found == 0 {
		t.Fatal("no lease names extracted; fix the extractor")
	}
}
