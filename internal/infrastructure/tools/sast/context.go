package sast

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const contextWindow = 120

var routePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:app|router|route)\.(get|post|put|patch|delete|all)\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`\b[A-Za-z_$][\w$]*\.(GET|POST|PUT|PATCH|DELETE|Any)\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`(?i)@(?:app|router|blueprint)\.(get|post|put|patch|delete|route)\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`(?i)@(Get|Post|Put|Patch|Delete|All)\s*\(\s*(?:["']([^"']*)["'])?`),
	regexp.MustCompile(`(?i)@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(\s*)?(?:path\s*=\s*)?["']([^"']+)["']`),
	regexp.MustCompile(`(?i)^\s*@(Query|Mutation|Subscription)\s*\(\s*(?:["']([^"']*)["'])?`),
	regexp.MustCompile(`(?i)\bhttp\.HandleFunc\s*\(\s*["']([^"']+)["']`),
	regexp.MustCompile(`(?i)^\s*(get|post|put|patch|delete)\s+["']([^"']+)["']`),
}

var controllerPrefixPattern = regexp.MustCompile(`(?i)@Controller\s*\(\s*["']([^"']*)["']\s*\)`)
var decoratedParamPattern = regexp.MustCompile(`(?i)@(Query|Param|Body|Args|Arg|Ctx|Context)\s*(?:\([^)]*\))?\s*([A-Za-z_$][\w$]*)`)
var pythonFunctionParamsPattern = regexp.MustCompile(`(?i)^\s*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(([^)]*)\)`)
var springParamPattern = regexp.MustCompile(`(?i)@(RequestParam|PathVariable|RequestBody|RequestPart)\b(?:\([^)]*\))?\s+(?:final\s+)?(?:[\w<>\[\].?,]+\s+)+([A-Za-z_$][\w$]*)`)

type routeContext struct {
	Route      string
	Evidence   string
	Line       int
	Middleware string
}

// maxCallerEvidenceFiles bounds how many other files one caller-evidence walk reads. Memoising the walk
// per enclosing function took a 455-file service from a ten-minute timeout with zero output down to 284
// seconds; the residual cost is that a tree with many distinct sink-holding functions still multiplies
// that walk by the number of functions. 150 keeps the common case whole (most projects are smaller than
// that) and caps the pathological one.
const maxCallerEvidenceFiles = 150

type projectContext struct {
	Files          []projectFile
	Summaries      map[string]functionSummary
	jsServerFiles  map[string]bool
	jsBrowserFiles map[string]bool
	// callerEvidence memoises projectCallerToCurrentWrapperEvidence by the enclosing function it was
	// asked about. Without it that walk runs once per FINDING, and it reads every other file in the
	// project line by line, so a tree with many findings does files x findings x lines of regex work.
	// On a 455-file TypeScript service that was enough to exhaust the ten-minute scan timeout and
	// return nothing at all. Every finding inside one function asks the identical question, so one
	// answer per function is the whole saving. The map is shared because projectContext is copied by
	// value but its maps are not.
	callerEvidence map[string]string
}

type projectFile struct {
	Rel   string
	Lines []string
}

type frameworkSourceParam struct {
	Name     string
	Label    string
	Evidence string
}

var sourceAssignmentPattern = regexp.MustCompile(`(?i)\b(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::=|=)\s*.*(req\.(body|query|params)|request\.(args|form|data|GET|POST)|r\.URL\.Query|FormValue|PostFormValue|c\.(Query|Param|PostForm)|\$_(GET|POST|REQUEST)|params\[|args\.|input\.|context\.(args|params)|ctx\.(args|params)|url\b|filename\b|originalname\b)`)

var assignmentPattern = regexp.MustCompile(`(?i)\b(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::=|=)\s*(.+)$`)

// openArrowBody returns the start of the innermost arrow body still open at the
// line break. Match closing braces from the right so a later block cannot reopen
// a callback whose declarations have already gone out of scope.
func openArrowBody(line string) int {
	var lex jsLexState
	masked := maskQuotedText(lex.codeOnly(line))
	closed := 0
	for i := len(masked) - 1; i >= 0; i-- {
		switch masked[i] {
		case '}':
			closed++
		case '{':
			if closed > 0 {
				closed--
			} else if strings.HasSuffix(strings.TrimRight(masked[:i], " \t\r\f"), "=>") {
				return i + 1
			}
		}
	}
	return 0
}

// assignmentMatch returns the assignmentPattern match for line, or nil when the matched name is a
// keyword argument inside a call (validate(name=debug)) or a default parameter: those bind nothing in
// the enclosing scope. An assignment expression (check(name := value)) still binds the name.
func assignmentMatch(line string) []string {
	// In router.get(..., (req, res) => { const q = req.query, the call's open parenthesis
	// belongs outside the handler. A callback closed on this line keeps its locals to itself.
	if strings.Contains(line, "=>") {
		line = line[openArrowBody(line):]
	}
	loc := assignmentPattern.FindStringSubmatchIndex(line)
	if loc == nil {
		return nil
	}
	masked := maskQuotedText(line)
	depth := 0
	for _, c := range masked[:loc[2]] {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	if depth > 0 && !strings.HasPrefix(strings.TrimLeft(line[loc[3]:], " \t"), ":=") {
		return nil
	}
	m := make([]string, len(loc)/2)
	for i := range m {
		if loc[2*i] >= 0 {
			m[i] = line[loc[2*i]:loc[2*i+1]]
		}
	}
	return m
}

var destructuringAssignmentPattern = regexp.MustCompile(`(?i)\b(?:const|let|var)\s*\{(.+)}\s*=\s*(.+)$`)
var memberAssignmentPattern = regexp.MustCompile(`(?i)\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[['"][^'"]+['"]\]))\s*(?::=|=)\s*(.+)$`)

var functionHeaderPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:export\s+)?async\s+function\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)`),
	regexp.MustCompile(`(?i)\b(?:export\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)`),
	regexp.MustCompile(`(?i)\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(\s*([A-Za-z_$][\w$]*)`),
	regexp.MustCompile(`(?i)\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?([A-Za-z_$][\w$]*)\s*=>`),
}

// assignedResultPattern captures a leading "const r =", "r, err :=" or "Response r =".
var assignedResultPattern = regexp.MustCompile(`^([\w$\s,.:<>\[\]*&?|]*=)[^=>~]`)

// quotedTextPattern matches string literals, and a regular expression literal first, because a quote inside one
// would otherwise pair with the next quote on the line.
var quotedTextPattern = regexp.MustCompile("[(!=,&|?:]\\s*/(?:[^/\\\\[]|\\\\.|\\[(?:[^\\]\\\\]|\\\\.)*\\])+/|\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|`(?:[^`\\\\]|\\\\.)*`")
var interpolationPattern = regexp.MustCompile(`\{[^{}]*\}|\$[A-Za-z_]\w*`)

// labelSuffixPattern matches what follows an object key or a named argument: ":" or a single "=".
var labelSuffixPattern = regexp.MustCompile(`^(?::|=(?:[^=>~]|$))`)

// requestFieldPattern matches the text up to a field name in a direct request read, such as
// "req.query.", `request.args.get("` or "params[:".
var requestFieldPattern = regexp.MustCompile(`(?i)(?:\b(?:req|request|ctx|context|c|r)\.\w[\w.()?]*[.(\[]|\bparams\[:?)["']?$`)

var simpleCallPattern = regexp.MustCompile(`(?i)\b([A-Za-z_$][\w$]*)\s*\(([^)]*)\)`)

var sourceCueTokens = []string{
	"req.body", "req.query", "req.params", "request.args", "request.form", "request.data",
	"request.get", "request.post", "$_GET", "$_POST", "$_REQUEST", "r.url.query", "formvalue", "postformvalue",
	"c.query", "c.param", "c.postform", "@query", "@param", "@body", "@args", "args.", "input.",
	"context.args", "context.params", "ctx.args", "ctx.params", "originalname", "filename", "params[", "localstorage", "url",
}

var sanitizerTokens = []string{
	"sanitize", "escape", "html.escape", "escapehtml", "dompurify", "validator.escape",
	"encodeuricomponent", "path.normalize", "filepath.clean", "safejoin", "realpath",
	"allowlist", "whitelist", "allowedhost", "isprivateip", "zod.", "joi.", "yup.",
	"parseint", "number(", "uuid.validate", "isuuid",
}

func buildProjectContext(ctx context.Context, files []sourceFile) (projectContext, error) {
	jsRuntime, err := buildJSRuntimeContext(ctx, files, maxJSContextEdges)
	if err != nil {
		return projectContext{}, err
	}
	project := projectContext{
		Files:          make([]projectFile, 0, len(files)),
		Summaries:      map[string]functionSummary{},
		callerEvidence: map[string]string{},
		jsServerFiles:  jsRuntime.server,
		jsBrowserFiles: jsRuntime.browser,
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return projectContext{}, err
		}
		lines := f.ContextLines
		if lines == nil {
			lines = sourceContextLines(f.Lines)
		}
		project.Files = append(project.Files, projectFile{Rel: f.Rel, Lines: lines})
		for name, summary := range summarizeLocalFunctions(lines, 1, len(lines)) {
			summary.File = f.Rel
			project.Summaries[name] = summary
		}
	}
	return project, nil
}

func sourceContextLines(lines []string) []string {
	for i, line := range lines {
		if len(line) > maxLineBytes {
			if lines == nil {
				return nil
			}
			out := append([]string(nil), lines...)
			for j := i; j < len(out); j++ {
				if len(out[j]) > maxLineBytes {
					out[j] = ""
				}
			}
			return out
		}
	}
	return lines
}

func enrichAppSecContext(h *ports.SASTRawFinding, lines []string, line int, rel string, project projectContext) {
	start := max(1, line-contextWindow)
	end := min(len(lines), line+contextWindow)
	before := lines[start-1 : line]
	around := lines[start-1 : end]

	routeCtx := nearestRoute(before, start)
	route := routeCtx.Route
	authScope, role, authEvidence, routeMiddleware := inferAuthScope(around, start, routeCtx)
	source, sourceEvidence := inferSource(h.RuleID, h.CWE, around, start)
	sink := inferSink(h.RuleID, h.CWE)
	counter := counterEvidenceSummary(h.RuleID, h.CWE, around)
	flowEvidence, flowConfidence := dataFlowEvidence(around, start, line, source, h.CWE, rel, project)
	if source == "unknown" && (flowConfidence == "cross-file" || flowConfidence == "interprocedural") && strings.Contains(flowEvidence, "request/source") {
		source = "HTTP request input via caller"
		sourceEvidence = "cross-file caller source cue"
	}
	if route == "unknown" && flowConfidence == "cross-file" {
		if callerRoute := routeFromEvidence(flowEvidence); callerRoute != "" {
			route = callerRoute
			routeCtx.Route = callerRoute
			routeCtx.Evidence = "cross-file caller route " + callerRoute
			authScope = "unauthenticated-or-public"
			authEvidence = "cross-file caller route; no auth middleware cue found in bounded caller context"
		}
	}

	h.OWASP2025 = owaspBucket(h.CWE)
	h.EntryPoint = entryPointSummary(route, before)
	h.Source = source
	h.SourceEvidence = sourceEvidence
	h.Sink = sink
	h.SinkEvidence = fmt.Sprintf("line %d: %s", line, sink)
	h.ControlEvidence = routeCtx.Evidence
	h.RouteMiddleware = routeMiddleware
	h.AuthEvidence = authEvidence
	h.Exposure = exposureSummary(authScope, route)
	h.TrustBoundary = trustBoundarySummary(authScope, route, source, sink)
	h.Impact = impactSummary(h.CWE, authScope)
	h.Route = route
	h.AuthScope = authScope
	h.RoleCheck = role
	h.DataFlow = dataflowSummary(source, sink, route)
	h.DataFlowEvidence = flowEvidence
	h.DataFlowConfidence = flowConfidence
	h.Preconditions = preconditionsSummary(authScope, route, source, h.CWE)
	ctx := ruleContext{
		RuleID:         h.RuleID,
		CWE:            h.CWE,
		Route:          route,
		Source:         source,
		Counter:        counter,
		FlowConfidence: flowConfidence,
		Rel:            rel,
		Lines:          around,
	}
	if reason := staticFalsePositiveReason(ctx); reason != "" {
		counter = "static false-positive counter-pattern: " + reason
		ctx.Counter = counter
	}
	h.CounterEvidence = counter
	h.ValidationRubric = validationRubric(route, source, sink, authScope, h.Exposure, counter, flowConfidence)
	h.ValidationMethod = "static-code-understanding"
	h.ValidationDisposition = validationDisposition(ctx)
	if h.ValidationDisposition == "false-positive-static" {
		h.Exploitability = "not exploitable in static triage: " + strings.TrimPrefix(counter, "static false-positive counter-pattern: ")
		h.AttackPath = "No attack path: deterministic framework/context counter-pattern closes this as a static false positive."
		h.Confidence = "low"
		h.SeverityRationale = "Closed as a static false positive by deterministic counter-pattern evidence; do not promote unless a human reopens it with new evidence."
	} else {
		h.Exploitability = exploitabilitySummary(authScope, route, source, sink, flowConfidence)
		h.AttackPath = attackPathSummary(h.CWE, authScope, route, source, sink)
		h.Confidence = confidenceSummary(route, source, sink, authScope, counter, flowConfidence)
		h.SeverityRationale = severityRationale(h.CWE, string(h.Severity), authScope, source, route, counter, flowConfidence)
	}
}

func nearestRoute(lines []string, firstLine int) routeContext {
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if commentOnlyLine(line) {
			continue
		}
		for _, re := range routePatterns {
			if m := re.FindStringSubmatch(line); len(m) > 0 {
				method, path := routeMethodPath(m)
				if method != "" {
					r := routeLabel(method, path, lines[:i+1])
					return routeContext{
						Route:      r,
						Evidence:   fmt.Sprintf("line %d: route %s", firstLine+i, r),
						Line:       firstLine + i,
						Middleware: routeLevelMiddlewareEvidence(line, firstLine+i),
					}
				}
				if path != "" {
					r := normalizeRoutePath(path)
					return routeContext{
						Route:      r,
						Evidence:   fmt.Sprintf("line %d: route %s", firstLine+i, r),
						Line:       firstLine + i,
						Middleware: routeLevelMiddlewareEvidence(line, firstLine+i),
					}
				}
			}
		}
	}
	return routeContext{Route: "unknown", Evidence: "not identified in bounded local context"}
}

func routeMethodPath(m []string) (method, path string) {
	if len(m) == 2 {
		return "", m[1]
	}
	if len(m) >= 3 {
		return m[1], m[2]
	}
	return "", ""
}

func routeLabel(method, path string, prior []string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	path = normalizeRoutePath(path)
	if method == "QUERY" || method == "MUTATION" || method == "SUBSCRIPTION" {
		if path == "/" {
			return "GRAPHQL " + method
		}
		return "GRAPHQL " + method + " " + strings.TrimPrefix(path, "/")
	}
	prefix := nearestControllerPrefix(prior)
	if prefix != "" {
		path = joinRoutePath(prefix, path)
	}
	return method + " " + path
}

func nearestControllerPrefix(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if m := controllerPrefixPattern.FindStringSubmatch(strings.TrimSpace(lines[i])); len(m) >= 2 {
			return normalizeRoutePath(m[1])
		}
	}
	return ""
}

func normalizeRoutePath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func joinRoutePath(prefix, path string) string {
	prefix = strings.TrimSuffix(normalizeRoutePath(prefix), "/")
	path = normalizeRoutePath(path)
	if path == "/" {
		return prefix
	}
	return prefix + path
}

func inferAuthScope(lines []string, firstLine int, route routeContext) (scope, role, authEvidence, middleware string) {
	if route.Middleware != "" {
		scope, role = authScopeForMiddleware(route.Middleware)
		return scope, role, route.Middleware, route.Middleware
	}
	if inherited := inheritedMiddlewareEvidence(lines, firstLine, route.Line); inherited != "" {
		scope, role = authScopeForMiddleware(inherited)
		return scope, role, inherited, inherited
	}
	text := strings.ToLower(strings.Join(lines, "\n"))
	switch {
	case strings.Contains(text, "requireadmin") || strings.Contains(text, "adminonly") ||
		strings.Contains(text, "role === 'admin'") || strings.Contains(text, `role == "admin"`) ||
		strings.Contains(text, "hasrole(\"admin") || strings.Contains(text, "has_role(\"admin"):
		return "role-scoped", "admin", "bounded context contains admin/role authorization cue", ""
	case strings.Contains(text, "authorize(") || strings.Contains(text, "requirepermission") ||
		strings.Contains(text, "permission") || strings.Contains(text, "can("):
		return "role-scoped", nearestCue(lines, []string{"authorize", "permission", "can("}), "bounded context contains permission/authorization cue", ""
	case strings.Contains(text, "requireauth") || strings.Contains(text, "authenticate") ||
		strings.Contains(text, "passport.authenticate") || strings.Contains(text, "jwtauth") ||
		strings.Contains(text, "login_required") || strings.Contains(text, "@preauthorize") ||
		strings.Contains(text, "is_authenticated") || strings.Contains(text, "authmiddleware"):
		return "authenticated", nearestCue(lines, []string{"requireAuth", "authenticate", "login_required", "PreAuthorize", "auth"}), "bounded context contains authentication middleware/check cue", ""
	case route.Route != "unknown":
		return "unauthenticated-or-public", "", "no auth middleware cue found in bounded route context", ""
	default:
		return "unknown", "", "authorization context not identified in bounded local context", ""
	}
}

func routeLevelMiddlewareEvidence(line string, lineNo int) string {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "requireadmin") || strings.Contains(lower, "adminonly") ||
		strings.Contains(lower, "requirepermission") || strings.Contains(lower, "authorize(") ||
		strings.Contains(lower, "permission") || strings.Contains(lower, "can("):
		return fmt.Sprintf("line %d: route-level role/permission middleware cue", lineNo)
	case strings.Contains(lower, "requireauth") || strings.Contains(lower, "authenticate") ||
		strings.Contains(lower, "passport.authenticate") || strings.Contains(lower, "jwtauth") ||
		strings.Contains(lower, "authmiddleware") || strings.Contains(lower, "login_required") ||
		strings.Contains(lower, "is_authenticated") || strings.Contains(lower, "@preauthorize"):
		return fmt.Sprintf("line %d: route-level authenticated middleware cue", lineNo)
	default:
		return ""
	}
}

func inheritedMiddlewareEvidence(lines []string, firstLine, routeLine int) string {
	for i := len(lines) - 1; i >= 0; i-- {
		lineNo := firstLine + i
		if routeLine > 0 && lineNo >= routeLine {
			continue
		}
		line := strings.TrimSpace(lines[i])
		if commentOnlyLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		if !(strings.Contains(lower, ".use(") || strings.Contains(lower, "use ")) {
			continue
		}
		if strings.Contains(lower, "requireadmin") || strings.Contains(lower, "adminonly") ||
			strings.Contains(lower, "requirepermission") || strings.Contains(lower, "authorize(") ||
			strings.Contains(lower, "permission") || strings.Contains(lower, "can(") {
			return fmt.Sprintf("line %d: inherited role/permission middleware cue", lineNo)
		}
		if strings.Contains(lower, "requireauth") || strings.Contains(lower, "authenticate") ||
			strings.Contains(lower, "passport.authenticate") || strings.Contains(lower, "jwtauth") ||
			strings.Contains(lower, "authmiddleware") || strings.Contains(lower, "login_required") ||
			strings.Contains(lower, "is_authenticated") {
			return fmt.Sprintf("line %d: inherited authenticated middleware cue", lineNo)
		}
	}
	return ""
}

func authScopeForMiddleware(evidence string) (scope, role string) {
	lower := strings.ToLower(evidence)
	if strings.Contains(lower, "role/permission") {
		return "role-scoped", "middleware-protected"
	}
	return "authenticated", ""
}

func exposureSummary(authScope, route string) string {
	switch authScope {
	case "unauthenticated-or-public":
		return "public-or-unauthenticated application route"
	case "authenticated":
		return "authenticated application route"
	case "role-scoped":
		return "role-scoped application route"
	case "unknown":
		if route == "unknown" {
			return "unknown exposure; route not identified"
		}
	}
	return "unknown exposure; authorization context unresolved"
}

func nearestCue(lines []string, needles []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		lower := strings.ToLower(lines[i])
		for _, n := range needles {
			if strings.Contains(lower, strings.ToLower(n)) {
				return "bounded context authorization cue"
			}
		}
	}
	return ""
}

func inferSource(ruleID, cwe string, lines []string, firstLine int) (source, evidence string) {
	for i, raw := range lines {
		if label, ok := decoratedSourceLabel(raw); ok {
			return label, fmt.Sprintf("line %d: %s cue", firstLine+i, label)
		}
		if params := frameworkSourceParamsAt(lines, i, firstLine); len(params) > 0 {
			return params[0].Label, params[0].Evidence
		}
	}
	cues := []struct {
		token string
		label string
	}{
		{"req.body", "HTTP request body"},
		{"req.query", "HTTP query parameter"},
		{"req.params", "HTTP route parameter"},
		{"request.args", "HTTP query parameter"},
		{"request.form", "HTTP form body"},
		{"request.data", "HTTP request body"},
		{"request.get", "HTTP query parameter"},
		{"request.post", "HTTP form body"},
		{"r.url.query", "HTTP query parameter"},
		{"formvalue", "HTTP form/query value"},
		{"postformvalue", "HTTP form body"},
		{"c.query", "HTTP form/query value"},
		{"c.param", "HTTP route parameter"},
		{"c.postform", "HTTP form body"},
		{"args.", "GraphQL/resolver argument"},
		{"input.", "GraphQL/API input object"},
		{"context.args", "GraphQL/resolver context argument"},
		{"ctx.args", "GraphQL/resolver context argument"},
		{"originalname", "multipart filename"},
		{"filename", "filename/path variable"},
		{"params[", "route/query parameter"},
		{"localstorage", "browser storage"},
		{"url", "URL variable"},
	}
	for i, raw := range lines {
		if label := phpSuperglobalSourceLabel(raw); label != "" {
			return label, fmt.Sprintf("line %d: %s cue", firstLine+i, label)
		}
		line := strings.ToLower(raw)
		for _, cue := range cues {
			if strings.Contains(line, cue.token) {
				return cue.label, fmt.Sprintf("line %d: %s cue", firstLine+i, cue.label)
			}
		}
	}
	switch cwe {
	case "CWE-798":
		return "source-code literal", "line-local credential/material literal"
	case "CWE-916", "CWE-327":
		return "password/crypto lifecycle", "line-local crypto/password lifecycle cue"
	case "CWE-79":
		return "stored or rendered user content", "bounded render/content cue"
	}
	if strings.Contains(ruleID, "idor") {
		return "object id parameter", "line-local object id selector cue"
	}
	return "unknown", "not identified in bounded local context"
}

func dataFlowEvidence(lines []string, firstLine, sinkLine int, source, cwe, rel string, project projectContext) (evidence, confidence string) {
	if staticLifecycleCWE(cwe) {
		return "not-applicable: finding is about source/lifecycle material rather than request source-to-sink flow", "not-applicable"
	}
	if len(lines) == 0 {
		return "missing: no bounded context lines available", "missing"
	}
	sinkIdx := sinkLine - firstLine
	if sinkIdx < 0 || sinkIdx >= len(lines) {
		return "context-only: sink line is outside the bounded context window", "context-only"
	}
	if source == "unknown" {
		if ev := callerToCurrentWrapperEvidence(lines, firstLine, sinkIdx); ev != "" {
			return ev, "interprocedural"
		}
		if ev := projectCallerToCurrentWrapperEvidence(lines, firstLine, sinkIdx, rel, project); ev != "" {
			return ev, "cross-file"
		}
		return "missing: attacker-controlled source was not identified", "missing"
	}
	sinkText := lines[sinkIdx]
	for _, token := range sourceCueTokens {
		if directSourceCueInSink(token, sinkText) {
			return fmt.Sprintf("direct: sink line %d contains %s", sinkLine, source), "direct"
		}
	}
	if sanitizes(sinkText) {
		return fmt.Sprintf("sanitized: sink line %d contains sanitizer/validator cue near %s", sinkLine, source), "sanitized"
	}
	jsRequest := cwe == "CWE-918" && jsExts[sastSourceExt(rel)]
	if ev, conf := propagatedDataFlowEvidence(lines, firstLine, sinkIdx, project.Summaries, jsRequest); ev != "" {
		return ev, conf
	}
	if ev := callerToCurrentWrapperEvidence(lines, firstLine, sinkIdx); ev != "" {
		return ev, "interprocedural"
	}
	if ev := projectCallerToCurrentWrapperEvidence(lines, firstLine, sinkIdx, rel, project); ev != "" {
		return ev, "cross-file"
	}
	for i := 0; i <= sinkIdx; i++ {
		raw := lines[i]
		m := sourceAssignmentPattern.FindStringSubmatch(raw)
		if len(m) < 2 {
			continue
		}
		v := strings.TrimSpace(m[1])
		if v == "" {
			continue
		}
		if variableUsedInLine(v, lines[sinkIdx]) {
			return fmt.Sprintf("variable-derived: %s assigned from request/source at line %d and used at sink line %d", v, firstLine+i, sinkLine), "variable-derived"
		}
	}
	return "context-only: source and sink are both present in bounded local context, but no same-line or variable-use proof was found", "context-only"
}

func callerToCurrentWrapperEvidence(lines []string, firstLine, sinkIdx int) string {
	wrapper, ok := enclosingFunction(lines, firstLine, sinkIdx)
	if !ok || !wrapper.Sinkish {
		return ""
	}
	tainted := map[string]taintState{}
	sanitized := map[string]taintState{}
	for i := sinkIdx + 1; i < len(lines); i++ {
		lineNo := firstLine + i
		raw := lines[i]
		line := strings.TrimSpace(raw)
		if commentOnlyLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		for _, param := range decoratedSourceParams(line) {
			if _, exists := tainted[param]; !exists {
				tainted[param] = taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-decorated-source@%d", param, lineNo)}}
			}
		}
		for _, param := range frameworkSourceParamsAt(lines, i, firstLine) {
			if _, exists := tainted[param.Name]; !exists {
				tainted[param.Name] = taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-framework-source@%d", param.Name, lineNo)}}
			}
		}
		if calledWithVariable(wrapper.Name, raw, sanitized) {
			return fmt.Sprintf("sanitized: source reaches sink wrapper %s defined at line %d through caller line %d after sanitizer/validator cue", wrapper.Name, wrapper.Line, lineNo)
		}
		if v, st, ok := calledWithTaintedVariable(wrapper.Name, raw, tainted); ok {
			return fmt.Sprintf("interprocedural: %s assigned from request/source at line %d reaches sink wrapper %s defined at line %d through caller line %d; path=%s", v, st.SourceLine, wrapper.Name, wrapper.Line, lineNo, strings.Join(st.Steps, " -> "))
		}
		if trackDestructuringTaint(line, lower, lineNo, tainted, sanitized) {
			continue
		}
		if trackMemberTaint(line, lower, lineNo, tainted, sanitized) {
			continue
		}
		m := assignmentMatch(line)
		if len(m) >= 3 {
			lhs := strings.TrimSpace(m[1])
			rhs := strings.TrimSpace(m[2])
			if trackObjectLiteralTaint(lhs, rhs, lines, i, firstLine, len(lines)-1, tainted, sanitized) {
				continue
			}
			if hasSourceCue(lower) {
				st := taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-source@%d", lhs, lineNo)}}
				if sanitizes(lower) {
					sanitized[lhs] = appendStep(st, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
					delete(tainted, lhs)
				} else {
					tainted[lhs] = st
					delete(sanitized, lhs)
				}
				continue
			}
			if v, st, ok := firstVariableUse(sanitized, rhs); ok {
				sanitized[lhs] = appendStep(st, fmt.Sprintf("%s<-sanitized(%s)@%d", lhs, v, lineNo))
				delete(tainted, lhs)
				continue
			}
			if v, st, ok := firstVariableUse(tainted, rhs); ok {
				next := appendStep(st, fmt.Sprintf("%s<-%s@%d", lhs, v, lineNo))
				if sanitizes(lower) {
					sanitized[lhs] = appendStep(next, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
					delete(tainted, lhs)
				} else {
					tainted[lhs] = next
					delete(sanitized, lhs)
				}
				continue
			}
		}
	}
	return ""
}

func projectCallerToCurrentWrapperEvidence(lines []string, firstLine, sinkIdx int, rel string, project projectContext) string {
	wrapper, ok := enclosingFunction(lines, firstLine, sinkIdx)
	if !ok || !wrapper.Sinkish || wrapper.Name == "" {
		return ""
	}
	wrapper.File = rel
	key := rel + "\x00" + wrapper.Name
	if project.callerEvidence != nil {
		if cached, hit := project.callerEvidence[key]; hit {
			return cached
		}
	}
	answer := ""
	// Bounded: the walk reads whole files line by line, and on a large tree the tail of the list is
	// almost never where the caller lives. Stopping early can only make a finding's CONTEXT poorer, never
	// drop the finding itself, because this function enriches an already-produced finding rather than
	// deciding one. That is what makes a bound safe here, where it would not be on a detection path.
	read := 0
	for _, file := range project.Files {
		if file.Rel == rel {
			continue
		}
		if read >= maxCallerEvidenceFiles {
			break
		}
		read++
		if ev := callerEvidenceInFile(wrapper, file); ev != "" {
			answer = ev
			break
		}
	}
	if project.callerEvidence != nil {
		project.callerEvidence[key] = answer
	}
	return answer
}

func callerEvidenceInFile(wrapper functionSummary, file projectFile) string {
	tainted := map[string]taintState{}
	sanitized := map[string]taintState{}
	for i, raw := range file.Lines {
		lineNo := i + 1
		line := strings.TrimSpace(raw)
		if commentOnlyLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		if calledWithVariable(wrapper.Name, raw, sanitized) {
			route := nearestRoute(file.Lines[:i+1], 1).Route
			return fmt.Sprintf("sanitized: source reaches cross-file sink wrapper %s defined at %s:%d through caller %s:%d via route %s after sanitizer/validator cue", wrapper.Name, wrapper.File, wrapper.Line, file.Rel, lineNo, route)
		}
		if v, st, ok := calledWithTaintedVariable(wrapper.Name, raw, tainted); ok {
			route := nearestRoute(file.Lines[:i+1], 1).Route
			return fmt.Sprintf("cross-file: %s assigned from request/source at %s:%d reaches sink wrapper %s defined at %s:%d through caller %s:%d via route %s; path=%s", v, file.Rel, st.SourceLine, wrapper.Name, wrapper.File, wrapper.Line, file.Rel, lineNo, route, strings.Join(st.Steps, " -> "))
		}
		trackTaintAssignment(raw, lower, lineNo, tainted, sanitized)
	}
	return ""
}

func routeFromEvidence(evidence string) string {
	_, after, ok := strings.Cut(evidence, " via route ")
	if !ok {
		return ""
	}
	route, _, _ := strings.Cut(after, ";")
	route = strings.TrimSpace(route)
	if route == "unknown" {
		return ""
	}
	return route
}

func trackTaintAssignment(raw, lower string, lineNo int, tainted, sanitized map[string]taintState) {
	line := strings.TrimSpace(raw)
	if trackDestructuringTaint(line, lower, lineNo, tainted, sanitized) {
		return
	}
	if trackMemberTaint(line, lower, lineNo, tainted, sanitized) {
		return
	}
	m := assignmentMatch(line)
	if len(m) < 3 {
		return
	}
	lhs := strings.TrimSpace(m[1])
	rhs := strings.TrimSpace(m[2])
	if lhs == "" || rhs == "" {
		return
	}
	if trackObjectLiteralTaint(lhs, rhs, []string{line}, 0, lineNo, 0, tainted, sanitized) {
		return
	}
	if hasSourceCue(lower) {
		st := taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-source@%d", lhs, lineNo)}}
		if sanitizes(lower) {
			sanitized[lhs] = appendStep(st, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			delete(tainted, lhs)
		} else {
			tainted[lhs] = st
			delete(sanitized, lhs)
		}
		return
	}
	if v, st, ok := firstVariableUse(sanitized, rhs); ok {
		sanitized[lhs] = appendStep(st, fmt.Sprintf("%s<-sanitized(%s)@%d", lhs, v, lineNo))
		delete(tainted, lhs)
		return
	}
	if v, st, ok := firstVariableUse(tainted, rhs); ok {
		next := appendStep(st, fmt.Sprintf("%s<-%s@%d", lhs, v, lineNo))
		if sanitizes(lower) {
			sanitized[lhs] = appendStep(next, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			delete(tainted, lhs)
		} else {
			tainted[lhs] = next
			delete(sanitized, lhs)
		}
	}
}

func trackDestructuringTaint(line, lower string, lineNo int, tainted, sanitized map[string]taintState) bool {
	m := destructuringAssignmentPattern.FindStringSubmatch(line)
	if len(m) < 3 {
		return false
	}
	lhs := strings.TrimSpace(m[1])
	rhs := strings.TrimSpace(m[2])
	names := destructuredBindingNames(lhs)
	if len(names) == 0 {
		return false
	}
	if hasSourceCue(lower) {
		// Looked up before the loop: a binding added for this line must not become its sibling's parent.
		v, prev, derived := firstCodeUse(tainted, rhs)
		for _, name := range names {
			st := taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-destructured-source@%d", name, lineNo)}}
			if derived {
				st = appendStep(prev, fmt.Sprintf("%s<-destructure(%s)@%d", name, v, lineNo))
			}
			if sanitizes(lower) {
				sanitized[name] = appendStep(st, fmt.Sprintf("%s sanitized@%d", name, lineNo))
				delete(tainted, name)
			} else {
				tainted[name] = st
				delete(sanitized, name)
			}
		}
		return true
	}
	if v, st, ok := firstVariableUse(sanitized, rhs); ok {
		for _, name := range names {
			sanitized[name] = appendStep(st, fmt.Sprintf("%s<-destructure(%s)@%d", name, v, lineNo))
			delete(tainted, name)
		}
		return true
	}
	if v, st, ok := firstVariableUse(tainted, rhs); ok {
		for _, name := range names {
			next := appendStep(st, fmt.Sprintf("%s<-destructure(%s)@%d", name, v, lineNo))
			if sanitizes(lower) {
				sanitized[name] = appendStep(next, fmt.Sprintf("%s sanitized@%d", name, lineNo))
				delete(tainted, name)
			} else {
				tainted[name] = next
				delete(sanitized, name)
			}
		}
		return true
	}
	return false
}

func trackMemberTaint(line, lower string, lineNo int, tainted, sanitized map[string]taintState) bool {
	m := memberAssignmentPattern.FindStringSubmatch(line)
	if len(m) < 3 {
		return false
	}
	lhs := strings.TrimSpace(m[1])
	rhs := strings.TrimSpace(m[2])
	if lhs == "" || rhs == "" {
		return false
	}
	base := accessPathBase(lhs)
	if hasSourceCue(lower) {
		st := taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-member-source@%d", lhs, lineNo)}}
		if v, prev, ok := firstCodeUse(tainted, rhs); ok {
			st = appendStep(prev, fmt.Sprintf("%s<-member(%s)@%d", lhs, v, lineNo))
		}
		if sanitizes(lower) {
			sanitized[lhs] = appendStep(st, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			if base != "" {
				sanitized[base] = appendStep(st, fmt.Sprintf("%s<-container(%s)@%d", base, lhs, lineNo))
			}
			delete(tainted, lhs)
			delete(tainted, base)
		} else {
			tainted[lhs] = st
			if base != "" {
				tainted[base] = appendStep(st, fmt.Sprintf("%s<-container(%s)@%d", base, lhs, lineNo))
			}
			delete(sanitized, lhs)
			delete(sanitized, base)
		}
		return true
	}
	if v, st, ok := firstVariableUse(sanitized, rhs); ok {
		next := appendStep(st, fmt.Sprintf("%s<-member(%s)@%d", lhs, v, lineNo))
		sanitized[lhs] = next
		if base != "" {
			sanitized[base] = appendStep(next, fmt.Sprintf("%s<-container(%s)@%d", base, lhs, lineNo))
		}
		delete(tainted, lhs)
		delete(tainted, base)
		return true
	}
	if v, st, ok := firstVariableUse(tainted, rhs); ok {
		next := appendStep(st, fmt.Sprintf("%s<-member(%s)@%d", lhs, v, lineNo))
		if sanitizes(lower) {
			sanitized[lhs] = appendStep(next, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			if base != "" {
				sanitized[base] = appendStep(next, fmt.Sprintf("%s<-container(%s)@%d", base, lhs, lineNo))
			}
			delete(tainted, lhs)
			delete(tainted, base)
		} else {
			tainted[lhs] = next
			if base != "" {
				tainted[base] = appendStep(next, fmt.Sprintf("%s<-container(%s)@%d", base, lhs, lineNo))
			}
			delete(sanitized, lhs)
			delete(sanitized, base)
		}
		return true
	}
	return false
}

func trackObjectLiteralTaint(lhs, rhs string, lines []string, idx, firstLine, sinkIdx int, tainted, sanitized map[string]taintState) bool {
	if !strings.Contains(rhs, "{") {
		return false
	}
	lineNo := firstLine + idx
	block := objectLiteralBlockText(rhs, lines, idx, sinkIdx)
	if block == "" {
		return false
	}
	lowerBlock := strings.ToLower(block)
	if v, st, ok := firstVariableUse(sanitized, block); ok {
		sanitized[lhs] = appendStep(st, fmt.Sprintf("%s<-object-literal(%s)@%d", lhs, v, lineNo))
		delete(tainted, lhs)
		return true
	}
	if v, st, ok := firstVariableUse(tainted, block); ok {
		next := appendStep(st, fmt.Sprintf("%s<-object-literal(%s)@%d", lhs, v, lineNo))
		if sanitizes(lowerBlock) {
			sanitized[lhs] = appendStep(next, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			delete(tainted, lhs)
		} else {
			tainted[lhs] = next
			delete(sanitized, lhs)
		}
		return true
	}
	if hasSourceCue(lowerBlock) {
		st := taintState{SourceLine: lineNo, LastLine: lineNo, Steps: []string{fmt.Sprintf("%s<-object-literal-source@%d", lhs, lineNo)}}
		if sanitizes(lowerBlock) {
			sanitized[lhs] = appendStep(st, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
			delete(tainted, lhs)
		} else {
			tainted[lhs] = st
			delete(sanitized, lhs)
		}
		return true
	}
	return false
}

func objectLiteralBlockText(rhs string, lines []string, idx, sinkIdx int) string {
	var parts []string
	parts = append(parts, rhs)
	depth := braceDelta(rhs)
	if depth <= 0 {
		return rhs
	}
	limit := min(len(lines)-1, min(sinkIdx, idx+40))
	for j := idx + 1; j <= limit; j++ {
		line := strings.TrimSpace(lines[j])
		if commentOnlyLine(line) {
			continue
		}
		parts = append(parts, line)
		depth += braceDelta(line)
		if depth <= 0 {
			break
		}
	}
	return strings.Join(parts, "\n")
}

func braceDelta(s string) int {
	delta := 0
	inQuote := rune(0)
	escaped := false
	for _, r := range s {
		if escaped {
			escaped = false
			continue
		}
		if inQuote != 0 {
			if r == '\\' {
				escaped = true
				continue
			}
			if r == inQuote {
				inQuote = 0
			}
			continue
		}
		switch r {
		case '\'', '"', '`':
			inQuote = r
		case '{':
			delta++
		case '}':
			delta--
		}
	}
	return delta
}

func destructuredBindingNames(raw string) []string {
	var out []string
	for _, part := range splitTopLevel(raw, ',') {
		name := destructuredBindingName(part)
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

func destructuredBindingName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "{") || strings.Contains(raw, "}") {
		return ""
	}
	if before, _, ok := strings.Cut(raw, "="); ok {
		raw = strings.TrimSpace(before)
	}
	if _, after, ok := strings.Cut(raw, ":"); ok {
		raw = strings.TrimSpace(after)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "[]().") {
		return ""
	}
	for _, r := range raw {
		if !(r == '_' || r == '$' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return ""
		}
	}
	return raw
}

func splitTopLevel(raw string, sep rune) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range raw {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if r == sep && depth == 0 {
				out = append(out, raw[start:i])
				start = i + len(string(r))
			}
		}
	}
	out = append(out, raw[start:])
	return out
}

func accessPathBase(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if before, _, ok := strings.Cut(path, "."); ok {
		return strings.TrimSpace(before)
	}
	if before, _, ok := strings.Cut(path, "["); ok {
		return strings.TrimSpace(before)
	}
	return path
}

func enclosingFunction(lines []string, firstLine, sinkIdx int) (functionSummary, bool) {
	for i := sinkIdx; i >= 0; i-- {
		name, param, ok := parseFunctionHeader(strings.TrimSpace(lines[i]))
		if !ok {
			continue
		}
		bodyStart := i
		bodyEnd := min(len(lines), sinkIdx+1)
		body := strings.ToLower(strings.Join(lines[bodyStart:bodyEnd], "\n"))
		return functionSummary{
			Name:      name,
			Param:     param,
			Line:      firstLine + i,
			Propagate: true,
			Sanitize:  sanitizes(body),
			Sinkish:   sinkishFunctionName(name) || sinkishBody(body),
		}, true
	}
	return functionSummary{}, false
}

func calledWithVariable(fn, line string, vars map[string]taintState) bool {
	_, _, ok := calledWithTaintedVariable(fn, line, vars)
	return ok
}

func calledWithTaintedVariable(fn, line string, vars map[string]taintState) (name string, state taintState, ok bool) {
	for _, m := range simpleCallPattern.FindAllStringSubmatch(line, -1) {
		if len(m) < 3 || !strings.EqualFold(strings.TrimSpace(m[1]), fn) {
			continue
		}
		if v, st, ok := firstVariableUse(vars, m[2]); ok {
			return v, st, true
		}
	}
	return "", taintState{}, false
}

type taintState struct {
	SourceLine int
	LastLine   int
	Steps      []string
}

// propagatedDataFlowEvidence follows request values through lines to the sink line. jsRequest says that the
// sink is a JavaScript request, whose address alone decides where it goes.
func propagatedDataFlowEvidence(lines []string, firstLine, sinkIdx int, projectSummaries map[string]functionSummary, jsRequest bool) (evidence, confidence string) {
	tainted := map[string]taintState{}
	sanitized := map[string]taintState{}
	summaries := summarizeLocalFunctions(lines, firstLine, sinkIdx)
	for name, summary := range projectSummaries {
		if _, exists := summaries[name]; !exists {
			summaries[name] = summary
		}
	}
	for i := 0; i <= sinkIdx; i++ {
		lineNo := firstLine + i
		raw := lines[i]
		line := strings.TrimSpace(raw)
		if commentOnlyLine(line) {
			continue
		}
		lower := strings.ToLower(line)
		for _, param := range decoratedSourceParams(line) {
			// A later handler that declares the same parameter name starts a new definition.
			if st, exists := tainted[param]; !exists || st.SourceLine != lineNo {
				tainted[param] = taintState{
					SourceLine: lineNo,
					LastLine:   lineNo,
					Steps:      []string{fmt.Sprintf("%s<-decorated-source@%d", param, lineNo)},
				}
			}
		}
		for _, param := range frameworkSourceParamsAt(lines, i, firstLine) {
			if st, exists := tainted[param.Name]; !exists || st.SourceLine != lineNo {
				tainted[param.Name] = taintState{
					SourceLine: lineNo,
					LastLine:   lineNo,
					Steps:      []string{fmt.Sprintf("%s<-framework-source@%d", param.Name, lineNo)},
				}
			}
		}
		if trackDestructuringTaint(line, lower, lineNo, tainted, sanitized) {
			continue
		}
		if trackMemberTaint(line, lower, lineNo, tainted, sanitized) {
			continue
		}
		if i == sinkIdx {
			// The assigned variable receives the sink's result; it does not reach the sink. It is only
			// reported when nothing else on the line is tracked, and its guards never count.
			resultOnly := false
			if m := assignedResultPattern.FindStringSubmatch(raw); m != nil {
				value := raw[len(m[1]):]
				_, _, clean := firstVariableUse(sanitized, value)
				_, _, dirty := firstVariableUse(tainted, value)
				if resultOnly = !clean && !dirty; !resultOnly {
					raw = value
				}
			}
			if v, st, ok := firstVariableUse(sanitized, raw); ok {
				return fmt.Sprintf("sanitized: %s reaches sink line %d after sanitizer/validator cue; path=%s", v, lineNo, strings.Join(st.Steps, " -> ")), "sanitized"
			}
			window, address := lines[:i+1], ""
			if jsRequest {
				if expr, text, ok := jsRequestAddress(lines[i]); ok {
					// Without a tracked value in the address, the other values stay the best evidence there is.
					if _, _, ok := firstCodeUse(tainted, expr); ok {
						address = expr
						raw, line = text[len(text)-len(raw):], strings.TrimSpace(text)
						window = append(slices.Clone(lines[:i]), line)
					}
				}
			}
			if v, st, ok := firstVariableUse(tainted, raw); ok && !resultOnly {
				ev := guardedTaintEvidence(window, firstLine, line, tainted, v, st)
				if ev != "" {
					// The line can test one variable and pass another one to the sink.
					rest := uncheckedText(raw)
					open, used := unguardedVariables(window, firstLine, rest, tainted)
					if len(open) == 0 {
						// Another argument can read a checked member of the container that the address comes from.
						if open, _ = unguardedVariables(window, firstLine, address, tainted); len(open) > 0 {
							rest = address
						}
					}
					if len(open) > 0 {
						raw, tainted = rest, open
					}
					if len(open) > 0 || !used && rest != raw {
						ev = ""
					}
				}
				if own := fmt.Sprintf("line %d: ", lineNo); strings.HasPrefix(ev, own) {
					ev = own + clampContext(strings.TrimSpace(lines[i]), 140) // quote the line as written
				}
				if ev != "" {
					return fmt.Sprintf("guarded: %s assigned from request/source at line %d reaches sink line %d after guard cue; guard=%s; path=%s", v, st.SourceLine, lineNo, ev, strings.Join(st.Steps, " -> ")), "guarded"
				}
			}
			if ev, ok := wrapperSinkEvidence(raw, lineNo, tainted, sanitized); ok {
				return ev, "interprocedural"
			}
			if v, st, ok := firstVariableUse(tainted, raw); ok {
				return fmt.Sprintf("propagated: %s assigned from request/source at line %d reaches sink line %d; path=%s", v, st.SourceLine, lineNo, strings.Join(st.Steps, " -> ")), "propagated"
			}
			continue
		}
		m := assignmentMatch(line)
		if len(m) < 3 {
			continue
		}
		lhs := strings.TrimSpace(m[1])
		rhs := strings.TrimSpace(m[2])
		if lhs == "" || rhs == "" {
			continue
		}
		if trackObjectLiteralTaint(lhs, rhs, lines, i, firstLine, sinkIdx, tainted, sanitized) {
			continue
		}
		if hasSourceCue(lower) {
			st := taintState{
				SourceLine: lineNo,
				LastLine:   lineNo,
				Steps:      []string{fmt.Sprintf("%s<-source@%d", lhs, lineNo)},
			}
			// A source cue such as "url" also matches lines that derive from a tainted variable
			// (new URL(target)); keep that variable's lineage so its guards stay attributable.
			if v, prev, ok := firstCodeUse(tainted, rhs); ok {
				st = appendStep(prev, fmt.Sprintf("%s<-%s@%d", lhs, v, lineNo))
			}
			if sanitizes(lower) {
				sanitized[lhs] = appendStep(st, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
				delete(tainted, lhs)
			} else {
				tainted[lhs] = st
				delete(sanitized, lhs)
			}
			continue
		}
		if v, st, ok := firstVariableUse(sanitized, rhs); ok {
			next := appendStep(st, fmt.Sprintf("%s<-sanitized(%s)@%d", lhs, v, lineNo))
			sanitized[lhs] = next
			delete(tainted, lhs)
			continue
		}
		if next, sanitizedFlow, ok := helperCallTaint(lhs, rhs, lineNo, summaries, tainted, sanitized); ok {
			if sanitizedFlow {
				sanitized[lhs] = next
				delete(tainted, lhs)
			} else {
				tainted[lhs] = next
				delete(sanitized, lhs)
			}
			continue
		}
		if v, st, ok := firstVariableUse(tainted, rhs); ok {
			next := appendStep(st, fmt.Sprintf("%s<-%s@%d", lhs, v, lineNo))
			if sanitizes(lower) {
				sanitized[lhs] = appendStep(next, fmt.Sprintf("%s sanitized@%d", lhs, lineNo))
				delete(tainted, lhs)
			} else {
				tainted[lhs] = next
				delete(sanitized, lhs)
			}
		}
	}
	return "", ""
}

// guardedTaintEvidence returns the guard line for the tainted variable whose guard sits closest to
// the sink (the latest line in the window), ties broken by variable name. Only the sink variable
// and the variables it was derived from, or that were derived from it, count. When the sink reads
// members of a container (fetch(q.url)), a guard on that container counts only when it checks one of
// those members or the whole container (validate(q.url), validate(q)), not a sibling (validate(q.debug)).
// Ranging over the map and returning the first hit let Go's randomized iteration order pick the
// reported guard. sinkText is the part of the last line that reaches the sink.
func guardedTaintEvidence(lines []string, firstLine int, sinkText string, tainted map[string]taintState, sinkName string, sink taintState) string {
	// A sink that reads the name only as a member of another value (config.debug) does not use the
	// variable, so no guard on the variable can protect it.
	if variableUsePosition(sinkName, sinkText) >= 0 && codeUsePosition(sinkName, maskQuotedText(sinkText)) < 0 {
		return ""
	}
	sinkProps := memberReads(sinkName, sinkText)
	if len(sinkProps) == 0 {
		sinkProps = nil // the sink reads the whole value
	}
	best, bestIdx, bestName := "", -1, ""
	for v, st := range tainted {
		props := sinkProps
		if v != sinkName {
			switch {
			case sharedDefinition(v, st, sink):
				props = derivationReads(lines, firstLine, v, sink)
			case sharedDefinition(sinkName, st, sink) && membersOverlap(derivationReads(lines, firstLine, sinkName, st), sinkProps):
				props = nil
			default:
				continue
			}
		}
		ev, idx := guardedVariableEvidenceAt(lines, firstLine, v, definitionLine(v, st), props)
		if ev == "" {
			continue
		}
		if idx > bestIdx || (idx == bestIdx && v < bestName) {
			best, bestIdx, bestName = ev, idx, v
		}
	}
	return best
}

// unguardedVariables returns the variables without a guard that text, the sink line without its checks,
// uses, and whether it uses a tracked variable at all.
func unguardedVariables(lines []string, firstLine int, text string, tainted map[string]taintState) (open map[string]taintState, used bool) {
	masked, open := maskQuotedText(text), map[string]taintState{}
	for name, st := range tainted {
		if codeUsePosition(name, masked) < 0 {
			continue
		}
		used = true
		if guardedTaintEvidence(lines, firstLine, text, tainted, name, st) == "" {
			open[name] = st
		}
	}
	return open, used
}

// urlObjectPattern matches the parse call that returns a URL object. Its members describe one value, so
// a check on the host counts for the whole.
var urlObjectPattern = regexp.MustCompile(`(?i)\b(?:URL|urlparse|urlsplit|url\.parse|URI\.parse)\s*\(`)

// derivationReads returns the members of name that the step after its definition in st reads
// (target = q.url, const { url: target } = q): nil when that step uses name whole, and none when the step
// is not known.
func derivationReads(lines []string, firstLine int, name string, st taintState) []string {
	at := slices.IndexFunc(st.Steps, func(step string) bool { return strings.HasPrefix(step, name+"<-") })
	if at < 0 || at+1 >= len(st.Steps) {
		return nil
	}
	lineOf := func(step string) string {
		no, _ := strconv.Atoi(step[strings.LastIndex(step, "@")+1:])
		if no < firstLine || no-firstLine >= len(lines) {
			return ""
		}
		return lines[no-firstLine]
	}
	if urlObjectPattern.MatchString(lineOf(st.Steps[at])) {
		return nil
	}
	if _, source, _ := strings.Cut(st.Steps[at+1], "<-"); codeUsePosition(name, source) < 0 {
		return []string{} // a long path drops steps in the middle, so the member is unknown
	}
	line := lineOf(st.Steps[at+1])
	if reads := memberReads(name, line); len(reads) > 0 {
		return reads
	}
	m := destructuringAssignmentPattern.FindStringSubmatch(line)
	if m == nil || strings.Trim(m[2], " \t;") != name {
		return nil
	}
	bound, _, _ := strings.Cut(st.Steps[at+1], "<-")
	for _, part := range splitTopLevel(m[1], ',') {
		if destructuredBindingName(part) == bound {
			return []string{strings.ToLower(strings.Trim(part[:strings.IndexAny(part+":", ":=")], " \t\"'"))}
		}
	}
	return nil
}

// membersOverlap reports whether two member lists can name the same member; nil is the whole value.
func membersOverlap(a, b []string) bool {
	return a == nil || b == nil || slices.ContainsFunc(a, func(p string) bool { return slices.Contains(b, p) })
}

// sharedDefinition reports whether a and b both passed through the same definition of name. Comparing
// the step, which carries the line, keeps a reused name from linking two unrelated definitions.
func sharedDefinition(name string, a, b taintState) bool {
	for _, step := range a.Steps {
		if strings.HasPrefix(step, name+"<-") && slices.Contains(b.Steps, step) {
			return true
		}
	}
	return false
}

// definitionLine returns the line where st first defines name, so that a guard on an earlier value of
// a reused name does not count. It returns 0, no lower bound, for a container: assigning one more
// member (opts.b = ...) leaves the members that were checked before it unchanged.
func definitionLine(name string, st taintState) int {
	for _, step := range st.Steps {
		if strings.HasPrefix(step, name+"<-") {
			if strings.HasPrefix(step, name+"<-container(") {
				return 0
			}
			line, _ := strconv.Atoi(step[strings.LastIndex(step, "@")+1:])
			return line
		}
	}
	return 0
}

// guardedVariableEvidenceAt returns the last guard on variable, whose value is defined at
// definedAt, and the guard's index in lines, or -1 when there is none.
func guardedVariableEvidenceAt(lines []string, firstLine int, variable string, definedAt int, sinkProps []string) (string, int) {
	if variable == "" {
		return "", -1
	}
	for i := len(lines) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(lines[i])
		if commentOnlyLine(raw) {
			continue
		}
		info := guardConditionInfo(raw)
		code, checked := info.code, info.checked
		defined := firstLine+i >= definedAt
		if !guardUsesVariable(variable, checked, defined) {
			continue
		}
		if !defined && definitionReadsOtherField(lines, firstLine, definedAt, variable) {
			continue
		}
		if info.keyword != "" {
			if !guardConditionEnforces(checked, variable, defined, sinkProps, guardSinkOnTrue(lines, i, info)) {
				continue
			}
		} else if !slices.ContainsFunc(guardOperands(checked), func(operand string) bool {
			return hasGuardCue(strings.ToLower(operand)) && guardUsesVariable(variable, operand, defined) &&
				membersOverlap(memberReads(variable, operand), sinkProps)
		}) {
			continue
		}
		lower := strings.ToLower(code)
		if strings.Contains(lower, "if ") || strings.Contains(lower, "if(") ||
			strings.Contains(lower, "unless ") || strings.Contains(lower, "return") ||
			strings.Contains(lower, "throw") || strings.Contains(lower, "abort") ||
			strings.Contains(lower, "reject") || strings.Contains(lower, "forbidden") {
			if hasGuardCue(lower) {
				return fmt.Sprintf("line %d: %s", firstLine+i, clampContext(raw, 140)), i
			}
		}
	}
	return "", -1
}

// memberReads returns the members of name that line reads (q.url, q?.url, q["url"], q[:url],
// q.get("url"), q.Get("url")): none when line does not use name, and nil when it uses name whole, which
// is bare, indexed by a non-literal, or through another method. A guard on a member checks that member
// only, while a guard on the whole value checks every member.
func memberReads(name, line string) []string {
	props := []string{}
	masked := maskQuotedText(line)
	for i := 0; name != "" && i+len(name) <= len(masked); i++ {
		next := strings.Index(masked[i:], name)
		if next < 0 {
			break
		}
		i += next
		end := i + len(name)
		if i > 0 && (variableIdentifierByte(masked[i-1]) || masked[i-1] == '.') || end < len(masked) && variableIdentifierByte(masked[end]) {
			continue
		}
		m := memberReadPattern.FindStringSubmatch(line[end:])
		if m == nil {
			return nil
		}
		props = append(props, strings.ToLower(m[1]+m[2]+m[3]+m[4]))
	}
	return props
}

// memberReadPattern matches a member read right after a name: .url or ?.url (not a method call),
// ["url"] or ['url'], the Ruby symbol [:url], and .get("url") or .Get("url"), the dictionary and map lookup.
var memberReadPattern = regexp.MustCompile(`^(?:\??\.([A-Za-z_$][\w$]*)\b(?:\s*[^\s(\w$]|\s*$)|\[\s*["']([^"']+)["']\s*\]|\[\s*:(\w+)\s*\]|\.[gG]et\(\s*["']([^"']+)["']\s*[,)])`)

// definitionReadsOtherField reports whether variable, defined at definedAt, is read from a request field
// with another name (url = req.query.other). A guard on req.query.url before that line then checks a
// different value than the one the variable holds.
func definitionReadsOtherField(lines []string, firstLine, definedAt int, variable string) bool {
	idx := definedAt - firstLine
	if idx < 0 || idx >= len(lines) {
		return false
	}
	m := assignmentMatch(strings.TrimSpace(lines[idx]))
	if len(m) < 3 || strings.TrimSpace(m[1]) != variable || !requestAccessPattern.MatchString(m[2]) {
		return false
	}
	lower, name := strings.ToLower(m[2]), strings.ToLower(variable)
	for _, same := range []string{"." + name, "\"" + name + "\"", "'" + name + "'"} {
		if i := strings.Index(lower, same); i >= 0 && (i+len(same) == len(lower) || !variableIdentifierByte(lower[i+len(same)])) {
			return false
		}
	}
	return true
}

var requestAccessPattern = regexp.MustCompile(`(?i)\b(?:req|request|ctx|context|c|r)\.\w`)

// guardUsesVariable reports whether line uses name as a variable that is already defined there, or
// reads the request field of that name (req.query.url for url), which may be checked before name is
// assigned. The same word in an error message or on another object is not a use.
func guardUsesVariable(name, line string, defined bool) bool {
	pos := variableUsePosition(name, line)
	if pos < 0 {
		return false
	}
	return defined && codeUsePosition(name, maskQuotedText(line)) >= 0 || requestFieldPattern.MatchString(line[:pos])
}

// guardConditionKeyword finds the keyword that opens a guard's condition: a leading if, elif, elsif or
// unless, or the postfix form that Python and Ruby put after the rejected statement
// (abort(400) unless ok?(x)).
var guardConditionKeyword = regexp.MustCompile(`(?i)(?:^|[^\w$.])(if|elif|elsif|unless)\b`)

type guardCondition struct {
	code, checked string
	keyword       string
	leading       bool
	inlineBody    bool
	terminator    int
}

// guardLineParts splits a guard line into its code without comments and the expression the guard
// checks. A comment on the guard line or the statement it runs when it rejects the request can name a
// variable without checking it, so only the checked expression says which variable is guarded. A line
// without a condition keyword (the rest of a condition split over two lines) is checked whole.
func guardLineParts(line string) (code, checked string) {
	info := guardConditionInfo(line)
	return info.code, info.checked
}

func guardConditionInfo(line string) guardCondition {
	masked := maskQuotedText(line)
	end := guardCommentStart(masked)
	code, masked := line[:end], masked[:end]
	if block := strings.Index(masked, "/*"); block >= 0 {
		closeAt := strings.Index(masked[block+2:], "*/")
		blank := len(masked) - block
		if closeAt >= 0 {
			blank = closeAt + 4
		}
		code = code[:block] + strings.Repeat(" ", blank) + code[block+blank:]
		masked = masked[:block] + strings.Repeat(" ", blank) + masked[block+blank:]
	}
	info := guardCondition{code: code, checked: code, terminator: -1}
	loc := guardConditionKeyword.FindStringSubmatchIndex(masked)
	if loc == nil {
		return info
	}
	info.keyword = strings.ToLower(masked[loc[2]:loc[3]])
	info.leading = true
	if fields := strings.Fields(masked[:loc[2]]); len(fields) > 0 {
		if last := strings.ToLower(fields[len(fields)-1]); last != "else" && last != "elsif" {
			info.leading = false
		}
	}
	start := loc[3]
	for start < len(masked) && (masked[start] == ' ' || masked[start] == '\t') {
		start++
	}
	if start < len(masked) && masked[start] == '(' {
		if closeAt := matchingParen(masked, start); closeAt >= 0 {
			if !guardConditionContinues(masked[closeAt+1:]) {
				info.checked = code[start : closeAt+1]
				rest := masked[closeAt+1:]
				trimmed := strings.TrimLeft(rest, " \t")
				at := closeAt + 1 + len(rest) - len(trimmed)
				if strings.HasPrefix(trimmed, ":") && !strings.HasPrefix(trimmed, ":=") {
					info.terminator = at
					info.inlineBody = strings.TrimSpace(code[at+1:]) != ""
				} else if strings.HasPrefix(trimmed, "{") {
					// a brace block, checked by its closing line
				} else if trimmed != "" {
					if strings.HasPrefix(strings.ToLower(trimmed), "then") {
						afterThen := code[at+4:]
						info.inlineBody = strings.TrimSpace(afterThen) != ""
					} else {
						info.inlineBody = true
					}
				}
				return info
			}
		}
	}
	depth, ternary := 0, 0
	for i := start; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 && (i+1 >= len(masked) || masked[i+1] != '.' && masked[i+1] != '?') {
				ternary++
			}
		case ':':
			if depth != 0 {
				continue
			}
			if (i+1 < len(masked) && (masked[i+1] == '=' || masked[i+1] == ':')) || i > 0 && masked[i-1] == ':' {
				continue
			}
			if ternary > 0 {
				ternary--
				continue
			}
			if isRubySymbolColon(masked, i) || isNamedArgColon(masked, i) {
				continue
			}
			if info.leading && (info.keyword == "if" || info.keyword == "elif") {
				info.terminator = i
				info.checked = code[start:i]
				info.inlineBody = strings.TrimSpace(code[i+1:]) != ""
				return info
			}
		}
	}
	info.checked = code[start:]
	return info
}

func matchingParen(masked string, start int) int {
	depth := 0
	for i := start; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// guardConditionContinues reports whether what follows a parenthesized group keeps the condition going,
// so ") && validate(x)" is one condition while ") return x" or ") {" just closes it.
func guardConditionContinues(after string) bool {
	rest := strings.TrimLeft(after, " \t")
	if rest == "" {
		return false
	}
	if strings.IndexByte("&|=!<>?./%+^-*~", rest[0]) >= 0 {
		return true
	}
	word := rest
	for i := 0; i < len(word); i++ {
		if !isIdentifierByte(word[i]) {
			word = word[:i]
			break
		}
	}
	switch strings.ToLower(word) {
	case "and", "or", "is", "in", "not":
		return true
	}
	return false
}

func isConditionKeywordWord(word string) bool {
	switch strings.ToLower(word) {
	case "if", "elif", "elsif", "unless", "then", "else", "do", "while", "case", "when",
		"and", "or", "not", "is", "in", "return", "await", "yield":
		return true
	}
	return false
}

// isRubySymbolColon reports whether the ':' at i opens a symbol literal such as ":strict" rather than
// separating a statement or a named argument.
func isRubySymbolColon(masked string, i int) bool {
	if i+1 >= len(masked) || !isIdentifierByte(masked[i+1]) || masked[i+1] == '$' {
		return false
	}
	if i > 0 && (variableIdentifierByte(masked[i-1]) || strings.IndexByte(")]\"'", masked[i-1]) >= 0) {
		return false
	}
	return true
}

// isNamedArgColon reports whether the ':' at i follows an argument label, as in validate(value: x) or
// validate value: x, rather than ending a Python condition or joining a ternary branch.
func isNamedArgColon(masked string, i int) bool {
	if i <= 0 || !variableIdentifierByte(masked[i-1]) {
		return false
	}
	if i+1 < len(masked) && (masked[i+1] == '=' || masked[i+1] == ':') {
		return false
	}
	start := i
	for start > 0 && variableIdentifierByte(masked[start-1]) {
		start--
	}
	if start == i || isConditionKeywordWord(masked[start:i]) {
		return false
	}
	j := start - 1
	for j >= 0 && (masked[j] == ' ' || masked[j] == '\t') {
		j--
	}
	if j < 0 {
		return false
	}
	if masked[j] == '(' || masked[j] == ',' {
		return true
	}
	if !variableIdentifierByte(masked[j]) {
		return false
	}
	end := j + 1
	for j >= 0 && variableIdentifierByte(masked[j]) {
		j--
	}
	return !isConditionKeywordWord(masked[j+1 : end])
}

func isGuardNonSeparatorColon(masked string, i int) bool {
	if i+1 < len(masked) && (masked[i+1] == ':' || masked[i+1] == '=') || i > 0 && masked[i-1] == ':' {
		return true
	}
	return isRubySymbolColon(masked, i) || isNamedArgColon(masked, i)
}

// guardSinkOnTrue reports whether the code guarded by the condition runs when the condition is true.
func guardSinkOnTrue(lines []string, i int, info guardCondition) bool {
	if i >= len(lines)-1 {
		return info.keyword != "unless"
	}
	if !info.leading {
		// The statement before a postfix condition runs when that condition holds; a return or abort
		// there puts the sink after it on the opposite branch.
		return info.keyword == "unless"
	}
	if guardBodyContainsSink(lines, i, info) {
		return info.keyword != "unless"
	}
	return info.keyword == "unless"
}

func guardBodyContainsSink(lines []string, i int, info guardCondition) bool {
	raw := lines[i]
	masked := maskQuotedText(raw)
	depth := braceDelta(masked)
	if depth > 0 {
		for j := i + 1; j < len(lines)-1; j++ {
			line := maskQuotedText(lines[j])
			for k := 0; k < len(line); k++ {
				switch line[k] {
				case '{':
					depth++
				case '}':
					if depth--; depth <= 0 {
						return false
					}
				}
			}
		}
		return depth > 0
	}
	if strings.Contains(masked, "{") || info.inlineBody {
		return false
	}
	if containsTopWord(info.checked, "then") || containsTopWord(info.checked, "do") {
		return false
	}
	base := lineIndent(raw)
	if info.terminator >= 0 {
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j]) == "" {
				continue
			}
			if lineIndent(lines[j]) <= base {
				return false
			}
			if j == len(lines)-1 {
				return true
			}
		}
		return false
	}
	for j := i + 1; j < len(lines); j++ {
		trimmed := strings.TrimSpace(lines[j])
		if (trimmed == "end" || strings.HasPrefix(trimmed, "end ") || strings.HasPrefix(trimmed, "end;")) &&
			lineIndent(lines[j]) <= base {
			return false
		}
		if j == len(lines)-1 {
			return true
		}
	}
	return false
}

func lineIndent(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t"))
}

func containsTopWord(code, word string) bool {
	masked := maskQuotedText(code)
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+len(word) <= len(masked) && strings.EqualFold(masked[i:i+len(word)], word) &&
				(i == 0 || !variableIdentifierByte(masked[i-1]) && masked[i-1] != '.' && masked[i-1] != ':') &&
				(i+len(word) >= len(masked) || !variableIdentifierByte(masked[i+len(word)])) {
				return true
			}
		}
	}
	return false
}

var goGuardNilCheck = regexp.MustCompile(`^([a-zA-Z_]\w*)\s*([!=]=)\s*nil$`)

// A Go if initializer only binds a result. Count validation when the branch
// reaching the sink requires that same result to be nil.
func guardConditionEnforces(checked, variable string, defined bool, sinkProps []string, sinkOnTrue bool) bool {
	clauses := splitGuardClauses(checked)
	if len(clauses) > 1 {
		if name, call, ok := strings.Cut(clauses[0], ":="); ok {
			check := goGuardNilCheck.FindStringSubmatch(guardConditionExpression(clauses[1]))
			if check != nil && check[1] == strings.TrimSpace(name) && (check[2] == "==") == sinkOnTrue {
				validated, _ := guardExprEnforces(call, variable, defined, sinkProps)
				return validated
			}
			clauses = clauses[1:]
		}
		for _, clause := range clauses {
			if guardConditionEnforces(clause, variable, defined, sinkProps, sinkOnTrue) {
				return true
			}
		}
		return false
	}
	expr := guardConditionExpression(checked)
	if strings.TrimSpace(expr) == "" {
		return false
	}
	t, f := guardExprEnforces(expr, variable, defined, sinkProps)
	if sinkOnTrue {
		return t
	}
	return f
}

func splitGuardClauses(code string) []string {
	if !strings.Contains(maskQuotedText(code), "{") {
		return []string{code}
	}
	return splitGuardTop(code, ';')
}

func guardConditionExpression(checked string) string {
	masked := maskQuotedText(checked)
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case '{':
			if depth == 0 {
				return strings.TrimSpace(checked[:i])
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ';':
			if depth == 0 {
				return strings.TrimSpace(checked[:i])
			}
		default:
			if depth != 0 || !isIdentifierByte(masked[i]) || masked[i] == '$' {
				continue
			}
			end := i + 1
			for end < len(masked) && variableIdentifierByte(masked[end]) {
				end++
			}
			if i > 0 && (variableIdentifierByte(masked[i-1]) || masked[i-1] == '.' || masked[i-1] == ':') {
				i = end - 1
				continue
			}
			switch strings.ToLower(masked[i:end]) {
			case "then", "do", "return", "throw", "raise", "abort", "end", "else", "elsif", "elif":
				return strings.TrimSpace(checked[:i])
			}
			i = end - 1
		}
	}
	return strings.TrimSpace(checked)
}

func splitGuardTop(code string, sep byte) []string {
	masked := maskQuotedText(code)
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && masked[i] == sep {
			out = append(out, code[start:i])
			start = i + 1
		}
	}
	out = append(out, code[start:])
	return out
}

func splitGuardLogical(expr, masked, sym, word string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		}
		if depth != 0 {
			continue
		}
		if sym != "" && strings.HasPrefix(masked[i:], sym) {
			out = append(out, expr[start:i])
			i += len(sym) - 1
			start = i + 1
			continue
		}
		if word != "" && i+len(word) <= len(masked) && strings.EqualFold(masked[i:i+len(word)], word) {
			if i > 0 && (variableIdentifierByte(masked[i-1]) || masked[i-1] == '.' || masked[i-1] == ':') {
				continue
			}
			end := i + len(word)
			if end < len(masked) && variableIdentifierByte(masked[end]) {
				continue
			}
			out = append(out, expr[start:i])
			i = end - 1
			start = end
		}
	}
	out = append(out, expr[start:])
	return out
}

// A validator in a ternary arm may be skipped. Ignore nested delimiters,
// namespaced calls and the question mark on Ruby predicates such as ok?(x).
func hasGuardTernary(masked string) bool {
	if !strings.Contains(masked, "?") {
		return false
	}
	depth, question := 0, false
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 && i+1 < len(masked) && masked[i+1] != '.' && masked[i+1] != '?' {
				question = true
			}
		case ':':
			if depth == 0 && question && masked[i-1] != ':' && !strings.HasPrefix(masked[i:], "::") {
				return true
			}
		}
	}
	return false
}

// guardExprEnforces reports whether the true and false branches respectively enforce the check.
func guardExprEnforces(expr, variable string, defined bool, sinkProps []string) (bool, bool) {
	expr = strings.TrimSpace(expr)
	for len(expr) >= 2 && expr[0] == '(' {
		masked := maskQuotedText(expr)
		if matchingParen(masked, 0) != len(masked)-1 {
			break
		}
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	if expr == "" {
		return false, false
	}
	masked := maskQuotedText(expr)
	if hasGuardTernary(masked) {
		return false, false
	}
	if parts := splitGuardLogical(expr, masked, "||", "or"); len(parts) > 1 {
		t, f := true, false
		for _, part := range parts {
			pt, pf := guardExprEnforces(part, variable, defined, sinkProps)
			t = t && pt
			f = f || pf
		}
		return t, f
	}
	if parts := splitGuardLogical(expr, masked, "&&", "and"); len(parts) > 1 {
		t, f := false, true
		for _, part := range parts {
			pt, pf := guardExprEnforces(part, variable, defined, sinkProps)
			t = t || pt
			f = f && pf
		}
		return t, f
	}
	if strings.HasPrefix(expr, "!") && !strings.HasPrefix(expr, "!=") {
		t, f := guardExprEnforces(strings.TrimSpace(expr[1:]), variable, defined, sinkProps)
		return f, t
	}
	if len(expr) > 3 && strings.EqualFold(expr[:3], "not") && strings.IndexByte(" \t(", expr[3]) >= 0 {
		t, f := guardExprEnforces(strings.TrimSpace(expr[3:]), variable, defined, sinkProps)
		return f, t
	}
	lower := strings.ToLower(expr)
	ok := hasGuardCue(lower) && guardUsesVariable(variable, expr, defined) &&
		membersOverlap(memberReads(variable, expr), sinkProps)
	if !ok {
		return false, false
	}
	if isPositiveGuardCue(lower) {
		return true, false
	}
	return true, true
}

// isPositiveGuardCue reports whether the cue enforces a condition that holds true for a safe value,
// as validate(x) and allowedHosts.has(x) do, rather than for a dangerous pattern or destination.
func isPositiveGuardCue(lower string) bool {
	for _, token := range []string{
		"validate", "validator", "allowlist", "whitelist", "allowedhost", "allowedhosts",
		".includes(", ".has(", "safejoin", "startswith(basedir", "filepath.clean", "path.normalize",
		"ownerid", "tenantid", "organizationid", "userid", "permission", "authorize(",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// guardSeparatorPattern matches what stands between the operands of a check, or between a check and the
// code that runs on its result. "?.", "??", a predicate such as ok?(x) and a Ruby block { |x| are no
// separators.
var guardSeparatorPattern = regexp.MustCompile(`(?i)[;}:]|\{(?:\s*\|)?|\?[.?(]?|&&|\|\||\b(?:and|or|if|elsif|unless|while|then|else|do|return|throw|raise)\b`)

// guardOperands splits code into the operands of its checks and the code that runs on their result, so
// that a guard cue counts only for a variable in the same operand. Inside brackets, which can hold an
// object or a callback, only a logical operator separates.
func guardOperands(code string) []string {
	masked := maskQuotedText(code)
	var operands []string
	start, scanned, depth := 0, 0, 0
	for _, loc := range append(guardSeparatorPattern.FindAllStringIndex(masked, -1), []int{len(masked), len(masked)}) {
		if loc[0] > 0 && loc[0] < len(masked) && variableIdentifierByte(masked[loc[0]]) && strings.IndexByte(".:$@", masked[loc[0]-1]) >= 0 {
			continue // a name, such as q.or or q[:and]
		}
		for ; scanned < loc[0]; scanned++ {
			switch masked[scanned] {
			case '(', '[':
				depth++
			case ')', ']':
				depth--
			}
		}
		separator := strings.ToLower(masked[loc[0]:loc[1]])
		if separator == ":" && isGuardNonSeparatorColon(masked, loc[0]) {
			continue
		}
		logical := separator == "&&" || separator == "||" || separator == "and" || separator == "or"
		if !logical && (depth > 0 && separator != "" || len(separator) > 1 && (separator[0] == '?' || separator[0] == '{')) {
			continue
		}
		operands, start = append(operands, code[start:loc[0]]), loc[1]
	}
	return operands
}

// uncheckedText returns line without the operands that check something, or line itself when it is one
// operand (fetch(validate(url))).
func uncheckedText(line string) string {
	code, checked := guardLineParts(line)
	if checked != code {
		code = strings.Replace(code, checked, ";"+checked+";", 1)
	}
	operands := slices.DeleteFunc(guardOperands(code), func(operand string) bool { return strings.TrimSpace(operand) == "" })
	if len(operands) < 2 {
		return line
	}
	return strings.Join(slices.DeleteFunc(operands, func(operand string) bool { return hasGuardCue(strings.ToLower(operand)) }), "; ")
}

// guardCommentStart returns the offset where a trailing comment starts in masked, or len(masked). A
// "//" or "#" counts only after a space or at the start, so a regular expression that ends in an
// escaped slash, a URL scheme and a private member (this.#x) are left alone.
func guardCommentStart(masked string) int {
	for i := 0; i < len(masked); i++ {
		if i > 0 && masked[i-1] != ' ' && masked[i-1] != '\t' {
			continue
		}
		if masked[i] == '#' || strings.HasPrefix(masked[i:], "//") {
			return i
		}
	}
	return len(masked)
}

func hasGuardCue(line string) bool {
	for _, token := range []string{
		"allowlist", "whitelist", "allowedhost", "allowedhosts", ".includes(", ".has(",
		"isprivateip", "privateip", "metadata", "localhost", "127.0.0.1", "169.254.169.254",
		"validate", "validator", ".test(", "regexp", "regex", "matches(",
		"safejoin", "startswith(basedir", "startswith(basedir", "filepath.clean", "path.normalize",
		"ownerid", "tenantid", "organizationid", "userid", "permission", "authorize(",
	} {
		if strings.Contains(line, strings.ToLower(token)) {
			return true
		}
	}
	return false
}

type functionSummary struct {
	Name      string
	Param     string
	File      string
	Line      int
	Propagate bool
	Sanitize  bool
	Sinkish   bool
}

func summarizeLocalFunctions(lines []string, firstLine, sinkIdx int) map[string]functionSummary {
	out := map[string]functionSummary{}
	for i := 0; i < sinkIdx && i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if commentOnlyLine(line) {
			continue
		}
		name, param, ok := parseFunctionHeader(line)
		if !ok {
			continue
		}
		limit := min(len(lines), i+40)
		body := strings.ToLower(strings.Join(lines[i:min(limit, sinkIdx)], "\n"))
		paramLower := strings.ToLower(param)
		if !strings.Contains(body, paramLower) {
			continue
		}
		summary := functionSummary{
			Name:      name,
			Param:     param,
			Line:      firstLine + i,
			Propagate: strings.Contains(body, "return") || strings.Contains(body, "="),
			Sanitize:  sanitizes(body),
			Sinkish:   sinkishFunctionName(name) || sinkishBody(body),
		}
		out[strings.ToLower(name)] = summary
	}
	return out
}

func parseFunctionHeader(line string) (name, param string, ok bool) {
	for _, re := range functionHeaderPatterns {
		if m := re.FindStringSubmatch(line); len(m) >= 3 {
			return strings.TrimSpace(m[1]), strings.TrimSpace(m[2]), true
		}
	}
	return "", "", false
}

func helperCallTaint(lhs, rhs string, lineNo int, summaries map[string]functionSummary, tainted, sanitized map[string]taintState) (taintState, bool, bool) {
	m := simpleCallPattern.FindStringSubmatch(rhs)
	if len(m) < 3 {
		return taintState{}, false, false
	}
	fn := strings.ToLower(strings.TrimSpace(m[1]))
	summary, ok := summaries[fn]
	if !ok || !summary.Propagate {
		return taintState{}, false, false
	}
	args := strings.TrimSpace(m[2])
	if v, st, ok := firstVariableUse(sanitized, args); ok {
		next := appendStep(st, fmt.Sprintf("%s<-helper:%s(%s)@%d", lhs, summary.Name, v, lineNo))
		return appendStep(next, helperSummaryStep(summary)), true, true
	}
	if v, st, ok := firstVariableUse(tainted, args); ok {
		next := appendStep(st, fmt.Sprintf("%s<-helper:%s(%s)@%d", lhs, summary.Name, v, lineNo))
		next = appendStep(next, helperSummaryStep(summary))
		return next, summary.Sanitize, true
	}
	return taintState{}, false, false
}

func helperSummaryStep(summary functionSummary) string {
	if summary.File != "" {
		return fmt.Sprintf("helper:%s summarized@%s:%d", summary.Name, summary.File, summary.Line)
	}
	return fmt.Sprintf("helper:%s summarized@%d", summary.Name, summary.Line)
}

func wrapperSinkEvidence(line string, lineNo int, tainted, sanitized map[string]taintState) (string, bool) {
	for _, m := range simpleCallPattern.FindAllStringSubmatch(line, -1) {
		if len(m) < 3 || !sinkishWrapperName(m[1]) {
			continue
		}
		args := m[2]
		if v, st, ok := firstVariableUse(sanitized, args); ok {
			return fmt.Sprintf("sanitized: %s reaches sink-like wrapper %s at line %d after sanitizer/validator cue; path=%s", v, m[1], lineNo, strings.Join(st.Steps, " -> ")), true
		}
		if v, st, ok := firstVariableUse(tainted, args); ok {
			return fmt.Sprintf("interprocedural: %s assigned from request/source at line %d reaches sink-like wrapper %s at line %d; path=%s", v, st.SourceLine, m[1], lineNo, strings.Join(st.Steps, " -> ")), true
		}
	}
	return "", false
}

func sinkishFunctionName(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{"query", "exec", "execute", "sql", "fetch", "request", "render", "deserialize", "unserialize", "readfile", "writefile", "openfile", "runcommand"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func sinkishWrapperName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "queryrawunsafe", "$queryrawunsafe", "query", "querycontext", "queryrow", "queryrowcontext", "execute", "exec", "execcontext", "fetch", "get", "post", "open", "readfile", "writefile":
		return false
	}
	return sinkishFunctionName(name)
}

func sinkishBody(body string) bool {
	for _, token := range []string{"queryrawunsafe", "cursor.execute", "exec(", "fetch(", "axios.", "requests.", "dangerouslysetinnerhtml", "unserialize", "readfile", "writefile"} {
		if strings.Contains(body, token) {
			return true
		}
	}
	return false
}

func appendStep(st taintState, step string) taintState {
	steps := append([]string{}, st.Steps...)
	steps = append(steps, step)
	if len(steps) > 6 {
		steps = append([]string{steps[0]}, steps[len(steps)-5:]...)
	}
	st.Steps = steps
	return st
}

// firstVariableUse returns the variable from vars that occurs first in line, ties broken by name. A
// use in code wins over a property, key, label or string that only shares a variable's name.
// The order is defined by the line, never by Go's randomized map iteration, so the reported
// variable, source line, steps and guard are the same on every scan of the same input.
func firstVariableUse(vars map[string]taintState, line string) (name string, state taintState, ok bool) {
	if name, state, ok = firstCodeUse(vars, line); ok {
		return name, state, ok
	}
	bestPos := -1
	for v, st := range vars {
		pos := variableUsePosition(v, line)
		if pos < 0 {
			continue
		}
		if !ok || pos < bestPos || (pos == bestPos && v < name) {
			name, state, bestPos, ok = v, st, pos, true
		}
	}
	return name, state, ok
}

// firstCodeUse is firstVariableUse limited to uses that codeUsePosition accepts.
func firstCodeUse(vars map[string]taintState, line string) (name string, state taintState, ok bool) {
	bestPos, masked := -1, ""
	for v, st := range vars {
		if v == "" || !strings.Contains(line, v) {
			continue
		}
		if masked == "" {
			masked = maskQuotedText(line)
		}
		pos := codeUsePosition(v, masked)
		if pos >= 0 && (!ok || pos < bestPos || pos == bestPos && v < name) {
			name, state, bestPos, ok = v, st, pos, true
		}
	}
	return name, state, ok
}

// codeUsePosition returns the byte offset of the first case-sensitive, whole-word use of name in
// masked that is not a property (x.name), an object key or a named argument, or -1.
func codeUsePosition(name, masked string) int {
	for i := 0; name != "" && i+len(name) <= len(masked); i++ {
		next := strings.Index(masked[i:], name)
		if next < 0 {
			return -1
		}
		i += next
		before, after := masked[:i], masked[i+len(name):]
		if before != "" && variableIdentifierByte(before[len(before)-1]) || after != "" && variableIdentifierByte(after[0]) {
			continue
		}
		// "...name" spreads the variable, and PHP joins strings with "." before "$name".
		if strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "..") && name[0] != '$' {
			continue
		}
		before, after = strings.TrimSpace(before), strings.TrimSpace(after)
		// Python binds and uses a name at once in "check(name := value)"; Go only assigns err in "x, err := f()".
		if (before == "" || strings.ContainsAny(before[len(before)-1:], "{,(")) && labelSuffixPattern.MatchString(after) &&
			!(strings.HasSuffix(before, "(") && strings.HasPrefix(after, ":=")) {
			continue
		}
		if idx := i + len(name); idx < len(masked) && masked[idx] == ':' && isNamedArgColon(masked, idx) {
			continue
		}
		return i
	}
	return -1
}

// maskQuotedText overwrites string contents in line, except interpolated expressions, and keeps every
// other byte offset.
func maskQuotedText(line string) string {
	return quotedTextPattern.ReplaceAllStringFunc(line, func(quoted string) string {
		masked := []byte(strings.Repeat(`"`, len(quoted)))
		for _, loc := range interpolationPattern.FindAllStringIndex(quoted, -1) {
			copy(masked[loc[0]:], maskQuotedText(quoted[loc[0]:loc[1]]))
		}
		return string(masked)
	})
}

func hasSourceCue(line string) bool {
	if phpSuperglobalSourceLabel(line) != "" {
		return true
	}
	lower := strings.ToLower(line)
	for _, token := range sourceCueTokens {
		if strings.HasPrefix(token, "$_") {
			continue
		}
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func directSourceCueInSink(token, sinkText string) bool {
	token = strings.TrimSpace(token)
	switch token {
	case "", "url", "filename", "originalname", "localstorage":
		return false
	case "$_GET", "$_POST", "$_REQUEST":
		return strings.Contains(sinkText, token)
	default:
		return strings.Contains(strings.ToLower(sinkText), token)
	}
}

func decoratedSourceParams(line string) []string {
	matches := decoratedParamPattern.FindAllStringSubmatch(line, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) >= 3 {
			out = append(out, strings.TrimSpace(m[2]))
		}
	}
	return out
}

func frameworkSourceParamsAt(lines []string, idx, firstLine int) []frameworkSourceParam {
	if idx < 0 || idx >= len(lines) {
		return nil
	}
	line := strings.TrimSpace(lines[idx])
	if commentOnlyLine(line) {
		return nil
	}
	lineNo := firstLine + idx
	if m := springParamPattern.FindStringSubmatch(line); len(m) >= 3 {
		return []frameworkSourceParam{{
			Name:     strings.TrimSpace(m[2]),
			Label:    springParamLabel(m[1]),
			Evidence: fmt.Sprintf("line %d: %s cue", lineNo, springParamLabel(m[1])),
		}}
	}
	m := pythonFunctionParamsPattern.FindStringSubmatch(line)
	if len(m) < 2 || !hasNearbyRouteDecorator(lines, idx) {
		return nil
	}
	params := splitParams(m[1])
	out := make([]frameworkSourceParam, 0, len(params))
	for _, raw := range params {
		name := pythonParamName(raw)
		if name == "" || ignoredFrameworkParam(name) {
			continue
		}
		out = append(out, frameworkSourceParam{
			Name:     name,
			Label:    "framework route/query parameter",
			Evidence: fmt.Sprintf("line %d: framework route/query parameter cue", lineNo),
		})
	}
	return out
}

func springParamLabel(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "requestparam":
		return "framework query parameter"
	case "pathvariable":
		return "framework route parameter"
	case "requestbody", "requestpart":
		return "framework request body"
	default:
		return "framework request parameter"
	}
}

func hasNearbyRouteDecorator(lines []string, idx int) bool {
	for i := idx - 1; i >= 0 && i >= idx-4; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || commentOnlyLine(line) {
			continue
		}
		for _, re := range routePatterns {
			if re.MatchString(line) {
				return true
			}
		}
	}
	return false
}

func splitParams(raw string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range raw {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, raw[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, raw[start:])
	return out
}

func pythonParamName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if before, _, ok := strings.Cut(raw, "="); ok {
		raw = strings.TrimSpace(before)
	}
	if before, _, ok := strings.Cut(raw, ":"); ok {
		raw = strings.TrimSpace(before)
	}
	raw = strings.TrimPrefix(raw, "*")
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	for _, r := range raw {
		if !(r == '_' || r == '$' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return ""
		}
	}
	return raw
}

func ignoredFrameworkParam(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "self", "cls", "request", "response", "res", "db", "session", "ctx", "context", "current_user", "user":
		return true
	default:
		return false
	}
}

func decoratedSourceLabel(line string) (string, bool) {
	matches := decoratedParamPattern.FindAllStringSubmatch(line, -1)
	if len(matches) == 0 {
		return "", false
	}
	switch strings.ToLower(matches[0][1]) {
	case "query":
		return "framework query parameter", true
	case "param":
		return "framework route parameter", true
	case "body":
		return "framework request body", true
	case "args", "arg":
		return "GraphQL argument", true
	case "ctx", "context":
		return "GraphQL/resolver context", true
	default:
		return "framework decorated parameter", true
	}
}

func sanitizes(line string) bool {
	lower := strings.ToLower(line)
	for _, token := range sanitizerTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func staticLifecycleCWE(cwe string) bool {
	switch cwe {
	case "CWE-798", "CWE-916", "CWE-327", "CWE-614", "CWE-347", "CWE-489", "CWE-942", "CWE-295":
		return true
	default:
		return false
	}
}

func variableUsedInLine(name, line string) bool {
	if name == "" {
		return false
	}
	return variableUsePosition(name, line) >= 0
}

// variableUsePosition returns the byte offset of the first case-insensitive, whole-word use of name
// in line, or -1 when name does not occur. Identifier bytes are ASCII letters, digits, '_' and '$';
// every other byte, including each byte of a non-ASCII rune, is a word boundary (a (?i) regex class
// would also count KELVIN SIGN and LONG S as letters).
func variableUsePosition(name, line string) int {
	if name == "" {
		return -1
	}
	for i, end := 0, len(name); end <= len(line); i, end = i+1, end+1 {
		if i > 0 && variableIdentifierByte(line[i-1]) || end < len(line) && variableIdentifierByte(line[end]) {
			continue
		}
		// Unlike (?i), a fold that changes UTF-8 width (KELVIN SIGN for k) never matches here.
		if strings.EqualFold(line[i:end], name) {
			return i
		}
	}
	return -1
}

func variableIdentifierByte(c byte) bool {
	return c == '$' || isIdentifierByte(c)
}

func inferSink(ruleID, cwe string) string {
	switch cwe {
	case "CWE-89":
		return "SQL execution sink"
	case "CWE-78":
		return "OS command execution sink"
	case "CWE-502":
		return "unsafe deserialization sink"
	case "CWE-918":
		return "server-side outbound request sink"
	case "CWE-79":
		return "HTML/template rendering sink"
	case "CWE-640":
		return "password reset token response/log sink"
	case "CWE-639":
		return "object lookup/update/delete by id"
	case "CWE-22":
		return "filesystem path access sink"
	case "CWE-915":
		return "model create/update assignment sink"
	case "CWE-532":
		return "application log sink"
	case "CWE-347":
		return "JWT signing/verification sink"
	case "CWE-916":
		return "password hashing sink"
	case "CWE-798":
		return "credential material in source"
	default:
		if strings.Contains(ruleID, "sql") {
			return "SQL execution sink"
		}
		return "matched rule sink"
	}
}

func entryPointSummary(route string, lines []string) string {
	if route != "unknown" {
		return route
	}
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if commentOnlyLine(l) {
			continue
		}
		if strings.HasPrefix(l, "func ") || strings.Contains(l, " function ") ||
			strings.HasPrefix(l, "async function ") || strings.HasPrefix(l, "def ") ||
			strings.Contains(l, "=>") {
			return clampContext(l, 160)
		}
	}
	return "unknown"
}

func dataflowSummary(source, sink, route string) string {
	if source == "unknown" {
		return fmt.Sprintf("proof gap: %s is present, but an attacker-controlled source was not identified in the bounded local context", sink)
	}
	if route == "unknown" {
		return fmt.Sprintf("%s -> %s; route/entrypoint not proven in bounded context", source, sink)
	}
	return fmt.Sprintf("%s -> %s via %s", source, sink, route)
}

func validationRubric(route, source, sink, authScope, exposure, counter, flowConfidence string) string {
	items := []string{
		"source=" + presentToken(source != "unknown"),
		"control=" + presentToken(route != "unknown"),
		"sink=" + presentToken(sink != "" && sink != "matched rule sink"),
		"auth=" + authScope,
		"exposure=" + rubricToken(exposure),
		"dataflow=" + flowConfidence,
	}
	if counter != "" && counter != "none observed in bounded local context" {
		items = append(items, "counterevidence=present")
	} else {
		items = append(items, "counterevidence=none_observed")
	}
	return strings.Join(items, "; ")
}

func rubricToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	s = strings.ReplaceAll(s, ";", "")
	if s == "" {
		return "unknown"
	}
	return s
}

func presentToken(ok bool) string {
	if ok {
		return "present"
	}
	return "missing"
}

func trustBoundarySummary(authScope, route, source, sink string) string {
	if route == "unknown" || source == "unknown" {
		return "boundary unknown until entrypoint and attacker-controlled source are proven"
	}
	switch authScope {
	case "unauthenticated-or-public":
		return fmt.Sprintf("internet/client-controlled input crosses into server-side %s", sink)
	case "authenticated":
		return fmt.Sprintf("authenticated user input crosses account/tenant boundary into %s", sink)
	case "role-scoped":
		return fmt.Sprintf("role-scoped user input crosses privilege boundary into %s", sink)
	default:
		return fmt.Sprintf("request-controlled input crosses an unresolved auth boundary into %s", sink)
	}
}

func impactSummary(cwe, authScope string) string {
	switch cwe {
	case "CWE-89":
		return "possible database read/write semantics change; validate data exposure or mutation impact"
	case "CWE-78":
		return "possible server-side command execution; validate command argument control and execution context"
	case "CWE-918":
		return "possible server-side request to internal, metadata, or side-effecting services"
	case "CWE-79":
		return "possible script execution in a victim browser; validate victim role and session/token exposure"
	case "CWE-639":
		return "possible object-level authorization bypass; validate cross-user or cross-tenant object access"
	case "CWE-640":
		return "possible account recovery token exposure; validate token usability and recipient"
	case "CWE-502":
		return "possible object injection or code execution; validate gadget/runtime behavior"
	case "CWE-22":
		return "possible filesystem read/write outside intended base directory"
	case "CWE-915":
		return "possible overwrite of privileged, ownership, or workflow-control fields"
	case "CWE-532":
		return "possible credential or sensitive-data leakage through logs"
	case "CWE-798":
		return "possible reusable secret exposure; validate credential scope and rotation state"
	case "CWE-916", "CWE-327":
		return "possible weak cryptographic protection; validate whether it protects passwords, tokens, or signatures"
	}
	if authScope == "unauthenticated-or-public" {
		return "publicly reachable candidate; validate concrete security impact"
	}
	return "candidate impact requires verifier review"
}

func exploitabilitySummary(authScope, route, source, sink, flowConfidence string) string {
	if source == "unknown" {
		return "candidate only: needs source-to-sink validation before reportable exploitability can be claimed"
	}
	if flowConfidence == "sanitized" {
		return "candidate only: source appears to pass through sanitizer/validator cue before the sink; verifier should confirm whether the control fully neutralizes the CWE"
	}
	if flowConfidence == "guarded" {
		return "candidate only: source appears to pass through a guard/allowlist cue before the sink; verifier should confirm whether the control fully constrains attacker influence"
	}
	if flowConfidence == "context-only" {
		return "candidate only: source and sink are nearby, but direct value flow is not proven in bounded static context"
	}
	if route == "unknown" {
		return "plausible static issue: dangerous source/sink pair exists, but route reachability is unknown"
	}
	switch authScope {
	case "unauthenticated-or-public":
		return "higher likelihood: route appears public and attacker-controlled data reaches a dangerous sink"
	case "authenticated":
		return "requires authenticated user: validate tenant/ownership and role boundaries before severity promotion"
	case "role-scoped":
		return "requires role/permission context: severity depends on whether the allowed role is lower privilege than the impacted asset"
	default:
		return "route-reachable candidate with unknown authorization; validate middleware and deployment exposure"
	}
}

func counterEvidenceSummary(ruleID, cwe string, lines []string) string {
	text := strings.ToLower(strings.Join(lines, "\n"))
	var cues []string
	add := func(label string) {
		for _, existing := range cues {
			if existing == label {
				return
			}
		}
		cues = append(cues, label)
	}
	switch cwe {
	case "CWE-89":
		if strings.Contains(text, "$queryraw`") || strings.Contains(text, "parameterized") ||
			strings.Contains(text, "preparedstatement") || strings.Contains(text, "bindparam") ||
			strings.Contains(text, "where:") && !strings.Contains(ruleID, "raw") {
			add("nearby parameterized-query or ORM-builder cue")
		}
	case "CWE-78":
		if strings.Contains(text, "execfile(") || strings.Contains(text, "spawn(") ||
			strings.Contains(text, "allowlist") || strings.Contains(text, "whitelist") {
			add("nearby argv/allowlist command-execution cue")
		}
	case "CWE-79", "CWE-1336":
		if strings.Contains(text, "dompurify") || strings.Contains(text, "sanitize-html") ||
			strings.Contains(text, "sanitize(") || strings.Contains(text, "escapehtml") ||
			strings.Contains(text, "html.escape") {
			add("nearby HTML sanitization/escaping cue")
		}
	case "CWE-918":
		if strings.Contains(text, "allowlist") || strings.Contains(text, "allowedhost") ||
			strings.Contains(text, "isprivateip") || strings.Contains(text, "block private") ||
			strings.Contains(text, "metadata") && strings.Contains(text, "deny") {
			add("nearby URL allowlist/private-network blocking cue")
		}
	case "CWE-639":
		if strings.Contains(text, "ownerid") || strings.Contains(text, "userid") ||
			strings.Contains(text, "tenantid") || strings.Contains(text, "organizationid") ||
			strings.Contains(text, "where:") && strings.Contains(text, "user.") {
			add("nearby owner/tenant predicate cue")
		}
	case "CWE-22":
		if strings.Contains(text, "path.normalize") || strings.Contains(text, "filepath.clean") ||
			strings.Contains(text, "safejoin") || strings.Contains(text, "realpath") ||
			strings.Contains(text, "startswith(basedir") {
			add("nearby path normalization/base-directory cue")
		}
	case "CWE-915":
		if strings.Contains(text, "pick(") || strings.Contains(text, "omit(") ||
			strings.Contains(text, "whitelist") || strings.Contains(text, "allowlist") ||
			strings.Contains(text, "fillable") {
			add("nearby field allowlist cue")
		}
	case "CWE-640", "CWE-532", "CWE-798":
		if strings.Contains(text, "redact") || strings.Contains(text, "mask") ||
			strings.Contains(text, "secretmanager") || strings.Contains(text, "vault") {
			add("nearby redaction/secret-manager cue")
		}
	case "CWE-347":
		if strings.Contains(text, "rs256") || strings.Contains(text, "es256") ||
			strings.Contains(text, "algorithms") && !strings.Contains(text, "none") {
			add("nearby strong JWT algorithm cue")
		}
	}
	if len(cues) == 0 {
		return "none observed in bounded local context"
	}
	return strings.Join(cues, "; ")
}

type ruleContext struct {
	RuleID         string
	CWE            string
	Route          string
	Source         string
	Counter        string
	FlowConfidence string
	Rel            string
	Lines          []string
}

func validationDisposition(ctx ruleContext) string {
	hasCounter := ctx.Counter != "" && ctx.Counter != "none observed in bounded local context"
	switch {
	case staticFalsePositiveReason(ctx) != "":
		return "false-positive-static"
	case hasCounter:
		return "needs-review-counterevidence"
	case ctx.FlowConfidence == "sanitized":
		return "needs-review-counterevidence"
	case ctx.FlowConfidence == "guarded":
		return "needs-review-counterevidence"
	case ctx.FlowConfidence == "context-only" || ctx.FlowConfidence == "missing":
		return "deferred-proof-gap"
	case ctx.Source == "unknown" || ctx.Route == "unknown":
		return "deferred-proof-gap"
	case needsRuntimeProof(ctx):
		return "needs-runtime-proof"
	default:
		return "reportable-static-candidate"
	}
}

func staticFalsePositiveReason(ctx ruleContext) string {
	text := strings.ToLower(strings.Join(ctx.Lines, "\n"))
	rel := strings.ToLower(ctx.Rel)
	switch ctx.RuleID {
	case "hardcoded-credential":
		if strings.Contains(text, "password") &&
			(strings.Contains(rel, "locales") || strings.Contains(rel, "i18n") || strings.Contains(text, "confirm password") || strings.Contains(text, "forgot password")) {
			return "localized UI label, not credential material"
		}
	case "react-dangerous-html":
		if strings.Contains(text, "application/ld+json") && strings.Contains(text, "json.stringify") {
			return "JSON-LD structured data rendered through JSON.stringify"
		}
	case "reflected-response-write":
		if strings.Contains(text, "res.write") && strings.Contains(text, "data:") && strings.Contains(text, "json.stringify") {
			return "server-sent-event JSON framing, not HTML response rendering"
		}
	case "ssrf-fetch-user-url":
		if strings.Contains(text, "fetch(localuri)") || strings.Contains(text, "await fetch(localuri)") {
			return "client/mobile local URI blob read, not server-side outbound request"
		}
		if strings.Contains(text, `"use client"`) || strings.Contains(text, `'use client'`) {
			return "React/Next client component fetch, not server-side request"
		}
		if strings.Contains(rel, "src\\components") || strings.Contains(rel, "src/components") {
			return "client component fetch candidate, not server-side request"
		}
	}
	return ""
}

func needsRuntimeProof(ctx ruleContext) bool {
	switch ctx.CWE {
	case "CWE-89", "CWE-79", "CWE-918", "CWE-22", "CWE-78":
		switch ctx.FlowConfidence {
		case "direct", "propagated", "interprocedural", "cross-file", "variable-derived":
			return true
		}
	}
	return false
}

func preconditionsSummary(authScope, route, source, cwe string) string {
	var parts []string
	if route == "unknown" {
		parts = append(parts, "prove a reachable application entrypoint")
	}
	if source == "unknown" {
		parts = append(parts, "prove attacker-controlled input reaches this code")
	}
	switch authScope {
	case "authenticated":
		parts = append(parts, "valid authenticated account")
	case "role-scoped":
		parts = append(parts, "account with the observed role/permission")
	case "unknown":
		parts = append(parts, "resolve authorization middleware")
	}
	switch cwe {
	case "CWE-918":
		parts = append(parts, "prove reachable internal/metadata/side-effecting destination")
	case "CWE-79":
		parts = append(parts, "prove rendered content executes in a victim browser context")
	case "CWE-639":
		parts = append(parts, "prove missing owner/tenant predicate on target object")
	case "CWE-502":
		parts = append(parts, "prove untrusted serialized data and exploitable gadget/runtime behavior")
	}
	if len(parts) == 0 {
		return "no extra preconditions visible beyond the candidate source/sink path"
	}
	return strings.Join(parts, "; ")
}

func owaspBucket(cwe string) string {
	switch cwe {
	case "CWE-89", "CWE-78", "CWE-79", "CWE-918", "CWE-502", "CWE-1336":
		if cwe == "CWE-918" {
			return "A01:2025 Broken Access Control"
		}
		return "A05:2025 Injection"
	case "CWE-327", "CWE-916", "CWE-347":
		return "A04:2025 Cryptographic Failures"
	case "CWE-640", "CWE-639", "CWE-862":
		return "A01:2025 Broken Access Control"
	case "CWE-798", "CWE-489", "CWE-614", "CWE-942", "CWE-295":
		return "A02:2025 Security Misconfiguration"
	case "CWE-532":
		return "A09:2025 Security Logging and Alerting Failures"
	case "CWE-22":
		return "A01:2025 Broken Access Control"
	case "CWE-915":
		return "A06:2025 Insecure Design"
	default:
		return "OWASP Top 10:2025 mapping needs review"
	}
}

func severityRationale(cwe, severity, authScope, source, route, counter, flowConfidence string) string {
	base := fmt.Sprintf("Pattern severity is %s for %s.", severity, cwe)
	if counter != "" && counter != "none observed in bounded local context" {
		return base + " Nearby counterevidence was observed, so a verifier should confirm whether it defeats the path before promotion."
	}
	if flowConfidence == "sanitized" {
		return base + " A sanitizer/validator cue appears on the source-to-sink path, so severity should not be promoted until a verifier confirms whether it neutralizes the issue."
	}
	if flowConfidence == "guarded" {
		return base + " A guard/allowlist cue appears before the sink, so severity should not be promoted until a verifier confirms whether it fully constrains attacker control."
	}
	if flowConfidence == "context-only" || flowConfidence == "missing" {
		return base + " Severity should not be promoted until source-to-sink value flow is proven beyond bounded-context proximity."
	}
	if source == "unknown" || route == "unknown" {
		return base + " Severity should not be promoted until entrypoint and attacker-control proof gaps are closed."
	}
	switch authScope {
	case "unauthenticated-or-public":
		return base + " Public/unauthenticated reachability increases likelihood if the static path is correct."
	case "authenticated":
		return base + " Authenticated reachability keeps impact dependent on tenant, ownership, and role boundaries."
	case "role-scoped":
		return base + " Role-scoped reachability requires checking whether the allowed role is lower privilege than the impacted asset."
	default:
		return base + " Authorization is unknown, so severity depends on middleware and deployment exposure."
	}
}

func attackPathSummary(cwe, authScope, route, source, sink string) string {
	if source == "unknown" {
		return "No attack path yet: missing attacker-controlled source proof."
	}
	actor := "an attacker"
	if authScope == "authenticated" {
		actor = "an authenticated user"
	} else if authScope == "role-scoped" {
		actor = "a user with the allowed role"
	}
	surface := route
	if surface == "unknown" {
		surface = "the affected code path"
	}
	switch cwe {
	case "CWE-89":
		return fmt.Sprintf("%s controls input to %s and may alter database query semantics.", actor, surface)
	case "CWE-78":
		return fmt.Sprintf("%s controls input to %s and may influence shell command execution.", actor, surface)
	case "CWE-918":
		return fmt.Sprintf("%s controls a server-side destination through %s and may reach internal or metadata services.", actor, surface)
	case "CWE-79":
		return fmt.Sprintf("%s can influence HTML rendered through %s; impact depends on victim role/session material.", actor, surface)
	case "CWE-639":
		return fmt.Sprintf("%s may swap object identifiers through %s; validate owner/tenant predicates.", actor, surface)
	case "CWE-640":
		return fmt.Sprintf("%s may obtain or expose reset-token material through %s.", actor, surface)
	case "CWE-502":
		return fmt.Sprintf("%s may feed serialized data to %s; impact depends on gadget/runtime behavior.", actor, surface)
	default:
		return fmt.Sprintf("%s reaches %s where %s is present; validate impact and counterevidence.", actor, surface, sink)
	}
}

func confidenceSummary(route, source, sink, authScope, counter, flowConfidence string) string {
	score := 0
	if route != "unknown" {
		score++
	}
	if source != "unknown" {
		score++
	}
	if sink != "" && sink != "matched rule sink" {
		score++
	}
	if authScope != "unknown" {
		score++
	}
	if counter != "" && counter != "none observed in bounded local context" {
		score -= 2
	}
	switch flowConfidence {
	case "direct", "propagated", "interprocedural", "cross-file":
		score++
	case "variable-derived":
		// strongest signal for multi-line pattern SAST without AST/SSA.
	case "context-only", "missing", "sanitized", "guarded":
		score--
	}
	switch {
	case score >= 4:
		return "high"
	case score >= 2:
		return "medium"
	default:
		return "low"
	}
}

func clampContext(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func phpSuperglobalSourceLabel(line string) string {
	switch {
	case strings.Contains(line, "$_GET"):
		return "HTTP query parameter"
	case strings.Contains(line, "$_POST"):
		return "HTTP form body"
	case strings.Contains(line, "$_REQUEST"):
		return "HTTP request parameter"
	default:
		return ""
	}
}
