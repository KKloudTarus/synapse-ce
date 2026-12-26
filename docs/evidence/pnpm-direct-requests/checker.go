//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	wantPackages = 535
	wantPairs    = 908
	wantDirect   = 46
	wantCaret    = 43
	wantPins     = 3
	wantProd     = 25
	wantDev      = 21
)

var (
	packageName       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	legacyPeerVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	exactPinRequest   = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
)

type pkgInfo struct {
	name    string
	version string
	purl    string
}

type targetMeta struct {
	scope    string
	optional bool
}

type decl struct {
	name    string
	group   string
	target  string
	request string
}

type pair struct {
	parent string
	child  string
}

type rawDecl struct {
	name      string
	group     string
	specifier string
	key       string
	local     string
}

type truth struct {
	projectPURL    string
	packages       map[string]pkgInfo
	packagesByKey  map[string]string
	graph          map[string][]string
	scopes         map[string]string
	split          map[string]bool
	directDecls    []decl
	targets        map[string]targetMeta
	targetsByMeta  map[targetMeta]map[string]bool
	rangesByTarget map[string]string
	pairs          map[pair]bool
	caret          int
	pins           int
	other          int
	prod           int
	dev            int
}

type nativeReport struct {
	SBOM *struct {
		Components   []nativeComponent  `json:"Components"`
		Dependencies []nativeDependency `json:"Dependencies"`
	} `json:"sbom"`
}

type nativeComponent struct {
	Name          string   `json:"Name"`
	Version       string   `json:"Version"`
	PURL          string   `json:"PURL"`
	DependencyRef string   `json:"DependencyRef"`
	Location      string   `json:"Location"`
	Locations     []string `json:"Locations"`
	FirstParty    bool     `json:"FirstParty"`
}

type nativeDependency struct {
	Ref             string              `json:"Ref"`
	DependsOn       []string            `json:"DependsOn"`
	ProjectRoot     bool                `json:"ProjectRoot"`
	Scope           string              `json:"Scope"`
	Optional        bool                `json:"Optional"`
	RequestedRanges map[string]string   `json:"RequestedRanges"`
	Declarations    []nativeDeclaration `json:"Declarations"`
}

type nativeDeclaration struct {
	Name    string `json:"Name"`
	Group   string `json:"Group"`
	Target  string `json:"Target"`
	Request string `json:"Request"`
}

type cdxDoc struct {
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component *struct {
			BOMRef string `json:"bom-ref"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		BOMRef   string `json:"bom-ref"`
		Name     string `json:"name"`
		Version  string `json:"version"`
		PURL     string `json:"purl"`
		Evidence *struct {
			Occurrences []struct {
				Location string `json:"location"`
			} `json:"occurrences"`
		} `json:"evidence"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

type summary struct {
	lockPackages, lockPairs        int
	direct, caret, pins, prod, dev int
	nativePackages, nativeLoc      int
	nativeDirect, nativePairs      int
	nativeDecls                    int
	cdxPackages, cdxLoc            int
	cdxDirect, cdxPairs            int
}

type kv struct {
	key string
	val *yaml.Node
}

func mapFields(node *yaml.Node) []kv {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]kv, 0, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		out = append(out, kv{node.Content[i].Value, node.Content[i+1]})
	}
	return out
}

func field(node *yaml.Node, name string) *yaml.Node {
	for _, e := range mapFields(node) {
		if e.key == name {
			return e.val
		}
	}
	return nil
}

func scalar(node *yaml.Node) string {
	if node != nil && node.Kind == yaml.ScalarNode {
		return node.Value
	}
	return ""
}

func validNPMName(name string) bool {
	if strings.HasPrefix(name, "@") {
		scope, base, ok := strings.Cut(name[1:], "/")
		if !ok || !packageName.MatchString(scope) {
			return false
		}
		name = base
	}
	return packageName.MatchString(name)
}

func lockedNPMName(spec string) string {
	for i := 1; i < len(spec); i++ {
		if spec[i] == '@' {
			return spec[:i]
		}
	}
	return ""
}

func purlFor(name, version string) string {
	return "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
}

func isResolvedVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "unknown") || strings.EqualFold(v, "latest") {
		return false
	}
	c := v[0]
	return (c >= '0' && c <= '9') || ((c == 'v' || c == 'V') && len(v) > 1 && v[1] >= '0' && v[1] <= '9')
}

func v5PeerKey(spec string) (name, version, peers string, ok bool) {
	if strings.ContainsAny(spec, "()") {
		return "", "", "", false
	}
	parts := strings.Split(spec, "/")
	want := 2
	if strings.HasPrefix(spec, "@") {
		want = 3
	}
	if len(parts) != want {
		return "", "", "", false
	}
	version, peers, cut := strings.Cut(parts[want-1], "_")
	if !cut || peers == "" || !legacyPeerVersion.MatchString(version) || !isResolvedVersion(version) {
		return "", "", "", false
	}
	name = strings.Join(parts[:want-1], "/")
	if !validNPMName(name) {
		return "", "", "", false
	}
	return name, version, peers, true
}

func specNameVersion(spec string) (name, version string, ok bool) {
	spec = strings.TrimPrefix(spec, "/")
	if i := strings.IndexByte(spec, '('); i >= 0 {
		spec = spec[:i]
	}
	if n, v, _, ok := v5PeerKey(spec); ok {
		return n, v, true
	}
	sep := -1
	for i := 1; i < len(spec); i++ {
		if spec[i] == '@' {
			sep = i
		}
	}
	if sep < 0 {
		sep = strings.LastIndexByte(spec, '/')
	}
	if sep <= 0 || sep == len(spec)-1 {
		return "", "", false
	}
	name, version = spec[:sep], spec[sep+1:]
	if name == "" || !isResolvedVersion(version) {
		return "", "", false
	}
	return name, version, true
}

func snapshotKeyFor(spec, name, version string) string {
	key := strings.TrimPrefix(spec, "/")
	if _, _, peers, ok := v5PeerKey(key); ok {
		return name + "@" + version + "(" + peers + ")"
	}
	if strings.HasSuffix(key, "/"+version) {
		return name + "@" + version
	}
	return key
}

func coordinate(key string) string {
	coord, _, _ := strings.Cut(key, "(")
	return coord
}

func resolveDepKey(name, value string) (string, bool) {
	slashed := strings.HasPrefix(value, "/")
	explicit := slashed || strings.HasPrefix(value, "npm:")
	value = strings.TrimPrefix(value, "npm:")
	value = strings.TrimPrefix(value, "/")
	bare, _, _ := strings.Cut(value, "(")
	if name == "" || strings.Contains(bare, ":") {
		return "", false
	}
	if slashed {
		if n, v, peers, ok := v5PeerKey(bare); ok {
			return n + "@" + v + "(" + peers + ")", true
		}
	}
	if slashed && strings.LastIndexByte(bare, '@') <= 0 {
		pkg, ver, ok := specNameVersion(bare)
		if !ok || strings.Contains(ver, "_") {
			return "", false
		}
		return pkg + "@" + ver, true
	}
	if prefix, _, ok := strings.Cut(bare, "_"); ok && !explicit && legacyPeerVersion.MatchString(prefix) {
		if n, v, peers, ok := v5PeerKey(name + "/" + bare); ok {
			return n + "@" + v + "(" + peers + ")", true
		}
		return "", false
	}
	if i := strings.LastIndexByte(bare, '@'); i > 0 {
		name, value = bare[:i], value[i+1:]
		bare = bare[i+1:]
	}
	if !isResolvedVersion(bare) || strings.Contains(bare, "_") {
		return "", false
	}
	return name + "@" + value, true
}

func exportableRequest(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || len(spec) > 256 || strings.ContainsAny(spec, "\\\n\r\t") {
		return ""
	}
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		name, version := rest, ""
		if n := lockedNPMName(rest); n != "" {
			name, version = n, rest[len(n)+1:]
			if version == "" {
				return ""
			}
		}
		if !validNPMName(name) || strings.ContainsAny(version, ":/@") || strings.HasPrefix(version, ".") {
			return ""
		}
		return spec
	}
	if strings.ContainsAny(spec, ":/@") || strings.HasPrefix(spec, ".") {
		return ""
	}
	return spec
}

func readDeps(node *yaml.Node, group string, specifiers *yaml.Node) []rawDecl {
	var out []rawDecl
	for _, e := range mapFields(field(node, group)) {
		row := e.val
		specifier := ""
		valueNode := row
		if row != nil && row.Kind == yaml.MappingNode {
			if s := field(row, "specifier"); s != nil && s.Kind == yaml.ScalarNode {
				specifier = s.Value
			}
			valueNode = field(row, "version")
		} else if specifiers != nil {
			if s := field(specifiers, e.key); s != nil && s.Kind == yaml.ScalarNode {
				specifier = s.Value
			}
		}
		if valueNode == nil || valueNode.Kind != yaml.ScalarNode {
			continue
		}
		value := valueNode.Value
		d := rawDecl{name: e.key, group: group, specifier: specifier}
		if local, ok := strings.CutPrefix(value, "link:"); ok {
			d.local = local
			out = append(out, d)
			continue
		}
		aliased := strings.HasPrefix(specifier, "npm:")
		if aliased && !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "npm:") {
			value = "npm:" + value
		}
		if key, ok := resolveDepKey(e.key, value); ok {
			d.key = key
			out = append(out, d)
		}
	}
	return out
}

func scopeRank(s string) int {
	switch {
	case s == "production":
		return 3
	case s == "" || s == "unknown":
		return 0
	case s == "test" || s == "example" || s == "fixture" || s == "benchmark" || s == "documentation" || s == "vendored":
		return 1
	default:
		return 2
	}
}

func mergeScope(earlier, later string) string {
	if scopeRank(later) > scopeRank(earlier) {
		return later
	}
	return earlier
}

func mergeEdge(prev, meta targetMeta) targetMeta {
	if prev.scope == meta.scope {
		meta.optional = prev.optional && meta.optional
		return meta
	}
	if mergeScope(prev.scope, meta.scope) == prev.scope {
		return prev
	}
	return meta
}

func loadTruth(dir string) (*truth, error) {
	manifest, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("read package.json: %w", err)
	}
	var mf struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(manifest, &mf); err != nil {
		return nil, fmt.Errorf("decode package.json: %w", err)
	}
	mf.Name, mf.Version = strings.TrimSpace(mf.Name), strings.TrimSpace(mf.Version)
	if !validNPMName(mf.Name) || strings.ContainsAny(mf.Version, "/\\:@ ") {
		return nil, fmt.Errorf("invalid package.json identity %q@%q", mf.Name, mf.Version)
	}
	projectPURL := "pkg:npm/" + strings.Replace(mf.Name, "@", "%40", 1)
	if mf.Version != "" {
		projectPURL += "@" + mf.Version
	}

	lockData, err := os.ReadFile(filepath.Join(dir, "pnpm-lock.yaml"))
	if err != nil {
		return nil, fmt.Errorf("read pnpm-lock.yaml: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(lockData, &doc); err != nil {
		return nil, fmt.Errorf("parse pnpm-lock.yaml: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("empty pnpm-lock.yaml")
	}
	root := doc.Content[0]
	t := &truth{
		projectPURL:    projectPURL,
		packages:       map[string]pkgInfo{},
		packagesByKey:  map[string]string{},
		graph:          map[string][]string{},
		split:          map[string]bool{},
		targets:        map[string]targetMeta{},
		targetsByMeta:  map[targetMeta]map[string]bool{},
		rangesByTarget: map[string]string{},
		pairs:          map[pair]bool{},
	}

	packagesNode := field(root, "packages")
	for _, e := range mapFields(packagesNode) {
		name, version, ok := specNameVersion(e.key)
		if !ok {
			continue
		}
		p := purlFor(name, version)
		if _, exists := t.packages[p]; !exists {
			t.packages[p] = pkgInfo{name: name, version: version, purl: p}
		}
		t.packagesByKey[name+"@"+version] = p
	}

	snapshotsNode := field(root, "snapshots")
	if snapshotsNode == nil {
		version, _, _ := strings.Cut(scalar(field(root, "lockfileVersion")), ".")
		if version == "5" || version == "6" {
			snapshotsNode = packagesNode
		}
	}
	for _, e := range mapFields(snapshotsNode) {
		name, version, ok := specNameVersion(e.key)
		if !ok {
			continue
		}
		if _, ok := t.packagesByKey[name+"@"+version]; !ok {
			continue
		}
		key := snapshotKeyFor(e.key, name, version)
		if _, dup := t.graph[key]; dup {
			return nil, fmt.Errorf("duplicate lockfile snapshot %q", key)
		}
		var deps []string
		for _, group := range []string{"dependencies", "optionalDependencies"} {
			for _, d := range readDeps(e.val, group, nil) {
				if d.key != "" {
					deps = append(deps, d.key)
				}
			}
		}
		t.graph[key] = deps
	}

	importersNode := field(root, "importers")
	var importers []*yaml.Node
	var dotImporter *yaml.Node
	if importersNode != nil {
		for _, e := range mapFields(importersNode) {
			importers = append(importers, e.val)
			if e.key == "." {
				dotImporter = e.val
			}
		}
	} else {
		importers = append(importers, root)
		dotImporter = root
	}

	baseScope := "production"
	scopes := map[string]string{}
	var queue []string
	visit := func(key, scope string) {
		if key == "" {
			return
		}
		if _, ok := t.graph[key]; !ok {
			scopes[key] = "unknown"
			return
		}
		old := scopes[key]
		if old == "" || mergeScope(old, scope) != old {
			scopes[key] = mergeScope(old, scope)
			queue = append(queue, key)
		}
	}
	for _, imp := range importers {
		specifiers := field(imp, "specifiers")
		for _, group := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
			scope := baseScope
			if group == "devDependencies" && baseScope == "production" {
				scope = "development"
			}
			for _, d := range readDeps(imp, group, specifiers) {
				if d.local != "" {
					continue
				}
				visit(d.key, scope)
			}
		}
	}
	if importersNode == nil && len(scopes) == 0 && field(root, "dependencies") == nil && field(root, "devDependencies") == nil && field(root, "optionalDependencies") == nil {
		for k := range t.graph {
			scopes[k] = baseScope
		}
	} else {
		for i := 0; i < len(queue); i++ {
			key := queue[i]
			for _, child := range t.graph[key] {
				visit(child, scopes[key])
			}
		}
	}
	t.scopes = scopes

	byCoord := map[string][]string{}
	for key := range t.graph {
		if scopes[key] != "" && scopes[key] != "unknown" {
			byCoord[coordinate(key)] = append(byCoord[coordinate(key)], key)
		}
	}
	for coord, keys := range byCoord {
		if len(keys) >= 2 {
			t.split[coord] = true
		}
	}

	dotSpecifiers := field(dotImporter, "specifiers")
	for _, group := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
		scope := baseScope
		if group == "devDependencies" && baseScope == "production" {
			scope = "development"
		}
		for _, rd := range readDeps(dotImporter, group, dotSpecifiers) {
			if rd.local != "" || scopes[rd.key] == "unknown" {
				continue
			}
			purl, ok := t.packagesByKey[coordinate(rd.key)]
			if !ok || purl == projectPURL {
				continue
			}
			d := decl{name: rd.name, group: group, target: purl, request: exportableRequest(rd.specifier)}
			t.directDecls = append(t.directDecls, d)
			t.targets[purl] = func() targetMeta {
				meta := targetMeta{scope: scope, optional: group == "optionalDependencies"}
				if prev, exists := t.targets[purl]; exists {
					return mergeEdge(prev, meta)
				}
				return meta
			}()
		}
	}
	for _, d := range t.directDecls {
		decls := []decl{}
		for _, other := range t.directDecls {
			if other.target == d.target {
				decls = append(decls, other)
			}
		}
		if len(decls) == 0 {
			continue
		}
		if _, done := t.rangesByTarget[d.target]; done {
			continue
		}
		req := decls[0].request
		for _, other := range decls[1:] {
			if other.request != req {
				req = ""
				break
			}
		}
		if req != "" {
			t.rangesByTarget[d.target] = req
		} else {
			t.rangesByTarget[d.target] = ""
		}
	}
	for target := range t.targets {
		if t.rangesByTarget[target] == "" {
			delete(t.rangesByTarget, target)
		}
	}
	for target, meta := range t.targets {
		if t.targetsByMeta[meta] == nil {
			t.targetsByMeta[meta] = map[string]bool{}
		}
		t.targetsByMeta[meta][target] = true
	}
	for key, deps := range t.graph {
		scope := scopes[key]
		if scope == "" {
			continue
		}
		parentPURL, ok := t.packagesByKey[coordinate(key)]
		if !ok {
			continue
		}
		parentRef := "pkg:" + parentPURL
		if t.split[coordinate(key)] {
			parentRef = "snap:" + key
		}
		for _, childKey := range deps {
			if scopes[childKey] == "unknown" {
				continue
			}
			childPURL, ok := t.packagesByKey[coordinate(childKey)]
			if !ok {
				continue
			}
			childRef := "pkg:" + childPURL
			if t.split[coordinate(childKey)] {
				childRef = "snap:" + childKey
			}
			if childRef == parentRef {
				continue
			}
			t.pairs[pair{parent: parentPURL, child: childPURL}] = true
		}
	}
	known := []struct {
		name, group, request string
	}{
		{"react", "dependencies", "^19.3.1"},
		{"fflate", "dependencies", "0.8.3"},
		{"@types/node", "devDependencies", "26.6.11"},
	}
	for _, want := range known {
		found := false
		for _, d := range t.directDecls {
			if d.name == want.name && d.group == want.group && d.request == want.request {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("lockfile declaration %s/%s = %q not found", want.group, want.name, want.request)
		}
	}
	for _, d := range t.directDecls {
		switch {
		case strings.HasPrefix(d.request, "^"):
			t.caret++
		case exactPinRequest.MatchString(d.request):
			t.pins++
		default:
			t.other++
		}
	}
	for _, meta := range t.targets {
		switch meta.scope {
		case "production":
			t.prod++
		case "development":
			t.dev++
		}
	}
	if len(t.packages) != wantPackages {
		return nil, fmt.Errorf("lockfile packages = %d, want %d", len(t.packages), wantPackages)
	}
	if len(t.targets) != wantDirect {
		return nil, fmt.Errorf("lockfile direct targets = %d, want %d", len(t.targets), wantDirect)
	}
	if len(t.directDecls) != wantDirect {
		return nil, fmt.Errorf("lockfile direct declarations = %d, want %d", len(t.directDecls), wantDirect)
	}
	if t.caret != wantCaret {
		return nil, fmt.Errorf("lockfile caret requests = %d, want %d", t.caret, wantCaret)
	}
	if t.pins != wantPins {
		return nil, fmt.Errorf("lockfile exact pins = %d, want %d", t.pins, wantPins)
	}
	if t.other != 0 {
		for _, d := range t.directDecls {
			if !strings.HasPrefix(d.request, "^") && !exactPinRequest.MatchString(d.request) {
				return nil, fmt.Errorf("lockfile request %q for %s is neither caret nor pin", d.request, d.name)
			}
		}
		return nil, fmt.Errorf("lockfile has %d unexpected request kinds", t.other)
	}
	if t.prod != wantProd {
		return nil, fmt.Errorf("lockfile production targets = %d, want %d", t.prod, wantProd)
	}
	if t.dev != wantDev {
		return nil, fmt.Errorf("lockfile development targets = %d, want %d", t.dev, wantDev)
	}
	if len(t.pairs) != wantPairs {
		return nil, fmt.Errorf("lockfile package pairs = %d, want %d", len(t.pairs), wantPairs)
	}
	return t, nil
}

func firstSetDiff(got, want map[string]bool, label string) error {
	var missing, extra []string
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		return fmt.Errorf("%s missing %q", label, missing[0])
	}
	if len(extra) > 0 {
		return fmt.Errorf("%s unexpected %q", label, extra[0])
	}
	return nil
}

func pairLabel(p pair) string {
	return p.parent + " -> " + p.child
}

func firstPairDiff(got, want map[pair]bool, label string) error {
	var missing, extra []pair
	for p := range want {
		if !got[p] {
			missing = append(missing, p)
		}
	}
	for p := range got {
		if !want[p] {
			extra = append(extra, p)
		}
	}
	sort.Slice(missing, func(i, j int) bool { return pairLabel(missing[i]) < pairLabel(missing[j]) })
	sort.Slice(extra, func(i, j int) bool { return pairLabel(extra[i]) < pairLabel(extra[j]) })
	if len(missing) > 0 {
		return fmt.Errorf("%s missing pair %s", label, pairLabel(missing[0]))
	}
	if len(extra) > 0 {
		return fmt.Errorf("%s unexpected pair %s", label, pairLabel(extra[0]))
	}
	return nil
}

func firstMapDiff(got, want map[string]string, label string) error {
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	var all []string
	for k := range keys {
		all = append(all, k)
	}
	sort.Strings(all)
	for _, k := range all {
		gv, gok := got[k]
		wv, wok := want[k]
		switch {
		case !gok:
			return fmt.Errorf("%s missing %q=%q", label, k, wv)
		case !wok:
			return fmt.Errorf("%s unexpected %q=%q", label, k, gv)
		case gv != wv:
			return fmt.Errorf("%s[%q] = %q, want %q", label, k, gv, wv)
		}
	}
	return nil
}

func firstSliceDiff(got, want []string, label string) error {
	sort.Strings(got)
	sort.Strings(want)
	n := len(got)
	if len(want) < n {
		n = len(want)
	}
	for i := 0; i < n; i++ {
		if got[i] != want[i] {
			return fmt.Errorf("%s[%d] = %q, want %q", label, i, got[i], want[i])
		}
	}
	if len(got) < len(want) {
		return fmt.Errorf("%s missing %q", label, want[len(got)])
	}
	if len(want) < len(got) {
		return fmt.Errorf("%s unexpected %q", label, got[len(want)])
	}
	return nil
}

func lockLocationOK(got, dir string) bool {
	if got == "" {
		return false
	}
	g := filepath.ToSlash(filepath.Clean(got))
	if strings.EqualFold(g, "pnpm-lock.yaml") {
		return true
	}
	exp := filepath.Join(dir, "pnpm-lock.yaml")
	if strings.EqualFold(g, filepath.ToSlash(filepath.Clean(exp))) {
		return true
	}
	if ag, err := filepath.Abs(got); err == nil {
		if ae, err := filepath.Abs(exp); err == nil &&
			strings.EqualFold(filepath.ToSlash(filepath.Clean(ag)), filepath.ToSlash(filepath.Clean(ae))) {
			return true
		}
	}
	baseDir := filepath.Base(filepath.Clean(dir))
	if baseDir != "." && baseDir != string(filepath.Separator) &&
		strings.EqualFold(g, filepath.ToSlash(filepath.Clean(filepath.Join(baseDir, "pnpm-lock.yaml")))) {
		return true
	}
	if ag, err := filepath.Abs(got); err == nil {
		if ad, err := filepath.Abs(dir); err == nil {
			if rel, err := filepath.Rel(ad, ag); err == nil &&
				rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
				strings.EqualFold(filepath.Base(rel), "pnpm-lock.yaml") {
				return true
			}
		}
	}
	return false
}

func checkNative(t *truth, dir, path string) (int, int, int, int, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("read native.json: %w", err)
	}
	var report nativeReport
	if err := json.Unmarshal(data, &report); err != nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("decode native.json: %w", err)
	}
	if report.SBOM == nil {
		return 0, 0, 0, 0, 0, fmt.Errorf("native.json has no sbom object")
	}

	refToCoord := map[string]string{}
	compRefs := map[string]bool{}
	seenPkg := map[string]bool{}
	for _, c := range report.SBOM.Components {
		if c.PURL == "" {
			return 0, 0, 0, 0, 0, fmt.Errorf("native component %q has no PURL", c.Name)
		}
		info, ok := t.packages[c.PURL]
		if !ok {
			return 0, 0, 0, 0, 0, fmt.Errorf("native unexpected component %q", c.PURL)
		}
		seenPkg[c.PURL] = true
		ref := c.DependencyRef
		if ref == "" {
			ref = c.PURL
		}
		if compRefs[ref] {
			return 0, 0, 0, 0, 0, fmt.Errorf("native duplicate component ref %q", ref)
		}
		compRefs[ref] = true
		refToCoord[ref] = c.PURL
		if c.Name != info.name {
			return 0, 0, 0, 0, 0, fmt.Errorf("native component %s name = %q, want %q", c.PURL, c.Name, info.name)
		}
		if c.Version != info.version {
			return 0, 0, 0, 0, 0, fmt.Errorf("native component %s version = %q, want %q", c.PURL, c.Version, info.version)
		}
		locOK := lockLocationOK(c.Location, dir)
		if !locOK {
			for _, loc := range c.Locations {
				if lockLocationOK(loc, dir) {
					locOK = true
					break
				}
			}
		}
		if !locOK {
			return 0, 0, 0, 0, 0, fmt.Errorf("native component %s location = %q, want pnpm-lock.yaml", c.PURL, c.Location)
		}
	}
	if err := firstSetDiff(seenPkg, pkgSet(t), "native package identities"); err != nil {
		return 0, 0, 0, 0, 0, err
	}

	seenProjectMeta := map[targetMeta]bool{}
	projectTargets := map[string]bool{}
	nativePairs := map[pair]bool{}
	seenRowMeta := map[string]bool{}
	locations := len(seenPkg)
	declCount := 0
	for _, row := range report.SBOM.Dependencies {
		if row.ProjectRoot {
			if row.Ref != t.projectPURL {
				return 0, 0, 0, 0, 0, fmt.Errorf("native project row ref = %q, want %q", row.Ref, t.projectPURL)
			}
			meta := targetMeta{scope: row.Scope, optional: row.Optional}
			if seenProjectMeta[meta] {
				return 0, 0, 0, 0, 0, fmt.Errorf("native duplicate project row scope=%q optional=%t", row.Scope, row.Optional)
			}
			seenProjectMeta[meta] = true
			childCoords := map[string]bool{}
			for _, child := range row.DependsOn {
				coord, ok := refToCoord[child]
				if !ok {
					return 0, 0, 0, 0, 0, fmt.Errorf("native dangling project child %q", child)
				}
				if childCoords[coord] {
					return 0, 0, 0, 0, 0, fmt.Errorf("native project target %q repeated", coord)
				}
				childCoords[coord] = true
				projectTargets[coord] = true
			}
			if err := firstSetDiff(childCoords, t.targetsByMeta[meta], "native project row"); err != nil {
				return 0, 0, 0, 0, 0, err
			}
			gotRanges := map[string]string{}
			for targetRef, req := range row.RequestedRanges {
				coord, ok := refToCoord[targetRef]
				if !ok {
					return 0, 0, 0, 0, 0, fmt.Errorf("native dangling requested-range target %q", targetRef)
				}
				if !childCoords[coord] {
					return 0, 0, 0, 0, 0, fmt.Errorf("native requested range for non-child %q", coord)
				}
				if _, dup := gotRanges[coord]; dup {
					return 0, 0, 0, 0, 0, fmt.Errorf("native duplicate requested-range target %q", coord)
				}
				gotRanges[coord] = req
			}
			wantRanges := map[string]string{}
			for child := range childCoords {
				if req, ok := t.rangesByTarget[child]; ok {
					wantRanges[child] = req
				}
			}
			if err := firstMapDiff(gotRanges, wantRanges, "native requested ranges"); err != nil {
				return 0, 0, 0, 0, 0, err
			}
			var wantDecls, gotDecls []string
			for _, d := range t.directDecls {
				if childCoords[d.target] {
					wantDecls = append(wantDecls, d.target+"|"+d.group+"|"+d.name+"|"+d.request)
				}
			}
			for _, d := range row.Declarations {
				coord, ok := refToCoord[d.Target]
				if !ok {
					return 0, 0, 0, 0, 0, fmt.Errorf("native dangling declaration target %q", d.Target)
				}
				if !childCoords[coord] {
					return 0, 0, 0, 0, 0, fmt.Errorf("native declaration target %q is not a row child", coord)
				}
				gotDecls = append(gotDecls, coord+"|"+d.Group+"|"+d.Name+"|"+d.Request)
				declCount++
			}
			if err := firstSliceDiff(gotDecls, wantDecls, "native declarations"); err != nil {
				return 0, 0, 0, 0, 0, err
			}
			continue
		}
		parentCoord, ok := refToCoord[row.Ref]
		if !ok {
			if row.Ref == t.projectPURL {
				return 0, 0, 0, 0, 0, fmt.Errorf("native project row %q is not marked ProjectRoot", row.Ref)
			}
			return 0, 0, 0, 0, 0, fmt.Errorf("native dangling parent %q", row.Ref)
		}
		metaKey := row.Ref + "\x00" + row.Scope + "\x00" + fmt.Sprintf("%t", row.Optional)
		if seenRowMeta[metaKey] {
			return 0, 0, 0, 0, 0, fmt.Errorf("native duplicate dependency row for %q", row.Ref)
		}
		seenRowMeta[metaKey] = true
		seenChild := map[string]bool{}
		for _, child := range row.DependsOn {
			if seenChild[child] {
				return 0, 0, 0, 0, 0, fmt.Errorf("native child %q repeated under %q", child, row.Ref)
			}
			seenChild[child] = true
			childCoord, ok := refToCoord[child]
			if !ok {
				return 0, 0, 0, 0, 0, fmt.Errorf("native dangling child %q of %q", child, row.Ref)
			}
			nativePairs[pair{parent: parentCoord, child: childCoord}] = true
		}
	}
	for meta := range t.targetsByMeta {
		if !seenProjectMeta[meta] {
			return 0, 0, 0, 0, 0, fmt.Errorf("native missing project row scope=%q optional=%t", meta.scope, meta.optional)
		}
	}
	if err := firstSetDiff(projectTargets, targetSet(t), "native direct targets"); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	if err := firstPairDiff(nativePairs, t.pairs, "native package pair"); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	return len(seenPkg), locations, len(projectTargets), len(nativePairs), declCount, nil
}

func checkCDX(t *truth, dir, path string) (int, int, int, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("read cdx.json: %w", err)
	}
	var doc cdxDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, 0, 0, 0, fmt.Errorf("decode cdx.json: %w", err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return 0, 0, 0, 0, fmt.Errorf("cdx bomFormat = %q, want CycloneDX", doc.BOMFormat)
	}
	if doc.Metadata.Component == nil || doc.Metadata.Component.BOMRef == "" {
		return 0, 0, 0, 0, fmt.Errorf("cdx metadata.component has no bom-ref")
	}
	subject := doc.Metadata.Component.BOMRef
	refToCoord := map[string]string{}
	compRefs := map[string]bool{}
	seenPkg := map[string]bool{}
	locSeen := map[string]bool{}
	for _, c := range doc.Components {
		if c.BOMRef == "" {
			return 0, 0, 0, 0, fmt.Errorf("cdx component %q has no bom-ref", c.Name)
		}
		if compRefs[c.BOMRef] {
			return 0, 0, 0, 0, fmt.Errorf("cdx duplicate component bom-ref %q", c.BOMRef)
		}
		compRefs[c.BOMRef] = true
		if c.PURL == "" {
			return 0, 0, 0, 0, fmt.Errorf("cdx component %q has no purl", c.Name)
		}
		info, ok := t.packages[c.PURL]
		if !ok {
			return 0, 0, 0, 0, fmt.Errorf("cdx unexpected component %q", c.PURL)
		}
		seenPkg[c.PURL] = true
		refToCoord[c.BOMRef] = c.PURL
		if c.Name != info.name {
			return 0, 0, 0, 0, fmt.Errorf("cdx component %s name = %q, want %q", c.PURL, c.Name, info.name)
		}
		if c.Version != info.version {
			return 0, 0, 0, 0, fmt.Errorf("cdx component %s version = %q, want %q", c.PURL, c.Version, info.version)
		}
		hasLoc := false
		if c.Evidence != nil {
			for _, occ := range c.Evidence.Occurrences {
				if lockLocationOK(occ.Location, dir) {
					hasLoc = true
					break
				}
			}
		}
		if !hasLoc {
			return 0, 0, 0, 0, fmt.Errorf("cdx component %s has no pnpm-lock.yaml occurrence", c.PURL)
		}
		locSeen[c.PURL] = true
	}
	if err := firstSetDiff(seenPkg, pkgSet(t), "cdx package identities"); err != nil {
		return 0, 0, 0, 0, err
	}

	seenRow := map[string]bool{}
	cdxPairs := map[pair]bool{}
	var directTargets map[string]bool
	for _, row := range doc.Dependencies {
		if row.Ref == "" {
			return 0, 0, 0, 0, fmt.Errorf("cdx dependency row has empty ref")
		}
		if seenRow[row.Ref] {
			return 0, 0, 0, 0, fmt.Errorf("cdx duplicate dependency row %q", row.Ref)
		}
		seenRow[row.Ref] = true
		if row.Ref != subject {
			if _, ok := refToCoord[row.Ref]; !ok {
				return 0, 0, 0, 0, fmt.Errorf("cdx dangling parent %q", row.Ref)
			}
		}
		seenChild := map[string]bool{}
		for _, child := range row.DependsOn {
			if seenChild[child] {
				return 0, 0, 0, 0, fmt.Errorf("cdx child %q repeated under %q", child, row.Ref)
			}
			seenChild[child] = true
			childCoord, ok := refToCoord[child]
			if !ok {
				return 0, 0, 0, 0, fmt.Errorf("cdx dangling child %q of %q", child, row.Ref)
			}
			if row.Ref == subject {
				if directTargets == nil {
					directTargets = map[string]bool{}
				}
				directTargets[childCoord] = true
			} else {
				cdxPairs[pair{parent: refToCoord[row.Ref], child: childCoord}] = true
			}
		}
	}
	if directTargets == nil {
		return 0, 0, 0, 0, fmt.Errorf("cdx missing dependency row for project subject %q", subject)
	}
	if err := firstSetDiff(directTargets, targetSet(t), "cdx direct targets"); err != nil {
		return 0, 0, 0, 0, err
	}
	if err := firstPairDiff(cdxPairs, t.pairs, "cdx package pair"); err != nil {
		return 0, 0, 0, 0, err
	}
	return len(seenPkg), len(locSeen), len(directTargets), len(cdxPairs), nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: go run docs/evidence/pnpm-direct-requests/checker.go <dir>")
}

func main() {
	if len(os.Args) != 2 {
		usage()
		os.Exit(2)
	}
	dir := os.Args[1]
	t, err := loadTruth(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mismatch: %v\n", err)
		os.Exit(1)
	}
	nPkg, nLoc, nDirect, nPairs, nDecls, err := checkNative(t, dir, filepath.Join(dir, "native.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "mismatch: %v\n", err)
		os.Exit(1)
	}
	cPkg, cLoc, cDirect, cPairs, err := checkCDX(t, dir, filepath.Join(dir, "cdx.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "mismatch: %v\n", err)
		os.Exit(1)
	}
	s := summary{
		lockPackages: len(t.packages), lockPairs: len(t.pairs),
		direct: len(t.targets), caret: t.caret, pins: t.pins, prod: t.prod, dev: t.dev,
		nativePackages: nPkg, nativeLoc: nLoc, nativeDirect: nDirect, nativePairs: nPairs, nativeDecls: nDecls,
		cdxPackages: cPkg, cdxLoc: cLoc, cdxDirect: cDirect, cdxPairs: cPairs,
	}
	fmt.Printf("ok lock_packages=%d lock_pairs=%d direct=%d caret=%d pins=%d production=%d development=%d native_packages=%d native_locations=%d native_direct=%d native_declarations=%d native_pairs=%d cdx_packages=%d cdx_locations=%d cdx_direct=%d cdx_pairs=%d\n",
		s.lockPackages, s.lockPairs, s.direct, s.caret, s.pins, s.prod, s.dev,
		s.nativePackages, s.nativeLoc, s.nativeDirect, s.nativeDecls, s.nativePairs,
		s.cdxPackages, s.cdxLoc, s.cdxDirect, s.cdxPairs)
}

func pkgSet(t *truth) map[string]bool {
	s := make(map[string]bool, len(t.packages))
	for p := range t.packages {
		s[p] = true
	}
	return s
}

func targetSet(t *truth) map[string]bool {
	s := make(map[string]bool, len(t.targets))
	for p := range t.targets {
		s[p] = true
	}
	return s
}
