package lockdeps

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// tomlPackage is one [[package]] table of a lock file.
type tomlPackage struct {
	name   string
	source string   // the line that sets the source, or the lines of its table
	lines  []string // the rest
}

var tomlStringRE = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)

// tomlPackages splits a generated lock file into its packages. These files put each key on a line of its own.
func tomlPackages(content []byte) []tomlPackage {
	var packages []tomlPackage
	section := ""
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.ContainsAny(line, `"'{,`) {
			section = strings.Trim(line, "[] ")
			if line == "[[package]]" {
				packages = append(packages, tomlPackage{})
			} else if !strings.HasPrefix(section, "package.") {
				section = "" // a table that belongs to no package
			}
		}
		if len(packages) == 0 || section == "" {
			continue
		}
		p := &packages[len(packages)-1]
		key, value, _ := strings.Cut(line, "=")
		switch key = strings.TrimSpace(key); {
		case section == "package" && key == "name":
			p.name = firstString(value)
		case section == "package" && key == "source" || section == "package.source":
			p.source += line + "\n"
		default:
			p.lines = append(p.lines, line)
		}
	}
	return packages
}

func firstString(text string) string {
	m := tomlStringRE.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// requirementRE matches the name at the start of a requirement such as "serde 1.0.2" or "requests[socks]>=2".
var requirementRE = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

// listedRequirements passes on the names in the list `dependencies = [...]` of a package.
func (p tomlPackage) listedRequirements(depend func(string)) {
	open := false
	for _, line := range p.lines {
		if key, _, found := strings.Cut(line, "="); found && !open && strings.TrimSpace(key) == "dependencies" {
			open = true
			_, line, _ = strings.Cut(line, "[")
		}
		if !open {
			continue
		}
		for _, m := range tomlStringRE.FindAllStringSubmatch(line, -1) {
			if name := requirementRE.FindStringSubmatch(m[1] + m[2]); name != nil {
				depend(name[1])
			}
		}
		open = !strings.HasSuffix(strings.TrimSuffix(line, ","), "]")
	}
}

// readCargo takes a package without a source for one of the project. Cargo.lock does not say where it lies.
func readCargo(content []byte, _ func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name)
		if p.source != "" {
			p.listedRequirements(out.depend)
		}
	}
	return true
}

func readPDM(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name)
		if !p.localPath(local, pathKeyRE) {
			p.listedRequirements(out.depend)
		}
	}
	return true
}

var (
	pathKeyRE   = tomlValueRE("path")
	urlKeyRE    = tomlValueRE("url")
	uvPathKeyRE = tomlValueRE("virtual|editable|directory")
)

func tomlValueRE(keys string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)(?:^|[{,\s])(?:` + keys + `)\s*=\s*("[^"\n]*"|'[^'\n]*')`)
}

// localPath reports whether the first value that key matches names a directory of the project.
func (p tomlPackage) localPath(local func(string) bool, key *regexp.Regexp) bool {
	m := key.FindStringSubmatch(p.source + strings.Join(p.lines, "\n"))
	return m != nil && local(firstString(m[1]))
}

// uvNameRE matches the name in an entry such as { name = "requests", specifier = ">=2" }.
var uvNameRE = regexp.MustCompile(`\{\s*name\s*=\s*"([^"]*)"`)

func readUV(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name)
		if (tomlPackage{source: p.source}).localPath(local, uvPathKeyRE) {
			continue
		}
		for _, line := range p.lines {
			for _, m := range uvNameRE.FindAllStringSubmatch(line, -1) {
				out.depend(m[1])
			}
		}
	}
	return true
}

// tomlKeyRE matches a key at the start of a line.
var tomlKeyRE = regexp.MustCompile(`^"?([A-Za-z0-9][A-Za-z0-9._-]*)"?\s*=`)

func readPoetry(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name)
		if strings.Contains(p.source, `"directory"`) && (tomlPackage{source: p.source}).localPath(local, urlKeyRE) {
			continue
		}
		inside := false
		for _, line := range p.lines {
			if strings.HasPrefix(line, "[") {
				inside = line == "[package.dependencies]"
			} else if m := tomlKeyRE.FindStringSubmatch(line); inside && m != nil {
				out.depend(m[1])
			}
		}
	}
	return true
}

// readGemfile reads the specs of every source. Only a gem below the project itself is its own source.
func readGemfile(content []byte, local func(string) bool, out *found) bool {
	section, own := "", false
	for line := range strings.Lines(string(content)) {
		line = strings.TrimRight(line, "\r\n")
		text := strings.TrimLeft(line, " ")
		switch indent := len(line) - len(text); {
		case text == "":
		case indent == 0:
			section, own = text, false
		case indent == 2 && section == "PATH" && strings.HasPrefix(text, "remote:"):
			own = local(strings.TrimSpace(strings.TrimPrefix(text, "remote:")))
		case section != "GEM" && section != "GIT" && section != "PATH" && section != "PLUGIN SOURCE":
		case indent == 4 && text != "specs:":
			name, _, _ := strings.Cut(text, " ")
			out.lock(name)
		case indent == 6 && !own:
			name, _, _ := strings.Cut(text, " ")
			out.depend(strings.TrimSuffix(name, "!"))
		}
	}
	return true
}

// readComposer counts a package also when another one requires a name that it provides or replaces.
func readComposer(content []byte, _ func(string) bool, out *found) bool {
	type pkg struct {
		Name    string
		Require looseMap
		Provide looseMap
		Replace looseMap
		Dist    struct{ Type string }
	}
	var lock struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	packages := append(lock.Packages, lock.PackagesDev...)
	required := map[string]bool{}
	for _, p := range packages {
		out.lock(p.Name)
		for name := range p.Require {
			required[strings.ToLower(name)] = true
			out.depend(name)
		}
	}
	for _, p := range packages {
		for _, names := range []looseMap{p.Provide, p.Replace} {
			for name := range names {
				if required[strings.ToLower(name)] {
					out.depend(p.Name)
				}
			}
		}
	}
	return true
}

// looseMap is an object of names. PHP writes an empty one as a list, and old npm locks write true.
type looseMap map[string]any

func (m *looseMap) UnmarshalJSON(data []byte) error {
	if data[0] != '{' {
		return nil
	}
	return json.Unmarshal(data, (*map[string]any)(m))
}

// dependNPM counts a name, and the package behind an alias such as npm:lodash@4.
func (f *found) dependNPM(name, value string) {
	f.depend(name)
	if target := npmTarget(value); target != "" {
		f.depend(target)
	}
}

func (f *found) dependNPMSets(sets ...looseMap) {
	for _, set := range sets {
		for name, value := range set {
			text, _ := value.(string)
			f.dependNPM(name, text)
		}
	}
}

var npmTargetRE = regexp.MustCompile(`^(?:/((?:@[^/@]+/)?[^/@]+)[/@]|(?:npm:)?((?:@[^/@]+/)?[^/@:]+)@)`)

// npmTarget returns the package that a value names: npm:lodash@4, lodash@4.0.0(peer@1), /lodash@4.0.0 or /lodash/4.0.0.
func npmTarget(value string) string {
	m := npmTargetRE.FindStringSubmatch(value)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

type npmV1 struct {
	Requires     looseMap
	Dependencies map[string]npmV1
}

func (d npmV1) read(out *found) {
	out.dependNPMSets(d.Requires)
	for name, child := range d.Dependencies {
		out.lock(name)
		child.read(out)
	}
}

func readNPM(content []byte, local func(string) bool, out *found) bool {
	var lock struct {
		Packages map[string]struct {
			Name                 string
			Link                 bool
			Dependencies         looseMap
			OptionalDependencies looseMap
			PeerDependencies     looseMap
		}
		Dependencies map[string]npmV1
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	for slot, p := range lock.Packages {
		if i := strings.LastIndex(slot, "node_modules/"); i >= 0 {
			out.lock(slot[i+len("node_modules/"):])
			if p.Name != "" {
				out.lock(p.Name)
			}
		} else if slot == "" || local(slot) {
			continue // the project and its workspaces
		}
		out.dependNPMSets(p.Dependencies, p.OptionalDependencies, p.PeerDependencies)
	}
	if len(lock.Packages) == 0 {
		npmV1{Dependencies: lock.Dependencies}.read(out)
	}
	return true
}

// yarnEntryRE matches a dependency of a yarn.lock entry: a name, quoted or not, and a range after a space or a colon.
var yarnEntryRE = regexp.MustCompile(`^"?(@?[^"@\s:][^"@\s:]*)"?:?\s+"?([^"]*)"?$`)

func readYarn(content []byte, _ func(string) bool, out *found) bool {
	own, section, base := false, "", 0
	for line := range strings.Lines(string(content)) {
		line = strings.TrimRight(line, "\r\n")
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		switch {
		case text == "" || text[0] == '#':
		case indent == 0:
			own, section, base = strings.Contains(text, "@workspace:"), "", 0
			for descriptor := range strings.SplitSeq(strings.Trim(text, `":`), ",") {
				descriptor = strings.Trim(descriptor, `" `)
				if i := strings.Index(descriptor[min(1, len(descriptor)):], "@"); i >= 0 {
					out.lock(descriptor[:i+1])
					if target := npmTarget(descriptor[i+2:]); target != "" {
						out.lock(target)
					}
				}
			}
		case base == 0 || indent <= base:
			base, section = indent, strings.TrimSuffix(text, ":")
		case !own && (section == "dependencies" || section == "optionalDependencies" || section == "peerDependencies"):
			if m := yarnEntryRE.FindStringSubmatch(text); m != nil {
				out.dependNPM(m[1], m[2])
			}
		}
	}
	return true
}

// readPnpm walks the nodes, because yaml.v3 compares each key of a map that it decodes with every other key.
func readPnpm(content []byte, local func(string) bool, out *found) bool {
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	for documents := 0; ; documents++ {
		var document yaml.Node
		if err := decoder.Decode(&document); errors.Is(err, io.EOF) {
			return documents > 0
		} else if err != nil || documents == maxPnpmDocuments || len(document.Content) != 1 {
			return false
		}
		lock := document.Content[0]
		if hasAlias(lock) {
			return false
		}
		for dir, p := range yamlFields(yamlField(lock, "importers")) {
			if !local(dir) {
				pnpmDepends(p, out)
			}
		}
		for _, set := range []string{"packages", "snapshots"} {
			for key, p := range yamlFields(yamlField(lock, set)) {
				if name := npmTarget(key); name != "" {
					out.lock(name)
				}
				if name := yamlField(p, "name"); name != nil {
					out.lock(name.Value)
				}
				pnpmDepends(p, out)
			}
		}
	}
}

// maxPnpmDocuments allows for the document that pnpm adds for its own tools.
const maxPnpmDocuments = 2

func pnpmDepends(p *yaml.Node, out *found) {
	for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
		for name, version := range yamlFields(yamlField(p, field)) {
			if nested := yamlField(version, "version"); nested != nil {
				version = nested
			}
			out.dependNPM(name, version.Value)
		}
	}
	if peers := yamlField(p, "transitivePeerDependencies"); peers != nil {
		for _, peer := range peers.Content {
			out.depend(peer.Value)
		}
	}
}

func yamlFields(node *yaml.Node) iter.Seq2[string, *yaml.Node] {
	return func(yield func(string, *yaml.Node) bool) {
		if node == nil || node.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			if !yield(node.Content[i].Value, node.Content[i+1]) {
				return
			}
		}
	}
}

func yamlField(node *yaml.Node, name string) *yaml.Node {
	for key, value := range yamlFields(node) {
		if key == name {
			return value
		}
	}
	return nil
}

// hasAlias reports whether a node repeats another one. pnpm writes no aliases.
func hasAlias(node *yaml.Node) bool {
	return node.Kind == yaml.AliasNode || slices.ContainsFunc(node.Content, hasAlias)
}

// trailingCommaRE matches the commas that JSON does not allow, or a string, in which there is none.
var trailingCommaRE = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|,\s*([}\]])`)

func readBun(content []byte, _ func(string) bool, out *found) bool {
	content = trailingCommaRE.ReplaceAllFunc(content, func(m []byte) []byte {
		if m[0] == '"' {
			return m
		}
		return m[len(m)-1:]
	})
	var lock struct {
		Packages map[string][]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	for _, p := range lock.Packages {
		var id string
		if len(p) == 0 || json.Unmarshal(p[0], &id) != nil {
			return false
		}
		if i := strings.Index(id[min(1, len(id)):], "@"); i >= 0 {
			out.lock(id[:i+1])
		}
		if strings.Contains(id, "@workspace:") {
			continue
		}
		for _, field := range p[1:] {
			var deps struct {
				Dependencies         looseMap `json:"dependencies"`
				OptionalDependencies looseMap `json:"optionalDependencies"`
				PeerDependencies     looseMap `json:"peerDependencies"`
			}
			if field[0] == '{' && json.Unmarshal(field, &deps) == nil {
				out.dependNPMSets(deps.Dependencies, deps.OptionalDependencies, deps.PeerDependencies)
			}
		}
	}
	return true
}
