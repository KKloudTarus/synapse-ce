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
	name    string
	version string
	source  []string // the line that sets the source, or the lines of its table
	lines   []string // the rest
}

// tomlStrings returns the strings in one line. It only moves forward, so a line of quotes takes linear time.
func tomlStrings(line string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for i := 0; i < len(line); i++ {
			quote := line[i]
			if quote != '"' && quote != '\'' {
				continue
			}
			end := i + 1
			for end < len(line) && line[end] != quote {
				if quote == '"' && line[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(line) || !yield(line[i+1:end]) {
				return
			}
			i = end
		}
	}
}

// tomlPackages splits a generated lock file into its packages. These files put each key on a line of its own.
func tomlPackages(content []byte) []tomlPackage {
	var packages []tomlPackage
	section := ""
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[package.") || strings.HasPrefix(line, "[[package.") ||
			strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.ContainsAny(line, `"'{,`) {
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
		case section == "package" && key == "version":
			p.version = firstString(value)
		case section == "package" && key == "source" || section == "package.source":
			p.source = append(p.source, line)
		default:
			p.lines = append(p.lines, line)
		}
	}
	return packages
}

// cutOff reports whether a generated lock file ends inside a list, so that it misses dependencies of its last package.
func cutOff(content []byte) bool {
	text := strings.TrimRight(string(content[max(0, len(content)-maxLastLine):]), " \t\r\n,")
	line := strings.TrimSpace(text[strings.LastIndexByte(text, '\n')+1:])
	_, value, _ := strings.Cut(line, "=")
	return strings.HasPrefix(line, `"`) || strings.HasPrefix(line, "{") ||
		strings.HasPrefix(strings.TrimSpace(value), "[") && !strings.HasSuffix(line, "]")
}

// maxLastLine bounds the end of a file that cutOff reads.
const maxLastLine = 64 << 10

func firstString(text string) string {
	for first := range tomlStrings(text) {
		return first
	}
	return ""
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
		for text := range tomlStrings(line) {
			if name := requirementRE.FindStringSubmatch(text); name != nil {
				depend(name[1])
			}
		}
		open = !strings.HasSuffix(strings.TrimSuffix(line, ","), "]")
	}
}

// readCargo leaves the packages without a source to finish. Cargo.lock does not say where they lie.
func readCargo(content []byte, _ func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if len(p.source) > 0 {
			p.listedRequirements(out.depend)
		} else {
			out.unplaced = append(out.unplaced, p)
		}
	}
	return !cutOff(content)
}

// readCrate records the name of a crate whose source is in the tree. A name in another form is not found, and then the
// dependencies of the crate count.
func readCrate(content []byte, _ func(string) bool, out *found) bool {
	inside := false
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section, _, _ := strings.Cut(line, "#")
			inside = strings.TrimSpace(section) == "[package]"
		} else if key, value, _ := strings.Cut(line, "="); inside && strings.TrimSpace(key) == "name" {
			out.crates[out.name(firstString(value))] = true
		}
	}
	return true
}

func readPDM(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if !localPath(p.lines, local, pathKeyRE) {
			p.listedRequirements(out.depend)
		}
	}
	return !cutOff(content)
}

var (
	pathKeyRE   = regexp.MustCompile(`^path\s*=\s*(.*)`)
	urlKeyRE    = regexp.MustCompile(`^url\s*=\s*(.*)`)
	uvPathKeyRE = regexp.MustCompile(`^source\s*=\s*\{\s*(?:virtual|editable|directory)\s*=\s*(.*)`)
)

// localPath reports whether the first line that key matches names a package of the project.
func localPath(lines []string, local func(string) bool, key *regexp.Regexp) bool {
	for _, line := range lines {
		if m := key.FindStringSubmatch(line); m != nil {
			return local(firstString(m[1]))
		}
	}
	return false
}

// uvNameRE matches the name in an entry such as { name = "requests", specifier = ">=2" }.
var uvNameRE = regexp.MustCompile(`\{\s*name\s*=\s*"([^"]*)"`)

func readUV(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if localPath(p.source, local, uvPathKeyRE) {
			continue
		}
		for _, line := range p.lines {
			for _, m := range uvNameRE.FindAllStringSubmatch(line, -1) {
				out.depend(m[1])
			}
		}
	}
	return !cutOff(content)
}

// tomlKeyRE matches a key at the start of a line.
var tomlKeyRE = regexp.MustCompile(`^"?([A-Za-z0-9][A-Za-z0-9._-]*)"?\s*=`)

func readPoetry(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if slices.Contains(p.source, `type = "directory"`) && localPath(p.source, local, urlKeyRE) {
			continue
		}
		inside := false
		for _, line := range p.lines {
			if strings.HasPrefix(line, "[") {
				table := strings.Trim(line, "[] ")
				inside = table == "package.dependencies"
				if name, ok := strings.CutPrefix(table, "package.dependencies."); ok { // Poetry before 1.1
					out.depend(strings.Trim(name, `"'`))
				}
			} else if m := tomlKeyRE.FindStringSubmatch(line); inside && m != nil {
				out.depend(m[1])
			}
		}
	}
	return !cutOff(content)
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
			name, version, _ := strings.Cut(text, " ")
			version, _, _ = strings.Cut(strings.Trim(version, "()"), "-") // the platform follows
			out.lock(name, version)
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
		Version string
		Require looseMap
		Provide looseMap
		Replace looseMap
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
		out.lock(p.Name, p.Version)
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
	Version      string
	Requires     looseMap
	Dependencies map[string]npmV1
}

func (d npmV1) read(out *found) {
	out.dependNPMSets(d.Requires)
	for name, child := range d.Dependencies {
		out.lock(name, child.Version)
		child.read(out)
	}
}

func readNPM(content []byte, local func(string) bool, out *found) bool {
	var lock struct {
		Packages map[string]struct {
			Name                 string
			Version              string
			Link                 bool
			Dependencies         looseMap
			OptionalDependencies looseMap
			PeerDependencies     looseMap
			DevDependencies      looseMap // only of a workspace
		}
		Dependencies map[string]npmV1
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	for slot, p := range lock.Packages {
		if i := strings.LastIndex(slot, "node_modules/"); i >= 0 {
			name := slot[i+len("node_modules/"):]
			out.lock(name, p.Version)
			if p.Name != "" {
				out.lock(p.Name, p.Version)
				out.alias(name, p.Name)
			}
		} else if slot == "" || local(slot) {
			continue // the project and its workspaces
		} else {
			out.dependNPMSets(p.DevDependencies)
		}
		out.dependNPMSets(p.Dependencies, p.OptionalDependencies, p.PeerDependencies)
	}
	if len(lock.Packages) == 0 { // the first version, which leaves out the peers of a package
		npmV1{Dependencies: lock.Dependencies}.read(out)
		return false
	}
	return true
}

// yarnEntryRE matches a dependency of a yarn.lock entry: a name, quoted or not, and a range after a space or a colon.
var yarnEntryRE = regexp.MustCompile(`^"?(@?[^"@\s:][^"@\s:]*)"?:?\s+"?([^"]*)"?$`)

// readYarn is complete only for the format of Yarn 2 and later. The first one leaves out the peers of a package.
func readYarn(content []byte, local func(string) bool, out *found) bool {
	own, section, base := false, "", 0
	peers := false
	var names []string // of the entry
	for line := range strings.Lines(string(content)) {
		line = strings.TrimRight(line, "\r\n")
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		switch {
		case text == "" || text[0] == '#':
		case indent == 0:
			own, section, base, names = false, "", 0, nil
			peers = peers || text == "__metadata:"
			for descriptor := range strings.SplitSeq(strings.Trim(text, `":`), ",") {
				descriptor = strings.Trim(descriptor, `" `)
				if _, dir, ok := strings.Cut(descriptor, "@workspace:"); ok && (dir == "." || local(dir)) {
					own = true
				}
				if i := strings.Index(descriptor[min(1, len(descriptor)):], "@"); i >= 0 {
					names = append(names, descriptor[:i+1])
					if target := npmTarget(descriptor[i+2:]); target != "" {
						names = append(names, target)
					}
				}
			}
		case base == 0 || indent <= base:
			base, section = indent, strings.TrimSuffix(text, ":")
			m := yarnEntryRE.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			switch m[1] {
			case "version":
				for _, name := range names {
					out.lock(name, m[2])
				}
			case "resolution": // it differs from the names when the project overrides the package
				if target := npmTarget(m[2]); target != "" {
					for _, name := range names {
						out.alias(name, target)
					}
					names = append(names, target)
					out.lock(target, m[2][strings.LastIndexAny(m[2], ":@")+1:])
				}
			}
		case !own && (section == "dependencies" || section == "optionalDependencies" || section == "peerDependencies"):
			if m := yarnEntryRE.FindStringSubmatch(text); m != nil {
				out.dependNPM(m[1], m[2])
			}
		}
	}
	return peers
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
				name, version := npmTarget(key), ""
				if name != "" {
					version = pnpmVersion(strings.TrimPrefix(key, "/")[len(name)+1:])
				}
				if field := yamlField(p, "name"); field != nil {
					name = field.Value
				}
				if field := yamlField(p, "version"); field != nil {
					version = field.Value
				}
				if name != "" {
					out.lock(name, version)
				}
				pnpmDepends(p, out)
			}
		}
	}
}

// pnpmVersion drops the peers from a version such as 1.0.0(react@17.0.0) or 1.0.0_react@17.0.0.
func pnpmVersion(text string) string {
	if i := strings.IndexAny(text, "(_"); i >= 0 {
		return text[:i]
	}
	return text
}

// maxPnpmDocuments allows for the document that pnpm adds for its own tools.
const maxPnpmDocuments = 2

func pnpmDepends(p *yaml.Node, out *found) {
	for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies", "devDependencies"} {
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

// withoutTrailingCommas drops the commas that JSON does not allow. It only moves forward.
func withoutTrailingCommas(content []byte) []byte {
	out := make([]byte, 0, len(content))
	comma := -1 // where a comma is in out that only blanks follow
	for i := 0; i < len(content); i++ {
		switch c := content[i]; c {
		case ' ', '\t', '\r', '\n':
		case ',':
			comma = len(out)
		case '}', ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case '"':
			start := i
			for i++; i < len(content) && content[i] != '"'; i++ {
				if content[i] == '\\' {
					i++
				}
			}
			out = append(out, content[start:min(i, len(content))]...)
			comma = -1
		default:
			comma = -1
		}
		if i < len(content) {
			out = append(out, content[i])
		}
	}
	return out
}

// bunName returns the last package of a slot such as parent/@scope/child.
func bunName(slot string) string {
	parts := strings.Split(slot, "/")
	if n := len(parts); n > 1 && strings.HasPrefix(parts[n-2], "@") {
		return parts[n-2] + "/" + parts[n-1]
	}
	return parts[len(parts)-1]
}

func readBun(content []byte, local func(string) bool, out *found) bool {
	content = withoutTrailingCommas(content)
	type dependencies struct {
		Dependencies         looseMap `json:"dependencies"`
		OptionalDependencies looseMap `json:"optionalDependencies"`
		PeerDependencies     looseMap `json:"peerDependencies"`
		DevDependencies      looseMap `json:"devDependencies"` // only of a workspace
	}
	var lock struct {
		Workspaces map[string]dependencies      `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	depend := func(d dependencies) {
		out.dependNPMSets(d.Dependencies, d.OptionalDependencies, d.PeerDependencies, d.DevDependencies)
	}
	for dir, d := range lock.Workspaces {
		if dir != "" && !local(dir) {
			depend(d)
		}
	}
	for slot, p := range lock.Packages {
		var id string
		if len(p) == 0 || json.Unmarshal(p[0], &id) != nil {
			return false
		}
		if i := strings.Index(id[min(1, len(id)):], "@"); i >= 0 {
			out.lock(id[:i+1], id[i+2:])
			out.alias(bunName(slot), id[:i+1])
		}
		if strings.Contains(id, "@workspace:") {
			continue
		}
		for _, field := range p[1:] {
			var deps dependencies
			if field[0] == '{' && json.Unmarshal(field, &deps) == nil {
				depend(deps)
			}
		}
	}
	return true
}
