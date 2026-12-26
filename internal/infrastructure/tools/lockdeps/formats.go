package lockdeps

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// tomlPackage is one [[package]] table of a lock file.
type tomlPackage struct {
	dir     string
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
		if strings.HasPrefix(line, "[") {
			header, _, _ := strings.Cut(line, "#")
			line = strings.TrimSpace(header)
		}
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

// cutOff rejects unfinished strings, lists and inline tables even before trailing comments.
func cutOff(content []byte) bool {
	var quote byte
	closing := make([]byte, 0, 64)
	for i := 0; i < len(content); i++ {
		c := content[i]
		if quote != 0 {
			switch {
			case c == quote:
				quote = 0
			case c == '\n':
				return true
			case c == '\\' && quote == '"':
				i++
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case '[', '{':
			if len(closing) == cap(closing) {
				return true
			}
			if c == '{' {
				closing = append(closing, '}')
			} else {
				closing = append(closing, ']')
			}
		case ']', '}':
			if len(closing) == 0 || closing[len(closing)-1] != c {
				return true
			}
			closing = closing[:len(closing)-1]
		}
	}
	return len(closing) != 0 || quote != 0
}

func firstString(text string) string {
	for first := range tomlStrings(text) {
		return first
	}
	return ""
}

// requirementRE matches the name at the start of a requirement such as "serde 1.0.2" or "requests[socks]>=2".
var requirementRE = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

// listedRequirements passes on the names in the list `dependencies = [...]` of a package.
func (p tomlPackage) listedRequirements(depend func(string)) bool {
	open := false
	for _, line := range p.lines {
		if key, _, found := strings.Cut(line, "="); found && !open && strings.TrimSpace(key) == "dependencies" {
			open = true
			_, value, _ := strings.Cut(line, "=")
			value = strings.TrimSpace(value)
			if !strings.HasPrefix(value, "[") {
				return false
			}
			line = value[1:]
		}
		if !open {
			continue
		}
		for text := range tomlStrings(line) {
			if name := requirementRE.FindStringSubmatch(text); name != nil {
				depend(name[1])
			}
		}
		quote := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if c == '\\' && quote == '"' {
					i++
				} else if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '#' {
				break
			} else if c == ']' {
				rest := strings.TrimSpace(line[i+1:])
				if rest != "" && rest[0] != '#' {
					return false
				}
				open = false
				break
			} else if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != ',' {
				return false
			}
		}
		if quote != 0 {
			return false
		}
	}
	return !open
}

// readCargo leaves the packages without a source to finish. Cargo.lock does not say where they lie.
func readCargo(content []byte, _ func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		if out.locked[ports.LockedPackage(out.name(p.name), p.version)] {
			if out.duplicateCrates == nil {
				out.duplicateCrates = map[[2]string]bool{}
			}
			out.duplicateCrates[[2]string{p.name, p.version}] = true
		}
		out.lock(p.name, p.version)
		depend := out.depend
		if len(p.source) == 0 {
			depend = func(string) {}
			p.dir = out.dir
			out.unplaced = append(out.unplaced, p)
		}
		if !p.listedRequirements(depend) {
			return false
		}
	}
	return !cutOff(content)
}

// Only a matching local crate can account for a source-less lock entry.
func readCrate(content []byte, _ func(string) bool, out *found) bool {
	inside := false
	var name, version string
	for line := range strings.Lines(string(content)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section, _, _ := strings.Cut(line, "#")
			inside = strings.TrimSpace(section) == "[package]"
		} else if key, value, _ := strings.Cut(line, "="); inside {
			switch strings.TrimSpace(key) {
			case "name":
				name = firstString(value)
			case "version":
				version = firstString(value)
			}
		}
	}
	if name != "" {
		out.crates[out.dir] = [2]string{name, version}
	}
	return true
}

func readPDM(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if !localPath(p.lines, local, pathKeyRE) {
			if !p.listedRequirements(out.depend) {
				return false
			}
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
var uvNameRE = regexp.MustCompile(`(?:^|[,{])\s*["']?name["']?\s*=\s*["']([^"']+)["']`)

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
var tomlKeyRE = regexp.MustCompile(`^["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=`)

func readPoetry(content []byte, local func(string) bool, out *found) bool {
	for _, p := range tomlPackages(content) {
		out.lock(p.name, p.version)
		if slices.Contains(p.source, `type = "directory"`) && localPath(p.source, local, urlKeyRE) {
			continue
		}
		inside, extras := false, false
		for _, line := range p.lines {
			if strings.HasPrefix(line, "[") {
				table := strings.Trim(line, "[] ")
				inside = table == "package.dependencies"
				if name, ok := strings.CutPrefix(table, "package.dependencies."); ok { // Poetry before 1.1
					out.depend(strings.Trim(name, `"'`))
				}
				extras = table == "package.extras"
			} else if extras { // the package can load them when they are installed
				for text := range tomlStrings(line) {
					if name := requirementRE.FindStringSubmatch(text); name != nil {
						out.depend(name[1])
					}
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
func readComposer(content []byte, local func(string) bool, out *found) bool {
	type pkg struct {
		Name     string
		Version  string
		Require  composerMap
		Provide  composerMap
		Replace  composerMap
		Dist     struct{ Type, URL string }
		Bin      []string
		Suggest  composerMap
		Type     string
		Extra    looseMap
		Autoload looseMap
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
		for _, file := range p.Bin {
			out.program(p.Name, path.Base(file))
		}
		if p.Type == "composer-plugin" || p.Extra["laravel"] != nil || p.Autoload["files"] != nil {
			out.program(p.Name, "") // it is loaded without being named
		}
		for _, standard := range []string{"psr-4", "psr-0"} { // a setting or a script can name a class
			namespaces, _ := p.Autoload[standard].(map[string]any)
			for namespace := range namespaces {
				out.program(p.Name, strings.Trim(namespace, `\`))
			}
		}
		if p.Dist.Type == "path" && local(p.Dist.URL) {
			continue
		}
		for name := range p.Require {
			required[strings.ToLower(name)] = true
			out.depend(name)
		}
		for name := range p.Suggest { // the package can load it when it is installed
			out.depend(name)
		}
	}
	for _, p := range packages {
		for _, names := range []composerMap{p.Provide, p.Replace} {
			for name := range names {
				if required[strings.ToLower(name)] {
					out.depend(p.Name)
				}
			}
		}
	}
	return true
}

// PHP can encode an empty dependency map as an empty list.
type composerMap dependencyMap

func (m *composerMap) UnmarshalJSON(data []byte) error {
	if data[0] == '[' && len(bytes.TrimSpace(data[1:len(data)-1])) == 0 {
		return nil
	}
	return (*dependencyMap)(m).UnmarshalJSON(data)
}

type dependencyMap map[string]any

func (m *dependencyMap) UnmarshalJSON(data []byte) error {
	if data[0] != '{' {
		return errors.New("invalid dependency map")
	}
	return json.Unmarshal(data, (*map[string]any)(m))
}

// looseMap is empty for a value that is no map, as PHP writes an empty one.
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

func (f *found) dependNPMSets(sets ...dependencyMap) {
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
	Requires     any // legacy locks can also write true
	Dependencies map[string]npmV1
}

func (d npmV1) read(out *found) {
	requires, _ := d.Requires.(map[string]any)
	out.dependNPMSets(requires)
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
			DevDependencies      dependencyMap
			Dependencies         dependencyMap
			OptionalDependencies dependencyMap
			PeerDependencies     dependencyMap
			Bin                  json.RawMessage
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
				name = p.Name
			}
			out.commands(name, p.Bin)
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
				if _, dir, ok := strings.Cut(descriptor, "@workspace:"); ok && local(dir) {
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
				if _, workspace, ok := strings.Cut(m[2], "@workspace:"); ok {
					own = local(workspace)
				}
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
		case !own && section == "bin":
			if m := yarnEntryRE.FindStringSubmatch(text); m != nil {
				for _, name := range names {
					out.program(name, m[1])
				}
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
					if yamlField(p, "hasBin") != nil {
						out.program(name, "")
					}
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

// commands records the value of the field bin. It maps commands to files, or is the file of one command without a name
// here.
func (f *found) commands(name string, bin json.RawMessage) {
	if len(bin) == 0 {
		return
	}
	var files map[string]any
	if json.Unmarshal(bin, &files) != nil {
		f.program(name, "")
	}
	for command := range files {
		f.program(name, command)
	}
}

func readBun(content []byte, local func(string) bool, out *found) bool {
	content = withoutTrailingCommas(content)
	type deps struct {
		Dependencies         dependencyMap   `json:"dependencies"`
		DevDependencies      dependencyMap   `json:"devDependencies"`
		OptionalDependencies dependencyMap   `json:"optionalDependencies"`
		PeerDependencies     dependencyMap   `json:"peerDependencies"`
		Bin                  json.RawMessage `json:"bin"`
		BinDir               json.RawMessage `json:"binDir"`
	}
	var lock struct {
		Packages   map[string][]json.RawMessage `json:"packages"`
		Workspaces map[string]json.RawMessage   `json:"workspaces"`
	}
	if json.Unmarshal(content, &lock) != nil {
		return false
	}
	for dir, raw := range lock.Workspaces {
		var workspace deps
		if len(raw) == 0 || raw[0] != '{' || json.Unmarshal(raw, &workspace) != nil {
			return false
		}
		if dir == "" {
			dir = "."
		}
		if !local(dir) {
			out.dependNPMSets(workspace.Dependencies, workspace.DevDependencies, workspace.OptionalDependencies, workspace.PeerDependencies)
		}
	}
	for slot, p := range lock.Packages {
		var id string
		if len(p) == 0 || json.Unmarshal(p[0], &id) != nil {
			return false
		}
		name := ""
		if i := strings.Index(id[min(1, len(id)):], "@"); i >= 0 {
			name = id[:i+1]
			out.lock(name, id[i+2:])
			out.alias(bunName(slot), name)
		}
		if _, workspace, ok := strings.Cut(id, "@workspace:"); ok && local(workspace) {
			continue
		}
		for _, field := range p[1:] {
			var dependencies deps
			if field[0] == '{' {
				if json.Unmarshal(field, &dependencies) != nil {
					return false
				}
				out.dependNPMSets(dependencies.Dependencies, dependencies.DevDependencies, dependencies.OptionalDependencies, dependencies.PeerDependencies)
				out.commands(name, dependencies.Bin)
				if len(dependencies.BinDir) > 0 {
					out.program(name, "")
				}
			}
		}
	}
	return true
}
