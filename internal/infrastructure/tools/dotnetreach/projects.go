package dotnetreach

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
)

const (
	maxViewWork = 100_000_000 // steps to compare the restore graphs of one scan
	maxViewKept = 10_000_000  // packages and projects that are kept for that
)

// projectViews compares the projects in the restore graphs of one scan. What a graph shows of a project that it
// references differs from the own graph of that project when only the latter was restored again.
type projectViews struct {
	paths   map[string]uint32 // projects by lowercased path, from 1. The scanned ones come first.
	scanned uint32
	empty   map[uint32]bool   // scanned projects known to have no references
	texts   map[string]uint32 // ids and ranges, from 1
	entries map[string][]use  // by the JSON that the graphs repeat for a project
	sets    map[[sha256.Size]byte]uint32
	limits  map[uint32]string // restore pruning ranges by interned text ID
	pruned  [][]uint64        // the different sets of packages that NuGet leaves out, because the framework has them
	targets map[string]targetFramework
	exports map[uint32][]export
	views   map[uint32]map[[sha256.Size]byte]view
	data    []byte
	work    int
	kept    int
	stale   bool
}

type use struct{ id, version uint32 }

// Keep the request as written for pruning. A floating version's lowest
// possible value is useful for comparing graphs but cannot prove pruning.
type exportedUse struct {
	key     uint64
	request string
}

// export is what reaches the projects that reference this one, for one of its frameworks.
type export struct {
	framework targetFramework
	uses      []exportedUse // sorted: a package and its range, or a project
	unsure    bool          // whether the project files ask for something else
	pruned    []uint64      // sorted
}

// view is what one graph shows of a project that it references.
type view struct {
	framework targetFramework // of the project
	consumer  targetFramework // of the graph
	uses      []uint64
	pruned    uint32 // in projectViews.pruned
}

const projectUse = 1 << 63

func packageUse(id, version uint32) uint64 { return uint64(id)<<32 | uint64(version) }

// ReferencesNone describes the project before imports such as .csproj.user
// are evaluated. The final build can still request dependencies or change
// the privacy of implicit SDK packages.
func noReferences(project srcimports.DotNetProject) bool {
	if !project.ReferencesNone || len(project.Packages) != 0 {
		return false
	}
	for _, asked := range project.Asked {
		if len(asked.Packages) != 0 || len(asked.Projects) != 0 || len(asked.Changed) != 0 {
			return false
		}
	}
	return true
}

func newProjectViews(projects []srcimports.DotNetProject) *projectViews {
	v := &projectViews{limits: map[uint32]string{}, paths: make(map[string]uint32, len(projects)), texts: map[string]uint32{}, entries: map[string][]use{}, sets: map[[sha256.Size]byte]uint32{}, targets: map[string]targetFramework{}, exports: map[uint32][]export{}, views: map[uint32]map[[sha256.Size]byte]view{}}
	v.empty = make(map[uint32]bool)
	for _, project := range projects {
		if p := strings.ToLower(project.Path); v.paths[p] == 0 {
			v.paths[p] = uint32(len(v.paths) + 1)
			if noReferences(project) {
				v.empty[v.paths[p]] = true
			}
		}
	}
	v.scanned = uint32(len(v.paths))
	return v
}

func (v *projectViews) spend(work, kept int) bool {
	v.work, v.kept = v.work+work, v.kept+kept
	v.stale = v.stale || v.work > maxViewWork || v.kept > maxViewKept
	return !v.stale
}

func (v *projectViews) text(s string) uint32 {
	if !v.spend(1+len(s)/32, 0) {
		return 0
	}
	n, known := v.texts[s]
	if !known && v.spend(0, 2+len(s)/8) {
		n = uint32(len(v.texts) + 1)
		v.texts[s] = n
	}
	return n
}

// project returns the number of the project at p, a path relative to dir, or 0 when the limit is reached.
func (v *projectViews) project(dir, p string) uint32 {
	if len(p) > maxPath || !v.spend(1+(len(dir)+len(p))/16, 0) {
		return 0
	}
	p = strings.ToLower(path.Join(dir, strings.ReplaceAll(p, `\`, "/")))
	n, known := v.paths[p]
	if !known && v.spend(0, 2+len(p)/8) {
		n = uint32(len(v.paths) + 1)
		v.paths[p] = n
	}
	return n
}

// projectReferences returns the projects that the one at the lowercased path project referenced when it was
// restored, for each framework. The value tells whether the reference also reaches the projects that reference this one.
func (v *projectViews) projectReferences(assets assetsFile, project string) map[string]map[uint32]bool {
	from := assets.Project.Restore.ProjectPath
	if len(from) > maxPath {
		v.stale = true
		return nil
	}
	// The paths are absolute on the machine that ran the restore.
	from = path.Dir(strings.ToLower(strings.ReplaceAll(from, `\`, "/"))) + "/"
	references := map[string]map[uint32]bool{}
	for name, framework := range assets.Project.Restore.Frameworks {
		name = strings.ToLower(cmp.Or(framework.TargetAlias, name))
		if references[name] != nil {
			v.stale = true
			return nil
		}
		references[name] = make(map[uint32]bool, len(framework.ProjectReferences))
		for p, reference := range framework.ProjectReferences {
			if len(p) > maxPath || !v.spend(1+(len(from)+len(p))/8, 1) {
				v.stale = true
				return nil
			}
			p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
			same := 0
			for i := 0; i < min(len(from), len(p)) && from[i] == p[i]; i++ {
				if from[i] == '/' {
					same = i + 1
				}
			}
			if n := v.project(path.Dir(project), strings.Repeat("../", strings.Count(from[same:], "/"))+p[same:]); n != 0 {
				references[name][n] = !strings.EqualFold(reference.PrivateAssets, "All")
			}
		}
	}
	return references
}

// sameProjects reports whether the restore had the projects that the project references now.
func (v *projectViews) sameProjects(asked []srcimports.AskedProject, recorded map[uint32]bool) bool {
	seen := make(map[uint32]bool, len(recorded))
	for _, reference := range asked {
		found := false
		for _, p := range reference.Paths {
			if !v.spend(1+len(p)/16, 0) {
				return false
			}
			if _, ok := recorded[v.paths[p]]; ok {
				found, seen[v.paths[p]] = true, true
			}
		}
		if !found {
			return false
		}
	}
	for n := range recorded {
		if n <= v.scanned && !seen[n] {
			return false
		}
	}
	return true
}

func privacyOf(recorded string) srcimports.Privacy {
	if strings.EqualFold(recorded, "All") {
		return srcimports.Private
	}
	return srcimports.Shared
}

// add records the graph of the project at the lowercased path project, for which its files ask now.
func (v *projectViews) add(assets assetsFile, project string, references map[string]map[uint32]bool, asked map[string]srcimports.AskedPackages) {
	if v.stale {
		return
	}
	number := v.paths[project]
	// A package pruned in one target may still be required in another. NuGet
	// uses both long and short names for the same framework across graph sections.
	pruned := make(map[targetFramework]uint32)
	// A scanned project with possible dependencies needs a view for each
	// direct consumer. Without one, current never checks its privacy.
	type consumerKey struct {
		framework targetFramework
		unknown   uint32
	}
	keyFor := func(f targetFramework, name string) consumerKey {
		key := consumerKey{framework: f}
		if f.family == unknownFamily {
			// Keep distinct unsupported frameworks apart, ignoring the runtime.
			name, _, _ = strings.Cut(name, "/")
			key.unknown = v.text(strings.ToLower(name))
		}
		return key
	}
	direct := make(map[consumerKey][]uint32)
	pending := make(map[consumerKey]bool)
	empty := v.set(nil)
	for name, framework := range assets.Project.Frameworks {
		if !v.spend(1, 12+3*len(framework.Dependencies)+len(framework.PackagesToPrune)) {
			return
		}
		own := export{framework: v.target(name)}
		key := keyFor(own.framework, name)
		alias := strings.ToLower(cmp.Or(framework.TargetAlias, name))
		now, unclear := asked[""]
		if !unclear {
			now = asked[alias]
		}
		for id, dependency := range framework.Dependencies {
			id = strings.ToLower(id)
			recorded := privacyOf(dependency.SuppressParent)
			if version, known := now.Packages[id]; known {
				own.unsure = own.unsure || version.Privacy != recorded
			} else {
				if !v.spend(len(now.Changed), 0) {
					return
				}
				own.unsure = own.unsure || slices.ContainsFunc(now.Changed, func(ids map[string]bool) bool { return ids[id] || ids[""] })
			}
			if recorded == srcimports.Shared {
				request := cmp.Or(dependency.Override, dependency.Version)
				key := packageUse(v.text(id), v.text(normalRange(lowestVersion(request))))
				if len(request) > maxVersionLength {
					request = ""
				}
				own.uses = append(own.uses, exportedUse{key: key, request: request})
			}
		}
		privacy := map[uint32]srcimports.Privacy{}
		for _, reference := range now.Projects {
			if len(reference.Paths) == 0 {
				// An unresolved reference cannot match a restore. Stop before
				// replaying the same list for every possible framework.
				v.stale = true
				return
			}
			for _, p := range reference.Paths {
				if !v.spend(1+len(p)/16, 0) {
					return
				}
				n := v.paths[p]
				if known, twice := privacy[n]; twice && known != reference.Privacy {
					privacy[n] = srcimports.PrivacyUnknown
				} else {
					privacy[n] = reference.Privacy
				}
			}
		}
		for n, reaches := range references[alias] {
			if !v.spend(1, 3) {
				return
			}
			if n <= v.scanned && !v.empty[n] {
				direct[key] = append(direct[key], n)
				pending[key] = true
			}
			recorded := srcimports.Private
			if reaches {
				recorded = srcimports.Shared
			}
			if now, known := privacy[n]; known {
				own.unsure = own.unsure || now != recorded
			}
			if reaches {
				own.uses = append(own.uses, exportedUse{key: projectUse | uint64(n)})
			}
		}
		for id, raw := range framework.PackagesToPrune {
			var limit string
			if len(raw) > maxVersionLength+2 || json.Unmarshal(raw, &limit) != nil {
				continue
			}
			n := v.text(limit)
			v.limits[n] = limit
			own.pruned = append(own.pruned, packageUse(v.text(strings.ToLower(id)), n))
		}
		slices.SortFunc(own.uses, func(a, b exportedUse) int { return cmp.Compare(a.key, b.key) })
		slices.Sort(own.pruned)
		if own.framework.family != unknownFamily {
			set := v.set(own.pruned)
			if previous, ok := pruned[own.framework]; ok && previous != set {
				v.stale = true
				return
			}
			pruned[own.framework] = set
		}
		v.exports[number] = append(v.exports[number], own)
	}

	numbers := map[string]uint32{} // of the projects, by library key
	names := map[uint32]uint32{}   // the same by the text of the lowercased name
	for key, library := range assets.Libraries {
		if strings.EqualFold(library.Type, "project") {
			name, _, _ := strings.Cut(strings.ToLower(key), "/")
			numbers[key] = v.project(path.Dir(project), library.Path)
			names[v.text(name)] = numbers[key]
		}
	}
	var uses []uint64
	for target, entries := range assets.Targets {
		consumer := v.target(target)
		consumerID := keyFor(consumer, target)
		present := make(map[uint32]bool)
		set, ok := pruned[consumer]
		if !ok {
			set = empty
		}
		for key, entry := range entries {
			if numbers[key] == 0 {
				continue
			}
			if strings.EqualFold(entry.Type, "project") {
				present[numbers[key]] = true
			}
			dependencies := v.dependencies(entry.Dependencies)
			if !v.spend(1+len(dependencies)/4, 0) {
				return
			}
			uses = uses[:0]
			for _, dependency := range dependencies {
				if n, isProject := names[dependency.id]; isProject {
					uses = append(uses, projectUse|uint64(n))
				} else {
					uses = append(uses, packageUse(dependency.id, dependency.version))
				}
			}
			slices.Sort(uses)
			v.see(numbers[key], view{framework: v.target(entry.Framework), consumer: consumer, uses: uses, pruned: set})
		}
		// Check each runtime target before accepting this framework.
		for _, n := range direct[consumerID] {
			if !v.spend(1, 0) || !present[n] {
				v.stale = true
				return
			}
		}
		delete(pending, consumerID)
	}
	if len(pending) != 0 {
		v.stale = true
	}
}

// dependencies returns what recorded, the dependencies of a target entry, has. The graphs repeat it for each project that
// reaches the entry.
func (v *projectViews) dependencies(recorded json.RawMessage) []use {
	if len(recorded) == 0 {
		return nil
	}
	uses, known := v.entries[string(recorded)]
	if known || !v.spend(1+len(recorded)/8, 2+len(recorded)/8) {
		return uses
	}
	var dependencies map[string]string
	_ = json.Unmarshal(recorded, &dependencies) // what is no version matches none
	for id, version := range dependencies {
		uses = append(uses, use{v.text(strings.ToLower(id)), v.text(normalRange(version))})
	}
	v.entries[string(recorded)] = uses
	return uses
}

// set returns the number of a sorted set of packages.
func (v *projectViews) set(packages []uint64) uint32 {
	key := v.hash(packages)
	n, known := v.sets[key]
	if !known {
		n = uint32(len(v.pruned))
		v.sets[key] = n
		v.pruned = append(v.pruned, packages)
	}
	return n
}

func (v *projectViews) hash(lists ...[]uint64) [sha256.Size]byte {
	v.data = v.data[:0]
	for _, list := range lists {
		v.data = binary.LittleEndian.AppendUint64(v.data, uint64(len(list)))
		for _, n := range list {
			v.data = binary.LittleEndian.AppendUint64(v.data, n)
		}
	}
	v.spend(1+len(v.data)/64, 0)
	return sha256.Sum256(v.data)
}

// see records what a graph shows of a project. It does not keep the slice of seen.
func (v *projectViews) see(project uint32, seen view) {
	from := [...]uint64{uint64(seen.framework.family), uint64(seen.framework.version), uint64(seen.consumer.family), uint64(seen.consumer.version), uint64(v.text(seen.consumer.platform)), uint64(seen.consumer.platformVersion), uint64(seen.pruned)}
	key := v.hash(from[:], seen.uses)
	if v.views[project] == nil {
		v.views[project] = map[[sha256.Size]byte]view{}
	}
	if _, known := v.views[project][key]; !known && v.spend(0, 12+len(seen.uses)) {
		seen.uses = slices.Clone(seen.uses)
		v.views[project][key] = seen
	}
}

// agree reports whether each view of a project is what the own graph of that project has for the framework that NuGet
// chose.
func (v *projectViews) agree() bool {
	for project, views := range v.views {
		exports := v.exports[project]
		if len(exports) == 0 {
			exports = []export{{}} // it references nothing, or the scan notices elsewhere that it is not restored
		}
		// Bound the cross-product of consumer views and exported frameworks
		// by the graph entries for this project. Include dependency comparisons
		// in the same budget, independently of the scan-wide hard limit.
		size := len(views) + len(exports)
		for _, own := range exports {
			size += len(own.uses)
		}
		for _, seen := range views {
			size += len(seen.uses)
		}
		const stepsPerEntry = 64
		budget := stepsPerEntry * size
		if len(views) > budget/(1+len(exports)) {
			return false
		}
		start := v.work
		for _, seen := range views {
			if !v.spend(1+len(exports), 0) || !v.current(seen, exports) || v.work-start > budget {
				return false
			}
		}
	}
	return !v.stale
}

// current reports whether NuGet would choose the framework of the view again, and find there what the view has.
func (v *projectViews) current(seen view, exports []export) bool {
	var nearest, chosen nearness
	for _, own := range exports {
		n := own.framework.nearness(seen.consumer)
		nearest = nearest.max(n)
		if own.framework.is(seen.framework) {
			chosen = chosen.max(n)
		}
	}
	found := false
	for _, own := range exports {
		// Two zero scores do not establish compatibility. Keep the fallback for
		// unknown frameworks, including a project with no restore information.
		if chosen == (nearness{}) && seen.consumer.family != unknownFamily && own.framework.family != unknownFamily {
			continue
		}
		// The graph leaves the platform of the chosen framework out, so each of these can be it.
		if own.framework.is(seen.framework) && own.framework.nearness(seen.consumer) == chosen {
			if own.unsure {
				return false
			}
			found = found || v.same(seen, own)
		}
	}
	return found && chosen == nearest
}

func (v *projectViews) same(seen view, own export) bool {
	if !v.spend(1+len(own.uses)+len(seen.uses), 0) {
		return false
	}
	found := 0
	for _, use := range own.uses {
		if found < len(seen.uses) && seen.uses[found] == use.key {
			found++
			continue
		}
		if !v.prunes(v.pruned[seen.pruned], use) && !v.prunes(own.pruned, use) {
			return false
		}
	}
	return found == len(seen.uses)
}

// NuGet writes a pruning limit as an upper bound, for example (,5.0.32767].
// Only a stable numeric minimum or exact version can establish that a missing
// dependency fits. Unknown ranges and project references cannot justify it.
func (v *projectViews) prunes(set []uint64, use exportedUse) bool {
	if len(set) == 0 || use.key&projectUse != 0 || use.request == "" {
		return false
	}
	id := use.key &^ 0xffffffff
	i, _ := slices.BinarySearch(set, id)
	if i == len(set) || set[i]&^0xffffffff != id {
		return false
	}
	// Case variants with separate limits are ambiguous.
	if i+1 < len(set) && set[i+1]&^0xffffffff == id {
		return false
	}
	limit := strings.TrimSpace(v.limits[uint32(set[i])])
	if len(limit) < 4 || !strings.HasPrefix(limit, "(,") {
		return false
	}
	end := limit[len(limit)-1]
	if end != ')' && end != ']' {
		return false
	}
	request := strings.TrimSpace(use.request)
	if strings.HasPrefix(request, "[") {
		switch {
		case strings.HasSuffix(request, "]"):
			request = request[1 : len(request)-1]
		case strings.HasSuffix(request, ")"):
			minimum, rest, ok := strings.Cut(request[1:len(request)-1], ",")
			if !ok || strings.TrimSpace(rest) != "" {
				return false
			}
			request = minimum
		}
	}
	version, known := numericVersion(request)
	upper, valid := numericVersion(limit[2 : len(limit)-1])
	if !known || !valid {
		return false
	}
	order := slices.Compare(version[:], upper[:])
	return order < 0 || order == 0 && end == ']'
}

func numericVersion(text string) ([4]uint32, bool) {
	var version [4]uint32
	parts := strings.Split(strings.TrimSpace(text), ".")
	if len(parts) > len(version) {
		return version, false
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 31)
		if err != nil {
			return version, false
		}
		version[i] = uint32(n)
	}
	return version, true
}

// floatingLabelRE matches a floating prerelease label with the digit before it.
var floatingLabelRE = regexp.MustCompile(`\d-[0-9A-Za-z.\-]*\*`)

// lowestVersion returns a range in which the lowest version stands for a floating one. That is what NuGet records for
// the projects that reference this one.
func lowestVersion(version string) string {
	if len(version) > maxVersionLength || !strings.Contains(version, "*") {
		return version
	}
	version = floatingLabelRE.ReplaceAllStringFunc(version, func(label string) string { return strings.TrimRight(label, "*.-") })
	return strings.ReplaceAll(version, "*", "0")
}

func (v *projectViews) target(name string) targetFramework {
	framework, known := v.targets[name]
	if !known && v.spend(1+min(len(name), maxVersionLength)/8, 4+len(name)/8) {
		framework = parseFramework(name)
		v.targets[name] = framework
	}
	return framework
}

type frameworkFamily uint8

const (
	unknownFamily frameworkFamily = iota
	standardFamily
	desktopFamily
	coreFamily // .NET Core and .NET
)

type targetFramework struct {
	family          frameworkFamily
	version         int    // 80000 for 8.0, and 40702 for 4.7.2
	platform        string // lowercased
	platformVersion int
}

// frameworkRE matches both forms that NuGet writes: net8.0-windows7.0 and .NETCoreApp,Version=v8.0. A runtime can follow.
var frameworkRE = regexp.MustCompile(`(?i)^\.?(netstandard|netcoreapp|netframework|net)(?:,version=v)?(\d{1,2}(?:\.\d{1,2}){1,2}|\d{2,3})(?:-([a-z]+)([\d.]{0,20}))?(?:/.*)?$`)

func parseFramework(name string) targetFramework {
	if len(name) > maxVersionLength {
		return targetFramework{}
	}
	m := frameworkRE.FindStringSubmatch(name)
	if m == nil {
		return targetFramework{}
	}
	parts := strings.Split(m[2], ".")
	if len(parts) == 1 {
		parts = strings.Split(m[2], "") // net472
	}
	framework := targetFramework{version: versionNumber(parts, 3, 100), platform: strings.ToLower(m[3]), platformVersion: versionNumber(strings.Split(m[4], "."), 3, 100_000)}
	switch family := strings.ToLower(m[1]); {
	case family == "netstandard":
		framework.family = standardFamily
	case family == "netcoreapp", family == "net" && framework.version >= 50000:
		framework.family = coreFamily
	default:
		framework.family = desktopFamily
	}
	return framework
}

// versionNumber returns a number that sorts as the first count parts, which are below base.
func versionNumber(parts []string, count, base int) int {
	number := 0
	for i := range count {
		part := 0
		if i < len(parts) {
			part, _ = strconv.Atoi(parts[i])
		}
		number = number*base + min(part, base-1)
	}
	return number
}

// is reports whether both are the same framework apart from the platform, as far as they are known.
func (f targetFramework) is(other targetFramework) bool {
	return f.family == unknownFamily || other.family == unknownFamily || f.family == other.family && f.version == other.version
}

// nearness tells how near a framework is to that of the project that uses it. The zero value stands for one that does
// not fit, or is not known.
type nearness struct{ group, version, platform, platformVersion int }

func (n nearness) max(other nearness) nearness {
	if cmp.Or(cmp.Compare(n.group, other.group), cmp.Compare(n.version, other.version), cmp.Compare(n.platform, other.platform), cmp.Compare(n.platformVersion, other.platformVersion)) < 0 {
		return other
	}
	return n
}

// nearness follows the choice of NuGet: the same family goes first, then .NET Standard, then .NET Framework for .NET.
func (f targetFramework) nearness(consumer targetFramework) nearness {
	if f.platform != "" && (f.platform != consumer.platform || f.platformVersion > consumer.platformVersion) {
		return nearness{}
	}
	switch {
	case f.family == unknownFamily || consumer.family == unknownFamily:
	case f.family == consumer.family && f.version <= consumer.version:
		n := nearness{group: 3, version: f.version}
		if f.platform != "" {
			n.platform, n.platformVersion = 1, f.platformVersion
		}
		return n
	case f.family == standardFamily && f.version <= consumer.highestStandard():
		return nearness{group: 2, version: f.version}
	case f.family == desktopFamily && consumer.family == coreFamily:
		// The SDK tries net461 first, and then the later ones in order.
		const first = 40601
		if f.version > first {
			return nearness{group: 1, version: first - f.version}
		}
		return nearness{group: 1, version: f.version}
	}
	return nearness{}
}

// highestStandard returns the highest version of .NET Standard that a framework can use.
func (f targetFramework) highestStandard() int {
	steps := map[frameworkFamily][][2]int{
		coreFamily:    {{30000, 20100}, {20000, 20000}, {10000, 10600}},
		desktopFamily: {{40601, 20000}, {40600, 10300}, {40501, 10200}, {40500, 10100}},
	}
	for _, step := range steps[f.family] {
		if f.version >= step[0] {
			return step[1]
		}
	}
	return 0
}
