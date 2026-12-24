package licensefile

import (
	"os"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// A vendor path without a version is usable only when one release owns it.
// A present modules.txt is authoritative, including records for replacements. It also lists the packages
// that the build needs, returned sorted for each component.
func goNoticeIndex(root *os.Root, comps []sbom.Component) (modules map[string]int, packages map[int][]string) {
	index := make(map[string]int)
	for i, c := range comps {
		if c.FirstParty || c.Name == "" || c.Version == "" || c.PURL != "pkg:golang/"+c.Name+"@"+c.Version {
			continue
		}
		for _, key := range []string{c.Name, c.Name + "@" + c.Version} {
			if _, duplicate := index[key]; duplicate {
				index[key] = -1
			} else {
				index[key] = i
			}
		}
	}
	if len(index) == 0 {
		return nil, nil
	}
	if info, err := root.Lstat("vendor"); err != nil || !info.IsDir() {
		return nil, nil
	}
	const path = "vendor/modules.txt"
	info, err := root.Lstat(path)
	if os.IsNotExist(err) {
		return index, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxLicenseBytes {
		return nil, nil
	}
	selected := map[string]int{}
	packages = map[int][]string{}
	owner := -1 // component of the module whose packages follow
	for line := range strings.Lines(string(readCapped(root, path, info))) {
		if !strings.HasPrefix(line, "# ") {
			if pkg := strings.TrimSpace(line); owner >= 0 && pkg != "" && !strings.HasPrefix(pkg, "#") {
				packages[owner] = append(packages[owner], pkg)
			}
			continue
		}
		owner = -1
		words := strings.Fields(line)
		if len(words) < 2 {
			continue
		}
		name := words[1]
		_, dup := selected[name]
		selected[name] = -1
		if dup || len(words) != 3 {
			continue
		}
		if i, ok := index[name+"@"+words[2]]; ok {
			selected[name], owner = i, i
		}
	}
	for _, list := range packages {
		slices.Sort(list)
	}
	return selected, packages
}
