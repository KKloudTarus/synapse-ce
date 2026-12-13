package licensefile

import (
	"os"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// A vendor path without a version is usable only when one release owns it.
// A present modules.txt is authoritative, including records for replacements.
func goNoticeIndex(root *os.Root, comps []sbom.Component) map[string]int {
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
		return nil
	}
	if info, err := root.Lstat("vendor"); err != nil || !info.IsDir() {
		return nil
	}
	const path = "vendor/modules.txt"
	info, err := root.Lstat(path)
	if os.IsNotExist(err) {
		return index
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxLicenseBytes {
		return nil
	}
	selected := map[string]int{}
	for line := range strings.Lines(string(readCapped(root, path, info))) {
		if !strings.HasPrefix(line, "# ") {
			continue
		}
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
			selected[name] = i
		}
	}
	return selected
}
