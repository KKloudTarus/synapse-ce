// Package packagenames joins what each language knows about the names of a package.
package packagenames

import (
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/pkgmentions"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/srcimports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/pyreach"
)

// Other returns the names that a command, a setting or source can use for a package instead of its own. An empty one
// means that the package can run without being named.
func Other(purlType, pkg string) []string {
	names := pkgmentions.OtherNames(purlType, pkg)
	switch purlType {
	case "pypi":
		return append(names, pyreach.ImportCandidates(pkg)...)
	case "composer":
		return append(names, srcimports.PHPCandidates(pkg)...)
	case "gem":
		return append(names, srcimports.RubyCandidates(pkg)...)
	}
	return names
}
