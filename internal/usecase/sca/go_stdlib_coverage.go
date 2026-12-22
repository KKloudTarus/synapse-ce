package sca

import (
	"fmt"
	"strings"
)

// goStdlibUnassessedWarning names the Go binaries whose standard library was not checked against advisories
// because their build information records a development, custom or missing Go version. The paths are a
// bounded prefix; total is exact, so the warning says how many were left out.
func goStdlibUnassessedWarning(total int, paths []string) string {
	noun := "binary"
	if total != 1 {
		noun = "binaries"
	}
	msg := fmt.Sprintf("Go standard library not assessed in %d %s: the build information records a development, custom or missing Go version, so standard library advisories were not matched", total, noun)
	if len(paths) == 0 {
		return msg
	}
	msg += " (" + strings.Join(paths, ", ")
	if extra := total - len(paths); extra > 0 {
		msg += fmt.Sprintf(", and %d more", extra)
	}
	return msg + ")"
}
