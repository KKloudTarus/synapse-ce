package sca

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// unreadableWarning names the paths an engine would have read below the scan root and could not. The
// engine's coverage is already partial; the warning says where, so the reader can make them readable
// instead of guessing. Without it a lower bound looked clean: with src/private unreadable, SAST found 0 of
// its 2 findings and still reported complete coverage (#1823). engine names the pass, effect what was lost.
func unreadableWarning(engine string, u ports.UnreadablePaths, effect string) string {
	shown := strings.Join(u.Paths, ", ")
	if more := u.Total - len(u.Paths); more > 0 {
		if shown != "" {
			shown += ", "
		}
		shown += fmt.Sprintf("and %d more", more)
	}
	return fmt.Sprintf("%s could not read %d path(s) below the scan root, so %s: %s. Make them readable to the user running the scan",
		engine, u.Total, effect, shown)
}
