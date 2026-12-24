// Package gitdiff computes the set of added/changed lines per file between a base ref and the working
// tree, for "new code" (Clean-as-You-Code) gating: a finding is "new" when it sits on a changed line.
// It shells out to git (argv only, no shell) and parses a --unified=0 diff. Read-only.
package gitdiff

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo"
)

// ChangedLines maps a repo-relative file path to the set of its added/changed 1-based line numbers.
type ChangedLines map[string]map[int]bool

// Has reports whether file:line was added/changed.
func (c ChangedLines) Has(file string, line int) bool {
	m, ok := c[file]
	return ok && m[line]
}

// FileChanges returns the changed lines as sorted ranges per file, for an analysis that records which lines a
// change touched. A diff without its hunks does not say how a file changed, so each one reads as modified.
func (c ChangedLines) FileChanges() []projectanalysis.FileChange {
	var out []projectanalysis.FileChange
	for _, file := range slices.Sorted(maps.Keys(c)) {
		var ranges []projectanalysis.LineRange
		for _, line := range slices.Sorted(maps.Keys(c[file])) {
			if n := len(ranges); n > 0 && ranges[n-1].End == line-1 {
				ranges[n-1].End = line
				continue
			}
			ranges = append(ranges, projectanalysis.LineRange{Start: line, End: line})
		}
		out = append(out, projectanalysis.FileChange{Status: projectanalysis.FileStatusModified, OldPath: file, NewPath: file, Added: ranges})
	}
	return out
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// Changed returns the added/changed lines between base and the working tree of dir. base is a git ref
// (branch, tag, sha); e.g. "origin/main" or a merge-base. It runs `git -C dir diff --unified=0 base -- .`.
// The person who runs the command chose the folder and the base revision.
func Changed(ctx context.Context, dir, base string) (ChangedLines, error) {
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("gitdiff: empty base ref")
	}
	if strings.HasPrefix(base, "-") {
		// Reject a ref that would be parsed as a git option (e.g. --output=...): option injection.
		return nil, fmt.Errorf("gitdiff: base ref %q must not start with '-'", base)
	}
	repo, err := gitrepo.OpenForOperator(ctx, dir, base)
	if err != nil {
		return nil, fmt.Errorf("git diff against %q: %w", base, err)
	}
	defer func() { _ = repo.Close() }()
	var stdout, stderr bytes.Buffer
	// --relative makes diff paths relative to dir (so they match finding paths, which are filepath.Rel to
	// dir) and scopes the diff to dir. --end-of-options ensures base is treated as a revision, never an
	// option (defense-in-depth with the leading-dash check). Pin machine-readable prefixes and
	// disable external diff/text conversion so Git presentation settings cannot change line identity
	// or execute repository-configured converters. argv only, no shell.
	cmd := repo.Command(ctx, "diff", "--ignore-submodules=dirty", "--relative", "--unified=0", "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--no-ext-diff", "--no-textconv", "--diff-filter=d", "--end-of-options", base, "--", ".")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if repo.Partial {
			return nil, fmt.Errorf("git diff against %q: %w: this is a partial clone and Synapse does not download missing objects; run `git fetch --refetch --no-filter` first: %s", base, err, strings.TrimSpace(stderr.String()))
		}
		return nil, fmt.Errorf("git diff against %q: %w: %s", base, err, strings.TrimSpace(stderr.String()))
	}
	return parseDiff(stdout.Bytes()), nil
}

// parseDiff extracts added-line ranges from a --unified=0 unified diff.
func parseDiff(out []byte) ChangedLines {
	changed := ChangedLines{}
	var file string
	removed, added := 0, 0 // lines left in the current hunk, so that content is never read as a header
	for _, raw := range strings.Split(string(out), "\n") {
		switch {
		case removed > 0 && strings.HasPrefix(raw, "-"):
			removed--
		case added > 0 && strings.HasPrefix(raw, "+"):
			added--
		case strings.HasPrefix(raw, "+++ "):
			file = newPath(strings.TrimPrefix(raw, "+++ "))
		case strings.HasPrefix(raw, "@@"):
			m := hunkRe.FindStringSubmatch(raw)
			if m == nil {
				continue
			}
			_, removed = hunkNumbers("0", m[1])
			start, count := hunkNumbers(m[2], m[3])
			added = count
			if file == "" || count == 0 {
				continue // a pure deletion hunk adds no lines on the new side
			}
			set := changed[file]
			if set == nil {
				set = map[int]bool{}
				changed[file] = set
			}
			for i := 0; i < count; i++ {
				set[start+i] = true
			}
		}
	}
	return changed
}

// newPath reads the path of a "+++" header, or "" when the header names no new file. Git ends a path that
// contains a space with a tab, and quotes one with special characters like a C string.
func newPath(header string) string {
	header = strings.TrimSuffix(header, "\t")
	if strings.HasPrefix(header, `"`) {
		unquoted, err := strconv.Unquote(header)
		if err != nil {
			return ""
		}
		header = unquoted
	}
	path, ok := strings.CutPrefix(header, "b/")
	if !ok {
		return ""
	}
	return path
}
