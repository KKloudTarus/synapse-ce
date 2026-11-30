package ownsbom

import (
	"context"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// Maven version ranges ([1.0,2.0), (,1.0], [1.2], [1.0,1.2),(1.2,2.0]) are resolved the way Maven's
// DefaultVersionRangeResolver does: the candidate versions are the <versioning><versions> list of every
// repository's maven-metadata.xml, and the HIGHEST version the range contains wins, ordered by Maven's own
// ComparableVersion (advisory.CompareVersions). A range never resolves to its lower bound by default: with no
// metadata the component is reported unresolved. The one exception is a hard pin [x], which admits exactly
// one version and therefore needs no metadata.
//
// SNAPSHOT versions are never candidates. The fetcher reads release repositories, and a snapshot is a moving
// build that no advisory can be matched against.

const (
	maxRangeSpecBytes    = 256
	maxRangeRestrictions = 16
)

// mavenRestriction is one interval of a version range. An empty bound is unbounded on that side.
type mavenRestriction struct {
	lower, upper         string
	lowerIncl, upperIncl bool
}

// isMavenVersionRange reports whether a version expression is range syntax rather than a soft requirement.
func isMavenVersionRange(v string) bool {
	v = strings.TrimSpace(v)
	return strings.HasPrefix(v, "[") || strings.HasPrefix(v, "(")
}

// parseMavenVersionRange parses range syntax into its restrictions, following VersionRange.createFromVersionSpec:
// every restriction is bracketed, restrictions are comma separated, a single version must be [x], identical
// bounds must both be inclusive, and the lower bound may not exceed the upper. ok=false for anything else, so
// a malformed range is reported unresolved rather than half-read.
func parseMavenVersionRange(spec string) ([]mavenRestriction, bool) {
	process := strings.TrimSpace(spec)
	if len(process) > maxRangeSpecBytes {
		return nil, false // real ranges are short; an untrusted megabyte one would cost quadratic scanning
	}
	var out []mavenRestriction
	for strings.HasPrefix(process, "[") || strings.HasPrefix(process, "(") {
		if len(out) >= maxRangeRestrictions {
			return nil, false
		}
		closeParen := strings.Index(process, ")")
		closeBracket := strings.Index(process, "]")
		end := closeBracket
		if closeBracket < 0 || (closeParen >= 0 && closeParen < closeBracket) {
			end = closeParen
		}
		if end < 0 {
			return nil, false
		}
		r, ok := parseMavenRestriction(process[:end+1])
		if !ok {
			return nil, false
		}
		out = append(out, r)
		process = strings.TrimSpace(process[end+1:])
		if strings.HasPrefix(process, ",") {
			process = strings.TrimSpace(process[1:])
			if process == "" {
				return nil, false // a trailing comma names no restriction
			}
		}
	}
	if process != "" || len(out) == 0 {
		return nil, false // trailing text after a set, or no set at all
	}
	return out, true
}

func parseMavenRestriction(spec string) (mavenRestriction, bool) {
	if len(spec) < 2 {
		return mavenRestriction{}, false
	}
	r := mavenRestriction{lowerIncl: spec[0] == '[', upperIncl: spec[len(spec)-1] == ']'}
	body := strings.TrimSpace(spec[1 : len(spec)-1])
	comma := strings.Index(body, ",")
	if comma < 0 {
		// A single version: only the hard pin [x] is legal.
		if !r.lowerIncl || !r.upperIncl || !validMavenBound(body) {
			return mavenRestriction{}, false
		}
		r.lower, r.upper = body, body
		return r, true
	}
	r.lower = strings.TrimSpace(body[:comma])
	r.upper = strings.TrimSpace(body[comma+1:])
	if strings.Contains(r.upper, ",") {
		return mavenRestriction{}, false
	}
	if (r.lower != "" && !validMavenBound(r.lower)) || (r.upper != "" && !validMavenBound(r.upper)) {
		return mavenRestriction{}, false
	}
	if r.lower != "" && r.upper != "" {
		cmp, _ := advisory.CompareVersions("Maven", r.lower, r.upper)
		if cmp > 0 || (cmp == 0 && (!r.lowerIncl || !r.upperIncl)) {
			return mavenRestriction{}, false
		}
	}
	return r, true
}

// validMavenBound reports whether a bound is a version the Maven comparator can order. A bound it cannot
// order would make every containment test fail closed, which reads as "no version matches" instead of what it
// is, a malformed range.
func validMavenBound(v string) bool {
	if v == "" || strings.Contains(v, "${") {
		return false
	}
	_, ok := advisory.CompareVersions("Maven", v, v)
	return ok
}

// contains reports whether v lies in the restriction. A version the comparator cannot order is outside.
func (r mavenRestriction) contains(v string) bool {
	if r.lower != "" {
		cmp, ok := advisory.CompareVersions("Maven", v, r.lower)
		if !ok || cmp < 0 || (cmp == 0 && !r.lowerIncl) {
			return false
		}
	}
	if r.upper != "" {
		cmp, ok := advisory.CompareVersions("Maven", v, r.upper)
		if !ok || cmp > 0 || (cmp == 0 && !r.upperIncl) {
			return false
		}
	} else if r.lower == "" {
		// (,) admits everything orderable; the bound checks above did not run, so check orderability here.
		if _, ok := advisory.CompareVersions("Maven", v, v); !ok {
			return false
		}
	}
	return true
}

// mavenHardPin returns the single version a range admits when it is exactly one [x] restriction.
func mavenHardPin(rs []mavenRestriction) (string, bool) {
	if len(rs) == 1 && rs[0].lowerIncl && rs[0].upperIncl && rs[0].lower != "" && rs[0].lower == rs[0].upper {
		return rs[0].lower, true
	}
	return "", false
}

// isMavenSnapshot reports whether a version is a SNAPSHOT. A release repository's metadata lists only the base
// form; the timestamped form lives in per-version snapshot metadata this resolver never reads.
func isMavenSnapshot(v string) bool {
	return strings.HasSuffix(strings.ToUpper(strings.TrimSpace(v)), "-SNAPSHOT")
}

// highestInMavenRange returns the highest candidate any restriction contains, ignoring SNAPSHOTs.
func highestInMavenRange(rs []mavenRestriction, candidates []string) (string, bool) {
	best := ""
	for _, raw := range candidates {
		v := strings.TrimSpace(raw)
		if v == "" || isMavenSnapshot(v) {
			continue
		}
		in := false
		for _, r := range rs {
			if r.contains(v) {
				in = true
				break
			}
		}
		if !in {
			continue
		}
		if best == "" {
			best = v
			continue
		}
		if cmp, ok := advisory.CompareVersions("Maven", v, best); ok && cmp > 0 {
			best = v
		}
	}
	return best, best != ""
}

// MavenMetadataFetcher lists the published versions of an artifact from the maven-metadata.xml of the given
// repositories. answered=false means no repository returned usable metadata; complete=false means at least one
// repository could not be asked, so the list may be missing versions. A POMFetcher that also implements it
// lets version ranges resolve; one that does not leaves every non-pinned range unresolved.
type MavenMetadataFetcher interface {
	FetchVersions(ctx context.Context, group, artifact string, repositories []MavenRepository) (versions []string, answered, complete bool)
}

// rangeResolver resolves the version ranges of one project resolution, once per artifact and range.
type rangeResolver struct {
	ctx          context.Context
	metadata     MavenMetadataFetcher
	repositories []MavenRepository
	notes        *producerNotes
	memo         map[string]rangeResult
}

type rangeResult struct {
	version string
	ok      bool
}

func newRangeResolver(ctx context.Context, fetcher POMFetcher, repositories []MavenRepository, notes *producerNotes) *rangeResolver {
	r := &rangeResolver{ctx: ctx, repositories: repositories, notes: notes, memo: map[string]rangeResult{}}
	if fetcher != nil {
		if mf, ok := fetcher.(MavenMetadataFetcher); ok {
			r.metadata = mf
		}
	}
	if r.ctx == nil {
		r.ctx = context.Background()
	}
	return r
}

// resolve returns the version a range selects. ok=false means the component is unresolved; the reason is
// recorded once as a note naming the artifact and the declared range.
func (r *rangeResolver) resolve(group, artifact, spec string) (string, bool) {
	key := group + ":" + artifact + "|" + spec
	if res, done := r.memo[key]; done {
		return res.version, res.ok
	}
	version, ok, reason := r.resolveOnce(group, artifact, spec)
	r.memo[key] = rangeResult{version: version, ok: ok}
	if !ok {
		r.notes.add("maven: " + group + ":" + artifact + " declares version range " + spec + " and " + reason +
			"; it is left unresolved, and nothing is resolved from it")
	}
	return version, ok
}

func (r *rangeResolver) resolveOnce(group, artifact, spec string) (string, bool, string) {
	rs, ok := parseMavenVersionRange(spec)
	if !ok {
		return "", false, "the range is malformed"
	}
	if pin, ok := mavenHardPin(rs); ok {
		return pin, true, ""
	}
	if r.metadata == nil {
		return "", false, "the scan has no repository metadata to resolve it (offline, or POM fetching is off)"
	}
	if err := r.ctx.Err(); err != nil {
		return "", false, "the scan was cancelled before its metadata was read"
	}
	versions, answered, complete := r.metadata.FetchVersions(r.ctx, group, artifact, r.repositories)
	if !answered {
		return "", false, "no repository returned maven-metadata.xml for it"
	}
	if !complete {
		// The highest version the answering repositories list may be lower than the one a repository that
		// could not be asked holds, so selecting from the partial list would be a guess.
		return "", false, "a repository that may hold more versions could not be asked for its metadata"
	}
	best, ok := highestInMavenRange(rs, versions)
	if !ok {
		return "", false, "no published release version satisfies it"
	}
	return best, true, ""
}
