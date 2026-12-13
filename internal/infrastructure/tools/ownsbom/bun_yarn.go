package ownsbom

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// A package may have several physical slots or peer variants. Resolve each one
// before merging identical PURL pairs. An ordinary declaration wins over an
// optional one, and either wins over a peer constraint on the same pair.
type lockedKind uint8

const (
	lockedOrdinary lockedKind = iota
	lockedOptional
	lockedPeer
	lockedOptionalPeer
)

type lockedRequest struct {
	kind      lockedKind
	requested string
}

type lockedLinks struct {
	byParent   map[string]map[string]lockedRequest
	unresolved [4]int
}

func (l *lockedLinks) add(from, to, requested string, kind lockedKind) {
	if to == "" {
		l.unresolved[kind]++
		return
	}
	if from == to {
		return
	}
	if l.byParent == nil {
		l.byParent = make(map[string]map[string]lockedRequest)
	}
	if l.byParent[from] == nil {
		l.byParent[from] = make(map[string]lockedRequest)
	}
	targets := l.byParent[from]
	if old, ok := targets[to]; ok && (old.kind < kind || (old.kind == kind && old.requested <= requested)) {
		return
	}
	targets[to] = lockedRequest{kind, requested}
}

func (l *lockedLinks) dependencies(ctx context.Context, marker, scope string) []sbom.Dependency {
	if n := l.unresolved; n != [4]int{} {
		producerNotesFrom(ctx).add(fmt.Sprintf("%s: unresolved dependencies (ordinary %d, optional %d, peer %d)", marker, n[lockedOrdinary], n[lockedOptional], n[lockedPeer]+n[lockedOptionalPeer]))
	}
	var out []sbom.Dependency
	for _, from := range slices.Sorted(maps.Keys(l.byParent)) {
		targets := l.byParent[from]
		var groups [4]sbom.Dependency
		for _, to := range slices.Sorted(maps.Keys(targets)) {
			req := targets[to]
			d := &groups[req.kind]
			if d.Ref == "" {
				d.Ref, d.Scope = from, scope
				if req.kind >= lockedPeer {
					d.Scope = "peer"
				}
				d.Optional = req.kind == lockedOptional || req.kind == lockedOptionalPeer
			}
			d.DependsOn = append(d.DependsOn, to)
			// Artifact URLs can carry credentials and are not version ranges.
			if req.requested != "" && !strings.Contains(req.requested, "://") {
				if d.RequestedRanges == nil {
					d.RequestedRanges = make(map[string]string)
				}
				d.RequestedRanges[to] = req.requested
			}
		}
		for _, d := range groups {
			if d.Ref != "" {
				out = append(out, d)
			}
		}
	}
	return out
}

// The separator follows a possible leading @ for a scoped name. The
// descriptor or protocol target can itself contain more @ characters.
func lockedNPMName(spec string) string {
	for i := 1; i < len(spec); i++ {
		if spec[i] == '@' {
			return spec[:i]
		}
	}
	return ""
}

func lockedNPMPURL(name, version string) string {
	if strings.HasPrefix(name, "@") {
		name = "%40" + name[1:]
	}
	return "pkg:npm/" + name + "@" + version
}
