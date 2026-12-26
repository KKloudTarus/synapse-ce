package misconfig

import (
	"context"
	"errors"
	"slices"

	"gopkg.in/yaml.v3"
)

// The work one file may cause: a fixed floor, so a small file is never short, plus a share for each byte.
const (
	minNodeSteps     = 1 << 23
	nodeStepsPerByte = 16
	maxLocateSteps   = 1 << 30
	// stepsPerContextCheck is how many steps may pass before a cancelled scan is noticed.
	stepsPerContextCheck = 1 << 14
	// stepsPerContainer stands for the twenty or so findings one container can give, however short it is.
	stepsPerContainer = 512
	// maxPairs is how many pairs of one mapping the decoder is given at once. It compares every key with every other.
	maxPairs = 128
)

// nodeSteps bounds the work over the raw YAML nodes of one file. Aliases let a small file name the same nodes again
// and again, so neither the file size nor the decoder's own guard bounds a walk that follows them. An object without
// aliases is read in time proportional to its size and spends nothing. Any other object may spend half of what the
// file has left, so one costly object does not cost the others theirs. A caller that sees the steps spent must not
// use what the walk returned. A cancelled context spends all of them.
type nodeSteps struct {
	ctx       context.Context
	left      int  // for the file
	share     int  // for the current object
	free      bool // the current object spends nothing
	over      bool // some object ran out
	unchecked int  // steps since the context was last looked at
}

func newNodeSteps(ctx context.Context, size int) *nodeSteps {
	left := minNodeSteps + nodeStepsPerByte*size
	return &nodeSteps{ctx: ctx, left: left, share: left}
}

// newLocateSteps is for finding the authored lines of a render, which searches every patch for every finding. It is
// fixed and larger, and a finding it cannot place keeps the declaration of its resource.
func newLocateSteps(ctx context.Context) *nodeSteps {
	return &nodeSteps{ctx: ctx, left: maxLocateSteps, share: maxLocateSteps}
}

// decodeAlone decodes the one document of a file of size bytes.
func decodeAlone(ctx context.Context, node *yaml.Node, size int, out any) error {
	steps := newNodeSteps(ctx, size)
	steps.start(node, false)
	return steps.decode(node, out)
}

// start begins the walks over one object. repeated says that an alias led to it, so it may lie inside another one.
func (s *nodeSteps) start(node *yaml.Node, repeated bool) {
	s.free = s.left > 0 && !repeated && plainNode(node)
	s.share = s.left / 2
	s.over = s.over || s.spent()
}

// take spends n steps and reports whether the walk may go on.
func (s *nodeSteps) take(n int) bool {
	if s.unchecked += n; s.unchecked >= stepsPerContextCheck {
		s.unchecked = 0
		if s.ctx.Err() != nil {
			s.free, s.left, s.share = false, 0, 0
		}
	}
	if s.free {
		return true
	}
	n = min(n, s.share)
	s.left, s.share = s.left-n, s.share-n
	s.over = s.over || s.share == 0
	return s.share > 0
}

func (s *nodeSteps) spent() bool { return !s.free && s.share == 0 }

// plainNode reports whether reading node takes time proportional to its size: it has no alias, and no mapping that
// decode cannot split.
func plainNode(node *yaml.Node) bool {
	if node.Kind == yaml.AliasNode {
		return false
	}
	wide := node.Kind == yaml.MappingNode && len(node.Content) > 2*maxPairs
	for i, c := range node.Content {
		if wide && i%2 == 0 && !splitsAt(c) || !plainNode(c) {
			return false
		}
	}
	return true
}

var errTooMuchWork = errors.New("the YAML takes too much work to decode")

// decode is node.Decode(out) for the steps it costs: every node as often as aliases repeat it, the length of a
// scalar, and the comparison of each key of a mapping with every other key. A wide mapping is handed to the decoder
// as a merge of narrow ones, which gives the same result without comparing all of its keys.
func (s *nodeSteps) decode(node *yaml.Node, out any) error {
	whole := map[*yaml.Node][]*yaml.Node{}
	defer func() {
		for n, content := range whole {
			n.Content = content
		}
	}()
	if !s.takeDecode(node, whole, 0) {
		return errTooMuchWork
	}
	return node.Decode(out)
}

// takeDecode spends the steps of decode. It splits the wide mappings and records in whole what they held.
func (s *nodeSteps) takeDecode(node *yaml.Node, whole map[*yaml.Node][]*yaml.Node, depth int) bool {
	node = resolveAlias(node)
	if node == nil {
		return !s.spent()
	}
	if depth > maxLocatorDepth && !s.free {
		s.take(s.share) // the decoder goes on where this walk stops, so its work is not known
		return false
	}
	cost := 1 + len(node.Value)/8
	if node.Kind == yaml.MappingNode {
		if len(node.Content) > 2*maxPairs {
			cost += len(node.Content)
			if split := splitMapping(node.Content); split != nil {
				whole[node], node.Content = node.Content, split
			}
		}
		cost += len(node.Content) * len(node.Content) / 64 // eight comparisons for a step
	}
	if !s.take(cost) {
		return false
	}
	for _, c := range node.Content {
		if !s.takeDecode(c, whole, depth+1) {
			return false
		}
	}
	return true
}

// splitsAt reports whether a mapping with this key can be split: a key that is compared by its value and that no
// merge key hides.
func splitsAt(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && (key.Value != "<<" || isMergeKey(key))
}

// splitMapping returns the content of a mapping that merges the pairs in narrow mappings, or nil when a key does not
// allow it. A key that occurs twice makes the decoder refuse the mapping, so the two pairs alone stand for all of it.
func splitMapping(content []*yaml.Node) []*yaml.Node {
	var merged *yaml.Node
	seen := make(map[string]int, len(content)/2)
	own := make([]*yaml.Node, 0, len(content))
	for i := 0; i+1 < len(content); i += 2 {
		key, value := content[i], content[i+1]
		if !splitsAt(key) {
			return nil
		}
		if at, again := seen[key.Value]; again {
			return []*yaml.Node{content[at], content[at+1], key, value}
		}
		seen[key.Value] = i
		if isMergeKey(key) {
			merged = value
			continue
		}
		own = append(own, key, value)
	}
	parts := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for pairs := range slices.Chunk(own, 2*maxPairs) {
		parts.Content = append(parts.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: pairs})
	}
	// The first mapping of a merge that has a key wins, so what the mapping merges itself comes last.
	switch {
	case merged == nil:
	case merged.Kind == yaml.SequenceNode:
		parts.Content = append(parts.Content, merged.Content...)
	default:
		parts.Content = append(parts.Content, merged)
	}
	return []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, parts}
}
