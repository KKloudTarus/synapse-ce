package misconfig

import (
	"context"

	"gopkg.in/yaml.v3"
)

// The work one file may cause: a fixed floor, so a small file is never short, plus a share for each byte.
const (
	minNodeSteps     = 1 << 23
	nodeStepsPerByte = 16
	// stepsPerContextCheck is how many steps may pass before a cancelled scan is noticed.
	stepsPerContextCheck = 1 << 14
	// stepsPerContainer stands for the twenty or so findings one container can give, however short it is.
	stepsPerContainer = 512
)

// nodeSteps bounds the work over the raw YAML nodes of one file. Aliases and merge keys let a small file name the
// same nodes again and again, so neither the file size nor the decoder's own guard bounds a walk that follows
// them. Every walk spends from the one budget of its file, and a caller that sees it spent must not use what the
// walk returned. A cancelled context spends the rest.
type nodeSteps struct {
	ctx       context.Context
	left      int
	unchecked int // steps since the context was last looked at
}

func newNodeSteps(ctx context.Context, size int) *nodeSteps {
	return &nodeSteps{ctx: ctx, left: minNodeSteps + nodeStepsPerByte*size}
}

// take spends n steps and reports whether the walk may go on.
func (s *nodeSteps) take(n int) bool {
	if s.unchecked += n; s.unchecked >= stepsPerContextCheck {
		s.unchecked = 0
		if s.ctx.Err() != nil {
			s.left = 0
		}
	}
	s.left = max(s.left-n, 0)
	return s.left > 0
}

func (s *nodeSteps) spent() bool { return s.left == 0 }

// takeDecode spends what decoding node costs: every node as often as aliases repeat it, the length of a scalar, and
// the comparison of each key of a mapping with every other key.
func (s *nodeSteps) takeDecode(node *yaml.Node) bool { return s.takeDecodeDepth(node, 0) }

func (s *nodeSteps) takeDecodeDepth(node *yaml.Node, depth int) bool {
	node = resolveAlias(node)
	if node == nil || depth > maxLocatorDepth {
		return !s.spent()
	}
	cost := 1 + len(node.Value)/8
	if node.Kind == yaml.MappingNode {
		cost += len(node.Content) * len(node.Content) / 256 // a comparison is far cheaper than a step
	}
	if !s.take(cost) {
		return false
	}
	for _, c := range node.Content {
		if !s.takeDecodeDepth(c, depth+1) {
			return false
		}
	}
	return true
}
