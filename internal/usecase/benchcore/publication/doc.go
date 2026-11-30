// Package publication evaluates closure of a benchmark manifest against a directory of core artefacts
// and builds the reproducible publication bundle (#1640 work package G). It executes no engine, reads no
// file itself and never accepts a result it cannot validate or recompute: standalone reports are
// validated against the manifest and held to the frozen truth, control suites run here, and comparisons
// are recomputed from their reports before any claim is stated.
//
// It lives outside the core package on purpose. The scorer digest in the closure manifest covers every
// source file of the core, and nothing here changes how a unit is scored, so closure and publication can
// change without a new scorer identity.
package publication
