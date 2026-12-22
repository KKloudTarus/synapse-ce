// Package scanequivalence decides whether two full-scope scan results describe the same work, so a
// measured speedup is credited only when the faster run produced the same output as the baseline.
//
// It reads the machine-readable result `synapse-cli scan --json` writes. Fields that legitimately
// change between identical runs (timestamps, step durations, the sealed run id) are named by a frozen
// Policy and removed before comparison; everything else is compared. Arrays are compared as multisets,
// so the order records come out in is benign while their multiplicity is not, except for keys the
// policy marks as ordered sequences, such as a data-flow trace's steps.
package scanequivalence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PolicyVersion names the default normalization policy. Changing DefaultPolicy requires a new version,
// because a paired comparison is only meaningful under the policy frozen before either result was read.
const PolicyVersion = "scan-equivalence-policy-v1"

// MaxReportedDifferences bounds the differences one comparison lists. A comparison with more is still
// not equivalent; Result.OmittedDifferences says how many were left out.
const MaxReportedDifferences = 200

// maxElementBytes bounds the canonical text a difference quotes for one element.
const maxElementBytes = 300

// Dimensions group the top-level fields of a scan result by what a difference there means.
const (
	DimensionRecords    = "records"
	DimensionCoverage   = "coverage"
	DimensionExclusions = "exclusions"
	DimensionTruncation = "truncation"
	DimensionErrors     = "errors"
	DimensionStatus     = "status"
	DimensionInputs     = "inputs"
	DimensionOther      = "other"
)

// Difference kinds.
const (
	KindDropped = "dropped" // present in the baseline, absent or less frequent in the candidate
	KindAdded   = "added"   // present in the candidate, absent or less frequent in the baseline
	KindChanged = "changed" // a scalar or ordered sequence that differs
)

// Policy freezes which fields are allowed to differ between identical runs and which arrays keep order.
type Policy struct {
	Version string `json:"version"`
	// VolatileKeys are object keys removed at any depth.
	VolatileKeys []string `json:"volatile_keys"`
	// VolatileTopLevelKeys are removed only from the result's root object.
	VolatileTopLevelKeys []string `json:"volatile_top_level_keys"`
	// VolatilePaths are dotted object paths removed only at that path. Array elements share their
	// array's path, so "findings.ID" removes the ID of every finding and no other ID.
	VolatilePaths []string `json:"volatile_paths"`
	// OrderedKeys name arrays whose element order is part of the result. Every other array is a multiset.
	OrderedKeys []string `json:"ordered_keys"`
}

// DefaultPolicy is the policy for `synapse-cli scan --json` results. The volatile keys are run timing
// (debug event start, finish and duration, finding evaluation time, sealing time, the record creation and
// update times every finding and the SBOM carry), the evidence link of the run that produced the result,
// and the per-run identity of each finding: the CLI creates a new engagement for every run, so a finding's
// ID and EngagementID change while its DedupKey, location and content stay the same. Input identities such as tool versions, the advisory snapshot and
// the manifest stay compared, because a pair run against different inputs is not a paired comparison. A data-flow
// trace's steps and a vulnerability's dependency Path are ordered: the same elements in another order are another trace.
func DefaultPolicy() Policy {
	return Policy{
		Version:              PolicyVersion,
		VolatileKeys:         []string{"CreatedAt", "EvaluatedAt", "UpdatedAt", "duration_ms", "finished_at", "sealed_at", "started_at"},
		VolatileTopLevelKeys: []string{"scan_id"},
		VolatilePaths:        []string{"findings.EngagementID", "findings.ID"},
		OrderedKeys:          []string{"Path", "steps"},
	}
}

// Validate rejects a policy that cannot be frozen: no version, or an empty or repeated key.
func (p Policy) Validate() error {
	if strings.TrimSpace(p.Version) == "" {
		return errors.New("scanequivalence: policy version is required")
	}
	for name, keys := range map[string][]string{"volatile_keys": p.VolatileKeys, "volatile_top_level_keys": p.VolatileTopLevelKeys, "volatile_paths": p.VolatilePaths, "ordered_keys": p.OrderedKeys} {
		seen := make(map[string]struct{}, len(keys))
		for _, key := range keys {
			if strings.TrimSpace(key) == "" {
				return fmt.Errorf("scanequivalence: policy %s holds an empty key", name)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("scanequivalence: policy %s repeats %q", name, key)
			}
			seen[key] = struct{}{}
		}
	}
	return nil
}

// Digest identifies the policy independent of key order.
func (p Policy) Digest() string {
	c := Policy{Version: p.Version, VolatileKeys: sortedCopy(p.VolatileKeys), VolatileTopLevelKeys: sortedCopy(p.VolatileTopLevelKeys), VolatilePaths: sortedCopy(p.VolatilePaths), OrderedKeys: sortedCopy(p.OrderedKeys)}
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Difference is one way the candidate result departs from the baseline.
type Difference struct {
	Dimension string `json:"dimension"`
	// Path is the dotted object path to the field; an array's elements share the array's path.
	Path string `json:"path"`
	Kind string `json:"kind"`
	// BaselineCount and CandidateCount are the element's multiplicity on each side, for an array element.
	BaselineCount  int `json:"baseline_count,omitempty"`
	CandidateCount int `json:"candidate_count,omitempty"`
	// Element is the canonical JSON of the differing element or value, shortened to a bounded prefix;
	// ElementDigest identifies the whole of it.
	Element       string `json:"element,omitempty"`
	ElementDigest string `json:"element_digest,omitempty"`
}

// Result is the outcome of comparing two scan results under one policy.
type Result struct {
	Equivalent         bool         `json:"equivalent"`
	PolicyDigest       string       `json:"policy_digest"`
	BaselineDigest     string       `json:"baseline_digest"`
	CandidateDigest    string       `json:"candidate_digest"`
	Differences        []Difference `json:"differences"`
	OmittedDifferences int          `json:"omitted_differences,omitempty"`
}

// Compare normalizes both results under the policy and reports every difference. The digests are of the
// normalized results, so two equivalent results share one digest.
//
// Cost is O(N log N) in the number of JSON values, for the sort that canonicalizes each multiset.
func Compare(baseline, candidate []byte, p Policy) (Result, error) {
	if err := p.Validate(); err != nil {
		return Result{}, err
	}
	n := newNormalizer(p)
	base, err := n.document(baseline)
	if err != nil {
		return Result{}, fmt.Errorf("scanequivalence: baseline: %w", err)
	}
	cand, err := n.document(candidate)
	if err != nil {
		return Result{}, fmt.Errorf("scanequivalence: candidate: %w", err)
	}
	out := Result{PolicyDigest: p.Digest(), BaselineDigest: digestOf(base.canon), CandidateDigest: digestOf(cand.canon), Differences: []Difference{}}
	var diffs []Difference
	diffValue("", base, cand, &diffs)
	sort.SliceStable(diffs, func(i, j int) bool {
		if diffs[i].Path != diffs[j].Path {
			return diffs[i].Path < diffs[j].Path
		}
		if diffs[i].Kind != diffs[j].Kind {
			return diffs[i].Kind < diffs[j].Kind
		}
		return diffs[i].ElementDigest < diffs[j].ElementDigest
	})
	out.Equivalent = len(diffs) == 0
	if len(diffs) > MaxReportedDifferences {
		out.OmittedDifferences = len(diffs) - MaxReportedDifferences
		diffs = diffs[:MaxReportedDifferences]
	}
	out.Differences = append(out.Differences, diffs...)
	return out, nil
}

// DimensionOf names the dimension a top-level scan result field belongs to. An unknown field is still
// compared and reported under DimensionOther.
func DimensionOf(topLevelKey string) string {
	if d, ok := dimensions[topLevelKey]; ok {
		return d
	}
	return DimensionOther
}

var dimensions = map[string]string{
	"findings": DimensionRecords, "vulnerabilities": DimensionRecords, "licenses": DimensionRecords,
	"component_licenses": DimensionRecords, "sbom": DimensionRecords, "slas": DimensionRecords,
	"image": DimensionRecords, "distro": DimensionRecords, "compliance": DimensionRecords,
	"needs_verification": DimensionRecords, "code_quality": DimensionRecords, "line_coverage": DimensionRecords,
	"ai_triage": DimensionRecords, "file_changes": DimensionRecords, "comparison": DimensionRecords,
	"risk_matches": DimensionRecords, "finding_quality": DimensionRecords, "sbom_quality": DimensionRecords,

	"engine_coverage": DimensionCoverage, "analysis_coverage": DimensionCoverage,
	"sast_language_coverage": DimensionCoverage, "unreadable_coverage": DimensionCoverage,
	"withheld_advisories": DimensionCoverage,
	"languages":           DimensionCoverage, "coverage": DimensionCoverage, "license_coverage": DimensionCoverage,
	"license_coverage_breakdown": DimensionCoverage, "completeness": DimensionCoverage,

	"iac_unprocessed_inputs": DimensionExclusions, "suppressed_findings": DimensionExclusions,
	"expired_suppressions": DimensionExclusions, "malformed_suppressions": DimensionExclusions,
	"vulns_below_threshold": DimensionExclusions, "unfixed_suppressed": DimensionExclusions,
	"min_severity": DimensionExclusions,

	"result_accounting": DimensionTruncation, "ai_triage_budget": DimensionTruncation,

	"source_warnings": DimensionErrors, "risk_unavailable": DimensionErrors, "ai_triage_alerts": DimensionErrors,

	"engine_outcomes": DimensionStatus, "execution_mode": DimensionStatus, "scan_mode": DimensionStatus,
	"includes_previous_results": DimensionStatus, "debug_events": DimensionStatus, "gate": DimensionStatus,
	"ai_triage_telemetry": DimensionStatus,

	"target": DimensionInputs, "source_ref": DimensionInputs, "source_commit": DimensionInputs,
	"manifest": DimensionInputs, "tool_versions": DimensionInputs, "vuln_db_snapshot": DimensionInputs,
	"repro_digest": DimensionInputs, "source_capture": DimensionInputs,
}

// node is a normalized JSON value with its canonical encoding.
type node struct {
	kind   byte // 'o' object, 'a' unordered array, 's' ordered array, 'v' scalar
	canon  string
	fields map[string]*node
	items  []*node
}

type normalizer struct {
	volatile map[string]struct{}
	top      map[string]struct{}
	paths    map[string]struct{}
	ordered  map[string]struct{}
}

func newNormalizer(p Policy) normalizer {
	return normalizer{volatile: setOf(p.VolatileKeys), top: setOf(p.VolatileTopLevelKeys), paths: setOf(p.VolatilePaths), ordered: setOf(p.OrderedKeys)}
}

func (n normalizer) document(raw []byte) (*node, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}
	if dec.More() {
		return nil, errors.New("decode result: trailing data after the JSON document")
	}
	root, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("decode result: the scan result must be a JSON object")
	}
	for key := range n.top {
		delete(root, key)
	}
	return n.value(root, false, ""), nil
}

func (n normalizer) value(v any, ordered bool, path string) *node {
	switch t := v.(type) {
	case map[string]any:
		out := &node{kind: 'o', fields: make(map[string]*node, len(t))}
		keys := make([]string, 0, len(t))
		for key, child := range t {
			if _, drop := n.volatile[key]; drop {
				continue
			}
			childPath := join(path, key)
			if _, drop := n.paths[childPath]; drop {
				continue
			}
			_, keep := n.ordered[key]
			out.fields[key] = n.value(child, keep, childPath)
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strconv.Quote(key))
			b.WriteByte(':')
			b.WriteString(out.fields[key].canon)
		}
		b.WriteByte('}')
		out.canon = b.String()
		return out
	case []any:
		out := &node{kind: 'a', items: make([]*node, 0, len(t))}
		if ordered {
			out.kind = 's'
		}
		for _, child := range t {
			out.items = append(out.items, n.value(child, false, path))
		}
		if !ordered {
			sort.SliceStable(out.items, func(i, j int) bool { return out.items[i].canon < out.items[j].canon })
		}
		parts := make([]string, len(out.items))
		for i, item := range out.items {
			parts[i] = item.canon
		}
		out.canon = "[" + strings.Join(parts, ",") + "]"
		return out
	default:
		raw, _ := json.Marshal(t)
		return &node{kind: 'v', canon: string(raw)}
	}
}

// diffValue compares two normalized values at one path. Objects recurse by key; unordered arrays are
// compared as multisets of canonical elements; scalars and ordered arrays compare whole.
func diffValue(path string, a, b *node, out *[]Difference) {
	switch {
	case a == nil && b == nil:
		return
	case a == nil:
		*out = append(*out, difference(path, KindAdded, 0, 0, b.canon))
		return
	case b == nil:
		*out = append(*out, difference(path, KindDropped, 0, 0, a.canon))
		return
	case a.canon == b.canon:
		return
	case a.kind == 'o' && b.kind == 'o':
		keys := make(map[string]struct{}, len(a.fields)+len(b.fields))
		for key := range a.fields {
			keys[key] = struct{}{}
		}
		for key := range b.fields {
			keys[key] = struct{}{}
		}
		for key := range keys {
			diffValue(join(path, key), a.fields[key], b.fields[key], out)
		}
	case a.kind == 'a' && b.kind == 'a':
		counts := make(map[string][2]int, len(a.items)+len(b.items))
		for _, item := range a.items {
			c := counts[item.canon]
			c[0]++
			counts[item.canon] = c
		}
		for _, item := range b.items {
			c := counts[item.canon]
			c[1]++
			counts[item.canon] = c
		}
		for canon, c := range counts {
			switch {
			case c[0] > c[1]:
				*out = append(*out, difference(path, KindDropped, c[0], c[1], canon))
			case c[1] > c[0]:
				*out = append(*out, difference(path, KindAdded, c[0], c[1], canon))
			}
		}
	default:
		*out = append(*out, difference(path, KindChanged, 0, 0, b.canon))
	}
}

func difference(path, kind string, baseline, candidate int, canon string) Difference {
	top := path
	if i := strings.IndexByte(top, '.'); i >= 0 {
		top = top[:i]
	}
	element := canon
	if len(element) > maxElementBytes {
		element = element[:maxElementBytes] + "…"
	}
	return Difference{Dimension: DimensionOf(top), Path: path, Kind: kind, BaselineCount: baseline, CandidateCount: candidate, Element: element, ElementDigest: digestOf(canon)}
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func digestOf(canon string) string {
	sum := sha256.Sum256([]byte(canon))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func setOf(keys []string) map[string]struct{} {
	out := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		out[key] = struct{}{}
	}
	return out
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
