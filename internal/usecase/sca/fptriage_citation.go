package sca

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	fptriageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fptriage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// maxAIEvaluationRubricIDs bounds one case's frozen citation rubric. The evaluator supplies a handful
// of evidence identifiers per case, so a larger rubric is a malformed dataset.
const maxAIEvaluationRubricIDs = 32

// AIEvaluationCitation scores the proposer's evidence citations for one case against the rubric a
// reviewer froze with the case before scoring. A citation is valid when it names an identifier the
// evaluator supplied for that case, relevant when it is a valid required or relevant-optional
// identifier, and incidental when it is valid but outside the rubric. Only identifiers are kept:
// evidence values never enter the report.
//
// Required, RelevantOptional and Supplied are stored so a report can be re-scored offline. All three
// are sorted and unique, and Required and RelevantOptional are disjoint.
//
// CitationSource names what was scored. "reply" means the identifiers the proposer reply contained
// before the reply parser normalized them, so a padded, repeated or unknown identifier counts against
// validity even when the parser trimmed it or rejected the whole reply. The record keeps only reply
// tokens that exactly name a supplied identifier, in ReplyCitations. Every other token is reduced to
// a count: ReplyRejected counts empty, padded and first-seen unknown tokens, and ReplyRejectedRepeats
// counts repeats of an unknown token. Reply text that is not a supplied identifier never enters the
// report. "critique" means the parsed critique's identifiers, used when the triager records no reply
// diagnostics.
type AIEvaluationCitation struct {
	Required         []string `json:"required"`
	RelevantOptional []string `json:"relevant_optional,omitempty"`
	Supplied         []string `json:"supplied"`

	CitationSource       string   `json:"citation_source"`
	ReplyCitations       []string `json:"reply_citations,omitempty"`
	ReplyRejected        int      `json:"reply_rejected,omitempty"`
	ReplyRejectedRepeats int      `json:"reply_rejected_repeats,omitempty"`

	Cited      int `json:"cited"`
	Valid      int `json:"valid"`
	Invalid    int `json:"invalid"`
	Duplicate  int `json:"duplicate"`
	Relevant   int `json:"relevant"`
	Incidental int `json:"incidental"`

	RequiredCited   int      `json:"required_cited"`
	MissingRequired []string `json:"missing_required,omitempty"`
	IncidentalIDs   []string `json:"incidental_ids,omitempty"`

	// VerdictPresent is true only for a covered case whose proposer returned a valid critique verdict.
	VerdictPresent bool `json:"verdict_present"`
	// Complete means every required identifier was cited. StrictPass additionally requires a verdict,
	// a nonempty citation set, and no invalid, duplicate or incidental citation.
	Complete   bool `json:"complete"`
	StrictPass bool `json:"strict_pass"`
}

// AIEvaluationCitationMetrics aggregate citation scores over every case that carries a rubric.
// Uncovered cases stay in the case denominator: a missing decision cannot earn completeness or a
// strict pass. A rate is null when its denominator is zero, so "no citations" never reads as 0% or
// 100% valid.
type AIEvaluationCitationMetrics struct {
	RubricSHA256 string `json:"rubric_sha256"`

	Cases          int `json:"cases"`
	VerdictCases   int `json:"verdict_cases"`
	Citations      int `json:"citations"`
	Valid          int `json:"valid"`
	Invalid        int `json:"invalid"`
	Duplicate      int `json:"duplicate"`
	Relevant       int `json:"relevant"`
	Incidental     int `json:"incidental"`
	CompleteCases  int `json:"complete_cases"`
	StrictPasses   int `json:"strict_passes"`
	RequiredFacts  int `json:"required_facts"`
	RequiredCited  int `json:"required_cited"`
	CasesWithNoise int `json:"cases_with_incidental"`

	// Validity is valid/citations, Relevance is relevant/valid, Completeness is complete/cases,
	// RequiredFactRecall is required_cited/required_facts, and StrictPassRate is strict/cases.
	Validity           *float64 `json:"validity"`
	Relevance          *float64 `json:"relevance"`
	Completeness       *float64 `json:"completeness"`
	RequiredFactRecall *float64 `json:"required_fact_recall"`
	StrictPassRate     *float64 `json:"strict_pass_rate"`
}

// Citation sources: what scoreCitation read.
const (
	citationSourceReply    = "reply"
	citationSourceCritique = "critique"
)

// validateCitationRubric checks the frozen rubric shape a dataset case may carry. A case without a
// rubric is valid and is not citation-scored.
func validateCitationRubric(c AIEvaluationCase) error {
	if len(c.RequiredEvidence) == 0 {
		if len(c.RelevantEvidence) > 0 {
			return fmt.Errorf("AI evaluation case %q lists relevant optional evidence without required evidence", c.ID)
		}
		return nil
	}
	if len(c.RequiredEvidence)+len(c.RelevantEvidence) > maxAIEvaluationRubricIDs {
		return fmt.Errorf("AI evaluation case %q citation rubric exceeds %d identifiers", c.ID, maxAIEvaluationRubricIDs)
	}
	seen := make(map[string]struct{}, len(c.RequiredEvidence)+len(c.RelevantEvidence))
	for _, list := range [][]string{c.RequiredEvidence, c.RelevantEvidence} {
		for _, id := range list {
			if strings.TrimSpace(id) == "" || id != strings.TrimSpace(id) {
				return fmt.Errorf("AI evaluation case %q citation rubric has an empty or padded identifier", c.ID)
			}
			if _, dup := seen[id]; dup {
				return fmt.Errorf("AI evaluation case %q citation rubric repeats %q", c.ID, id)
			}
			seen[id] = struct{}{}
		}
	}
	return nil
}

// newCitationRubric binds a case rubric to the identifiers the evaluator actually supplied. A rubric
// that names an unsupplied identifier can never be satisfied, so it is a dataset error.
func newCitationRubric(c AIEvaluationCase, supplied []ports.AITriageEvidenceToken) (*AIEvaluationCitation, error) {
	if len(c.RequiredEvidence) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(supplied))
	for _, token := range supplied {
		ids = append(ids, token.ID)
	}
	suppliedIDs := uniqueSorted(ids)
	known := setOf(suppliedIDs)
	for _, list := range [][]string{c.RequiredEvidence, c.RelevantEvidence} {
		for _, id := range list {
			if _, ok := known[id]; !ok {
				return nil, fmt.Errorf("AI evaluation case %q citation rubric names %q, which the evaluator does not supply", c.ID, id)
			}
		}
	}
	return &AIEvaluationCitation{
		Required:         uniqueSorted(c.RequiredEvidence),
		RelevantOptional: uniqueSorted(c.RelevantEvidence),
		Supplied:         suppliedIDs,
		CitationSource:   citationSourceCritique,
	}, nil
}

// withReplyCitations scores the proposer reply's raw identifiers in place of the parsed critique's.
// It keeps a token only when it exactly names a supplied identifier and reduces every other token to
// a count, so arbitrary reply text never reaches the IDs-only record. The counts reproduce what
// scoring the raw tokens would give: an empty or padded token is invalid each time it appears, an
// unknown token is invalid the first time and a duplicate after that.
func (c AIEvaluationCitation) withReplyCitations(raw []string) AIEvaluationCitation {
	c.CitationSource = citationSourceReply
	c.ReplyCitations = nil
	c.ReplyRejected, c.ReplyRejectedRepeats = 0, 0
	supplied := setOf(c.Supplied)
	unknown := make(map[string]struct{})
	for _, token := range raw {
		if _, ok := supplied[token]; ok {
			c.ReplyCitations = append(c.ReplyCitations, token)
			continue
		}
		if id := strings.TrimSpace(token); id == "" || id != token {
			c.ReplyRejected++
			continue
		}
		if _, repeated := unknown[token]; repeated {
			c.ReplyRejectedRepeats++
			continue
		}
		unknown[token] = struct{}{}
		c.ReplyRejected++
	}
	return c
}

// scoreCitation fills the counters of a rubric-bound citation record from the proposer's cited
// identifiers. It reads only IDs, so it is safe to recompute from a stored report. With a reply
// source it scores the raw reply identifiers, even for a reply the parser rejected; otherwise it
// scores the parsed critique of a covered case.
func scoreCitation(rubric AIEvaluationCitation, covered bool, critique ports.AICritique) AIEvaluationCitation {
	out := AIEvaluationCitation{
		Required:         append([]string(nil), rubric.Required...),
		RelevantOptional: append([]string(nil), rubric.RelevantOptional...),
		Supplied:         append([]string(nil), rubric.Supplied...),
		CitationSource:   rubric.CitationSource,
	}
	if len(out.RelevantOptional) == 0 {
		out.RelevantOptional = nil
	}
	if out.CitationSource == citationSourceReply {
		if len(rubric.ReplyCitations) > 0 {
			out.ReplyCitations = append([]string(nil), rubric.ReplyCitations...)
		}
		out.ReplyRejected, out.ReplyRejectedRepeats = rubric.ReplyRejected, rubric.ReplyRejectedRepeats
	}
	required := setOf(out.Required)
	relevant := setOf(out.RelevantOptional)
	supplied := setOf(out.Supplied)
	out.VerdictPresent = covered && (judgment.CritiqueClaim{
		Verdict: judgment.CritiqueVerdict(critique.Verdict), Driver: critique.Driver, Confidence: critique.Confidence,
	}).Validate() == nil

	var tokens []string
	switch {
	case out.CitationSource == citationSourceReply:
		tokens = out.ReplyCitations
	case covered:
		tokens = critique.EvidenceTokens
	}
	seen := make(map[string]struct{}, len(tokens))
	cited := make(map[string]struct{}, len(tokens))
	var incidental []string
	for _, raw := range tokens {
		out.Cited++
		id := strings.TrimSpace(raw)
		if id == "" || id != raw {
			out.Invalid++
			continue
		}
		if _, dup := seen[id]; dup {
			out.Duplicate++
			continue
		}
		seen[id] = struct{}{}
		if _, ok := supplied[id]; !ok {
			out.Invalid++
			continue
		}
		out.Valid++
		cited[id] = struct{}{}
		_, isRequired := required[id]
		_, isRelevant := relevant[id]
		if isRequired || isRelevant {
			out.Relevant++
		} else {
			out.Incidental++
			incidental = append(incidental, id)
		}
	}
	// Rejected reply tokens were reduced to counts; they add to the invalid and duplicate buckets
	// exactly as the tokens themselves would have.
	out.Cited += out.ReplyRejected + out.ReplyRejectedRepeats
	out.Invalid += out.ReplyRejected
	out.Duplicate += out.ReplyRejectedRepeats
	for _, id := range out.Required {
		if _, ok := cited[id]; ok {
			out.RequiredCited++
		} else {
			out.MissingRequired = append(out.MissingRequired, id)
		}
	}
	sort.Strings(incidental)
	out.IncidentalIDs = incidental
	// A rejected reply's citations still count toward validity, but a missing decision never earns
	// completeness. A complete case has cited at least one required identifier, so an empty citation
	// set can never pass.
	out.Complete = covered && len(out.Required) > 0 && out.RequiredCited == len(out.Required)
	out.StrictPass = out.VerdictPresent && out.Complete &&
		out.Invalid == 0 && out.Duplicate == 0 && out.Incidental == 0
	return out
}

// evaluationCitationMetrics returns nil when no result carries a rubric, so a dataset without one
// produces the same report bytes and run ID as before citation scoring existed.
func evaluationCitationMetrics(results []AIEvaluationResult) *AIEvaluationCitationMetrics {
	var m AIEvaluationCitationMetrics
	for _, r := range results {
		c := r.Citation
		if c == nil {
			continue
		}
		m.Cases++
		if c.VerdictPresent {
			m.VerdictCases++
		}
		m.Citations += c.Cited
		m.Valid += c.Valid
		m.Invalid += c.Invalid
		m.Duplicate += c.Duplicate
		m.Relevant += c.Relevant
		m.Incidental += c.Incidental
		m.RequiredFacts += len(c.Required)
		m.RequiredCited += c.RequiredCited
		if c.Complete {
			m.CompleteCases++
		}
		if c.StrictPass {
			m.StrictPasses++
		}
		if c.Incidental > 0 {
			m.CasesWithNoise++
		}
	}
	if m.Cases == 0 {
		return nil
	}
	m.RubricSHA256 = citationRubricDigest(results)
	m.Validity = definedRatio(m.Valid, m.Citations)
	m.Relevance = definedRatio(m.Relevant, m.Valid)
	m.Completeness = definedRatio(m.CompleteCases, m.Cases)
	m.RequiredFactRecall = definedRatio(m.RequiredCited, m.RequiredFacts)
	m.StrictPassRate = definedRatio(m.StrictPasses, m.Cases)
	return &m
}

// citationRubricDigest identifies the rubric and the labels it was frozen against. Case order does
// not matter; changing any label or rubric identifier changes the digest.
func citationRubricDigest(results []AIEvaluationResult) string {
	type entry struct {
		CaseID           string            `json:"case_id"`
		Label            AIEvaluationLabel `json:"label"`
		Required         []string          `json:"required"`
		RelevantOptional []string          `json:"relevant_optional"`
	}
	entries := make([]entry, 0, len(results))
	for _, r := range results {
		if r.Citation == nil {
			continue
		}
		entries = append(entries, entry{CaseID: r.CaseID, Label: r.Label, Required: r.Citation.Required, RelevantOptional: r.Citation.RelevantOptional})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CaseID < entries[j].CaseID })
	b, _ := json.Marshal(entries)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// validateCitationResult re-scores a stored citation record and rejects one whose counters were not
// produced from its own rubric and critique.
func validateCitationResult(r AIEvaluationResult) error {
	c := r.Citation
	if c == nil {
		return nil
	}
	if len(c.Required) == 0 || !sortedUnique(c.Required) || !sortedUnique(c.RelevantOptional) || !sortedUnique(c.Supplied) {
		return fmt.Errorf("AI evaluation report case %q has a malformed citation rubric", r.CaseID)
	}
	// The same limits the dataset validator applies: a bounded rubric whose required and optional
	// identifiers are disjoint.
	if len(c.Required)+len(c.RelevantOptional) > maxAIEvaluationRubricIDs {
		return fmt.Errorf("AI evaluation report case %q citation rubric exceeds %d identifiers", r.CaseID, maxAIEvaluationRubricIDs)
	}
	required := setOf(c.Required)
	for _, id := range c.RelevantOptional {
		if _, overlap := required[id]; overlap {
			return fmt.Errorf("AI evaluation report case %q citation rubric lists %q as both required and optional", r.CaseID, id)
		}
	}
	supplied := setOf(c.Supplied)
	switch c.CitationSource {
	case citationSourceReply:
		// A stored reply record carries only supplied identifiers; anything else would be reply
		// text in an IDs-only report.
		for _, id := range c.ReplyCitations {
			if _, ok := supplied[id]; !ok {
				return fmt.Errorf("AI evaluation report case %q stores a reply citation that is not a supplied identifier", r.CaseID)
			}
		}
		if c.ReplyRejected < 0 || c.ReplyRejectedRepeats < 0 || (c.ReplyRejectedRepeats > 0 && c.ReplyRejected == 0) {
			return fmt.Errorf("AI evaluation report case %q has malformed rejected reply counts", r.CaseID)
		}
		// Re-scoring checks the reply only against itself, so a covered reply must also agree with
		// the critique the parser produced from it, and that critique must be one the parser could
		// produce from the supplied identifiers.
		if r.Covered && !replyMatchesParsedCitations(c.ReplyCitations, c.ReplyRejected, c.ReplyRejectedRepeats, r.Critique.EvidenceTokens, supplied) {
			return fmt.Errorf("AI evaluation report case %q reply citations do not match the parsed critique", r.CaseID)
		}
	case citationSourceCritique:
		if len(c.ReplyCitations) > 0 || c.ReplyRejected != 0 || c.ReplyRejectedRepeats != 0 {
			return fmt.Errorf("AI evaluation report case %q stores reply citations under a critique source", r.CaseID)
		}
	default:
		return fmt.Errorf("AI evaluation report case %q has unknown citation source %q", r.CaseID, c.CitationSource)
	}
	for _, list := range [][]string{c.Required, c.RelevantOptional} {
		for _, id := range list {
			if _, ok := supplied[id]; !ok {
				return fmt.Errorf("AI evaluation report case %q citation rubric names unsupplied %q", r.CaseID, id)
			}
		}
	}
	want := scoreCitation(*c, r.Covered, r.Critique)
	if !citationEqual(*c, want) {
		return fmt.Errorf("AI evaluation report case %q citation score does not match its critique", r.CaseID)
	}
	return nil
}

// replyMatchesParsedCitations reports whether a covered reply's stored identifiers are consistent
// with the critique the parser accepted from it. The parser accepts a reply only when every token,
// once trimmed, names a distinct supplied identifier, and returns those identifiers sorted. A covered
// reply therefore has no repeated unknown token, and each rejected token is a padded identifier that
// the parser trimmed into the critique. The kept identifiers must be distinct members of the parsed
// critique, and the kept and rejected tokens together must account for every parsed identifier.
// With no rejected token this is an exact match. The parser also accepts at most
// fptriageuc.MaxEvidenceCitations identifiers and only supplied ones, so every parsed identifier,
// including one a rejected padded token was trimmed into, must be supplied and the count bounded.
func replyMatchesParsedCitations(reply []string, rejected, rejectedRepeats int, parsed []string, supplied map[string]struct{}) bool {
	if rejectedRepeats != 0 || len(parsed) == 0 || len(parsed) > fptriageuc.MaxEvidenceCitations ||
		!sortedUnique(parsed) || len(parsed) != len(reply)+rejected {
		return false
	}
	for _, id := range parsed {
		if _, ok := supplied[id]; !ok {
			return false
		}
	}
	want := setOf(parsed)
	seen := make(map[string]struct{}, len(reply))
	for _, id := range reply {
		if _, ok := want[id]; !ok {
			return false
		}
		if _, dup := seen[id]; dup {
			return false
		}
		seen[id] = struct{}{}
	}
	return true
}

func citationEqual(a, b AIEvaluationCitation) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func definedRatio(numerator, denominator int) *float64 {
	if denominator == 0 {
		return nil
	}
	v := float64(numerator) / float64(denominator)
	return &v
}

func uniqueSorted(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = struct{}{}
		}
	}
	return sortedKeys(set)
}

func setOf(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[v] = struct{}{}
	}
	return out
}

func sortedUnique(values []string) bool {
	for i := range values {
		if strings.TrimSpace(values[i]) == "" || values[i] != strings.TrimSpace(values[i]) {
			return false
		}
		if i > 0 && values[i-1] >= values[i] {
			return false
		}
	}
	return true
}
