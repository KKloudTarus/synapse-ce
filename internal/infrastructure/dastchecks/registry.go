// Package dastchecks evaluates deterministic, passive DAST observations.
package dastchecks

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var checks = append([]dastcheck.Check(nil), dastcheck.Checks...)

type Evaluator struct{ checks []dastcheck.Check }

var _ ports.DASTCheckEvaluator = (*Evaluator)(nil)

func NewEvaluator() *Evaluator { return &Evaluator{checks: append([]dastcheck.Check(nil), checks...)} }

func (e *Evaluator) Evaluate(observations []ports.DASTObservation, selected []string) ([]ports.DASTFinding, error) {
	if err := dastcheck.ValidateParity(dastcheck.Catalog, e.checks); err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(e.checks))
	for _, check := range e.checks {
		allowed[check.ID] = true
	}
	if len(selected) == 0 {
		for id := range allowed {
			allowed[id] = true
		}
	} else {
		for id := range allowed {
			allowed[id] = false
		}
		for _, id := range selected {
			if !e.dastcheckID(id) {
				return nil, fmt.Errorf("%w: unknown DAST check %q", shared.ErrValidation, id)
			}
			allowed[id] = true
		}
	}
	var findings []ports.DASTFinding
	for _, observation := range observations {
		endpoint, err := normalizeEndpoint(observation.URL)
		if err != nil {
			continue
		}
		findings = append(findings, evaluate(observation, endpoint, allowed)...)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].CheckID != findings[j].CheckID {
			return findings[i].CheckID < findings[j].CheckID
		}
		return findings[i].Endpoint < findings[j].Endpoint
	})
	return findings, nil
}

func (e *Evaluator) dastcheckID(id string) bool {
	for _, check := range e.checks {
		if check.ID == id {
			return true
		}
	}
	return false
}

func evaluate(o ports.DASTObservation, endpoint string, allowed map[string]bool) []ports.DASTFinding {
	headers := normalizedHeaders(o.Headers)
	var results []ports.DASTFinding
	add := func(id, signature string, proofHeaders []string, predicateTokens ...string) {
		if allowed[id] {
			results = append(results, newFinding(id, endpoint, o, signature, proofHeaders, predicateTokens...))
		}
	}
	// A missing header is only observable when this observation captured headers at all. Without
	// that distinction an observation with no captured evidence reads as a secure response (#1638).
	if o.HeadersCaptured && !hasPrefix(headers, "strict-transport-security") {
		add("security-headers", "missing:strict-transport-security", nil)
	}
	for _, header := range headers {
		if strings.HasPrefix(header, "set-cookie:") {
			attrs := cookieAttributes(header)
			if !attrs["secure"] || !attrs["httponly"] || !attrs["samesite"] {
				add("cookie-security-flags", "missing_cookie_flag", []string{"set-cookie"})
				break
			}
		}
	}
	path := strings.ToLower(mustPath(endpoint))
	body := strings.ToLower(o.BodyExcerpt)
	// A body claim needs a response that could carry one, the same rule VerifyProof applies, so a
	// proof this emits is never rejected on review. A published artifact also needs a 2xx status.
	carried := bodyCarried(o.Method, o.Status, o.BodySHA256)
	artifactServed := servedSuccessfully(o.Status) && carried
	if strings.HasSuffix(path, ".map") && artifactServed && looksSourceMap(body) {
		add("sensitive-public-artifact", "public_artifact", nil, "source_map_path")
	} else if strings.Contains(path, "/.well-known/") && artifactServed && strings.Contains(body, "source") {
		add("sensitive-public-artifact", "public_artifact", nil, "well_known_path", "body:source")
	} else if strings.Contains(path, "/.well-known/") && artifactServed && strings.Contains(body, "private") {
		add("sensitive-public-artifact", "public_artifact", nil, "well_known_path", "body:private")
	}
	if carried && strings.Contains(body, "synapse-auth-weakness") {
		add("auth-configured-weakness", "configured_auth_weakness", nil, "body:synapse-auth-weakness")
	} else if slices.Contains(headers, "x-synapse-auth-weakness") || hasPrefix(headers, "x-synapse-auth-weakness:") {
		add("auth-configured-weakness", "configured_auth_weakness", nil, "header:x-synapse-auth-weakness")
	}
	return results
}

// cookieAttributes reads the attributes of one recorded Set-Cookie header.
//
// It accepts both shapes the pipeline produces: the raw header, whose first segment is the
// name=value pair, and the redacted form the helper stores, which is the attribute names alone. A
// segment counts as an attribute only when its key is one, so a cookie NAMED "secure" or whose
// VALUE contains "secure" can never stand in for the Secure attribute, which is what the previous
// whole-header substring search allowed.
func cookieAttributes(header string) map[string]bool {
	_, payload, found := strings.Cut(header, ":")
	if !found {
		return nil
	}
	attrs := map[string]bool{}
	parts := strings.Split(payload, ";")
	if strings.Contains(parts[0], "=") {
		parts = parts[1:]
	}
	for _, part := range parts {
		key, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(part)), "=")
		switch strings.TrimSpace(key) {
		case "secure", "httponly", "samesite":
			attrs[strings.TrimSpace(key)] = true
		}
	}
	return attrs
}

// servedSuccessfully excludes statuses that cannot deliver an artifact body.
func servedSuccessfully(status int) bool {
	return status >= 200 && status < 300 && status != http.StatusNoContent && status != http.StatusResetContent
}

const emptyBodySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

var (
	sourceMapMappings = regexp.MustCompile(`"mappings"\s*:\s*"`)
	sourceMapVersion  = regexp.MustCompile(`"version"\s*:`)
)

var bodyDigestRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// recordable reports whether an observation's own metadata can back any proof: a method, a final
// HTTP status and a well-formed body digest.
func recordable(method string, status int, bodySHA256 string) bool {
	return strings.TrimSpace(method) != "" && status >= 100 && status <= 599 && bodyDigestRE.MatchString(bodySHA256)
}

// bodyCarried reports whether the recorded response could have delivered body content: HEAD, 1xx,
// 204, 205 and 304 responses carry none, and the empty-body digest records that none arrived.
func bodyCarried(method string, status int, bodySHA256 string) bool {
	if strings.EqualFold(strings.TrimSpace(method), http.MethodHead) || status < 200 {
		return false
	}
	switch status {
	case http.StatusNoContent, http.StatusResetContent, http.StatusNotModified:
		return false
	}
	return !strings.EqualFold(bodySHA256, emptyBodySHA256)
}

// verifyConsistency rejects a proof whose sanitized metadata contradicts the claim it carries. It
// reads only the stored fields and never changes them. A field the proof version predates stays
// unknown: version 1 did not record HeadersCaptured, so the capture checks start at version 2.
func verifyConsistency(p ports.DASTProof) error {
	o := p.Observation
	for _, token := range o.PredicateTokens {
		if strings.HasPrefix(token, "body:") && !bodyCarried(o.Method, o.Status, o.BodySHA256) {
			return fmt.Errorf("%w: DAST proof claims body content that its recorded response cannot carry", shared.ErrValidation)
		}
		if strings.HasPrefix(token, "header:") && p.Version >= 2 && !o.HeadersCaptured {
			return fmt.Errorf("%w: DAST proof claims a header but records no captured headers", shared.ErrValidation)
		}
	}
	if len(o.Headers) > 0 && p.Version >= 2 && !o.HeadersCaptured {
		return fmt.Errorf("%w: DAST proof lists headers but records no captured headers", shared.ErrValidation)
	}
	return nil
}

// looksSourceMap checks the captured excerpt for the source-map document shape, so an HTML error
// page served with 200 at a .map path is not reported as a published source map. The document must
// be a JSON object (after an optional BOM and the `)]}'` prefix the format allows) with a `version`
// key and a string `mappings` value: a soft 404 or an SPA fallback page can carry source-map words in
// inline script data or a JSON error body.
func looksSourceMap(body string) bool {
	doc := strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(body, "\ufeff \t\r\n"), ")]}'"), " \t\r\n")
	return strings.HasPrefix(doc, "{") && sourceMapMappings.MatchString(doc) && sourceMapVersion.MatchString(doc)
}

// Version 2 binds HeadersCaptured. Version 3 tightens only the public-artifact contract.
const (
	proofVersion         = 2
	artifactProofVersion = 3
)

func checkProofVersion(id string) int {
	if id == "sensitive-public-artifact" {
		return artifactProofVersion
	}
	return proofVersion
}

func newFinding(id, endpoint string, o ports.DASTObservation, signature string, headers []string, predicateTokens ...string) ports.DASTFinding {
	return newVersionedFinding(checkProofVersion(id), id, endpoint, o, signature, headers, predicateTokens...)
}

func newVersionedFinding(version int, id, endpoint string, o ports.DASTObservation, signature string, headers []string, predicateTokens ...string) ports.DASTFinding {
	proof := ports.DASTProof{CheckID: id, Version: version, NormalizedEndpoint: endpoint, Observation: ports.DASTClosedObservation{
		Method: strings.ToUpper(o.Method), Status: o.Status, BodySHA256: o.BodySHA256,
		Headers: headers, HeadersCaptured: o.HeadersCaptured, Signature: signature, PredicateTokens: predicateTokens,
	}}
	raw := proof.CheckID + "\n" + proof.NormalizedEndpoint + "\n" + proof.Observation.Method + "\n" + fmt.Sprint(proof.Observation.Status) + "\n" + proof.Observation.BodySHA256 + "\n" + strings.Join(proof.Observation.Headers, ",") + "\n" + proof.Observation.Signature + "\n" + strings.Join(proof.Observation.PredicateTokens, ",")
	if version >= 2 {
		raw += "\n" + strconv.FormatBool(proof.Observation.HeadersCaptured)
	}
	if version >= artifactProofVersion {
		raw += "\nversion:" + strconv.Itoa(version)
	}
	hash := sha256.Sum256([]byte(raw))
	proof.Hash = hex.EncodeToString(hash[:])
	return ports.DASTFinding{CheckID: id, CWE: checkCWE(id), Version: version, Endpoint: endpoint, Proof: proof}
}

func checkCWE(id string) string {
	for _, check := range checks {
		if check.ID == id {
			return check.CWE
		}
	}
	return ""
}

func (e *Evaluator) VerifyProof(p ports.DASTProof) error {
	if !e.dastcheckID(p.CheckID) || checkCWE(p.CheckID) == "" || p.Version < 1 || p.Version > checkProofVersion(p.CheckID) || p.NormalizedEndpoint == "" || p.Observation.Method == "" || !recordable(p.Observation.Method, p.Observation.Status, p.Observation.BodySHA256) {
		return fmt.Errorf("%w: invalid closed DAST proof", shared.ErrValidation)
	}
	for _, token := range p.Observation.PredicateTokens {
		if strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
			return fmt.Errorf("%w: invalid DAST predicate token", shared.ErrValidation)
		}
	}
	if err := verifyConsistency(p); err != nil {
		return err
	}
	switch p.CheckID {
	case "security-headers":
		if p.Observation.Signature != "missing:strict-transport-security" || len(p.Observation.Headers) != 0 || len(p.Observation.PredicateTokens) != 0 {
			return fmt.Errorf("%w: DAST security-header predicate did not match", shared.ErrValidation)
		}
		// A corrected proof states that headers were captured; otherwise the finding claims a
		// missing header from evidence that was never collected.
		if p.Version >= 2 && !p.Observation.HeadersCaptured {
			return fmt.Errorf("%w: DAST header proof records no captured headers", shared.ErrValidation)
		}
	case "cookie-security-flags":
		if p.Observation.Signature != "missing_cookie_flag" || len(p.Observation.Headers) != 1 || p.Observation.Headers[0] != "set-cookie" || len(p.Observation.PredicateTokens) != 0 {
			return fmt.Errorf("%w: DAST cookie predicate did not match", shared.ErrValidation)
		}
	case "sensitive-public-artifact":
		path := strings.ToLower(mustPath(p.NormalizedEndpoint))
		sourceMap := len(p.Observation.PredicateTokens) == 1 && p.Observation.PredicateTokens[0] == "source_map_path" && strings.HasSuffix(path, ".map")
		wellKnown := len(p.Observation.PredicateTokens) == 2 && p.Observation.PredicateTokens[0] == "well_known_path" && strings.Contains(path, "/.well-known/") && (p.Observation.PredicateTokens[1] == "body:source" || p.Observation.PredicateTokens[1] == "body:private")
		valid := len(p.Observation.Headers) == 0 && p.Observation.Signature == "public_artifact" && (sourceMap || wellKnown)
		if !valid {
			return fmt.Errorf("%w: DAST artifact predicate did not match", shared.ErrValidation)
		}
		// Keep the original 2xx rule for stored v2 proofs. New proofs also require content.
		if p.Version >= 2 && (p.Observation.Status < 200 || p.Observation.Status >= 300) {
			return fmt.Errorf("%w: DAST artifact proof records an unserved response", shared.ErrValidation)
		}
		if p.Version >= artifactProofVersion && (!servedSuccessfully(p.Observation.Status) || !bodyCarried(p.Observation.Method, p.Observation.Status, p.Observation.BodySHA256)) {
			return fmt.Errorf("%w: DAST artifact proof records an unserved or empty response", shared.ErrValidation)
		}
	case "auth-configured-weakness":
		if p.Observation.Signature != "configured_auth_weakness" || len(p.Observation.Headers) != 0 || len(p.Observation.PredicateTokens) != 1 || p.Observation.PredicateTokens[0] != "body:synapse-auth-weakness" && p.Observation.PredicateTokens[0] != "header:x-synapse-auth-weakness" {
			return fmt.Errorf("%w: DAST authentication predicate did not match", shared.ErrValidation)
		}
	default:
		return fmt.Errorf("%w: unsupported DAST proof check", shared.ErrValidation)
	}
	want := newVersionedFinding(p.Version, p.CheckID, p.NormalizedEndpoint, ports.DASTObservation{Method: p.Observation.Method, Status: p.Observation.Status, BodySHA256: p.Observation.BodySHA256, HeadersCaptured: p.Observation.HeadersCaptured}, p.Observation.Signature, p.Observation.Headers, p.Observation.PredicateTokens...).Proof.Hash
	if p.Hash != want {
		return fmt.Errorf("%w: closed DAST proof hash mismatch", shared.ErrValidation)
	}
	return nil
}

func normalizeEndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid endpoint")
	}
	u.Fragment = ""
	u.RawQuery = ""
	u.ForceQuery = false
	isMap := func() bool { return strings.HasSuffix(strings.ToLower(u.Path), ".map") }
	wasMap := isMap()
	dastcheck.DropPathParameters(u)
	if wasMap && !isMap() { // a name such as "app;v=2.js.map": the source map check needs the extension
		u.Path, u.RawPath = u.Path+";[REDACTED].map", u.RawPath+";%5BREDACTED%5D.map"
	}
	return u.String(), nil
}
func mustPath(raw string) string { u, _ := url.Parse(raw); return u.Path }
func normalizedHeaders(headers []string) []string {
	out := make([]string, 0, len(headers))
	for _, h := range headers {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.HasPrefix(h, "authorization:") || strings.HasPrefix(h, "cookie:") {
			continue
		}
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}
func hasPrefix(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}
