package dastactive

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Verifier re-evaluates a sealed active proof from its own fields. It sends no traffic and does
// not trust the helper's verdict: each predicate is recomputed from the sealed excerpts, hashes,
// statuses, and the closed payload templates.
type Verifier struct{}

var _ ports.DASTActiveProofVerifier = Verifier{}

var (
	markerRE  = regexp.MustCompile(`^syn[0-9a-f]{12}$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sstiRE    = regexp.MustCompile(`^(syn[0-9a-f]{12})(\{\{|\$\{|<%= |#\{)([0-9]{3})\*([0-9]{3})(\}\}|\}| %>)(syn[0-9a-f]{12})$`)
	redactTag = "[REDACTED]"

	emptyBodySHA256 = sha256Hex(nil)
	// redactionRE matches every character a placeholder is made of. Redaction can run inside an earlier
	// placeholder and the excerpt window can cut one, so whole placeholders are not enough.
	redactionRE = regexp.MustCompile(`[][A-Z*]+`)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: active DAST proof: "+format, append([]any{shared.ErrValidation}, args...)...)
}

// VerifyActiveProof implements ports.DASTActiveProofVerifier.
func (Verifier) VerifyActiveProof(p ports.DASTActiveProof) error {
	if _, ok := dastcheck.ActiveCheck(p.CheckID); !ok {
		return invalid("unknown check %q", p.CheckID)
	}
	if p.Version != ProofVersion {
		return invalid("unsupported version %d", p.Version)
	}
	if p.Hash != ProofHash(p) {
		return invalid("hash mismatch")
	}
	if !(p.Method == "GET" && p.Location == LocationQuery) && !(p.Method == "POST" && p.Location == LocationForm) {
		return invalid("method %q and location %q do not agree", p.Method, p.Location)
	}
	endpoint, err := url.Parse(p.Endpoint)
	if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return invalid("endpoint is not an absolute HTTP URL without query")
	}
	if p.Parameter == "" || len(p.Parameter) > 256 || strings.IndexFunc(p.Parameter, unicode.IsControl) >= 0 {
		return invalid("parameter name is invalid")
	}
	if len(p.Exchanges) == 0 || len(p.Exchanges) > 6 {
		return invalid("exchange count %d", len(p.Exchanges))
	}
	for i, ex := range p.Exchanges {
		if err := verifyExchange(p, ex); err != nil {
			return fmt.Errorf("exchange %d: %w", i, err)
		}
	}
	switch p.CheckID {
	case dastcheck.ActiveXSSReflected:
		return verifyXSS(p)
	case dastcheck.ActiveSQLiError:
		return verifySQLiError(p)
	case dastcheck.ActiveSQLiBoolean:
		return verifySQLiBoolean(p)
	case dastcheck.ActivePathTraversal:
		return verifyPathTraversal(p)
	case dastcheck.ActiveOpenRedirect:
		return verifyOpenRedirect(p)
	case dastcheck.ActiveSSTI:
		return verifySSTI(p)
	}
	return invalid("unsupported check %q", p.CheckID)
}

// verifyExchange checks the request was sent to the proof's endpoint with the payload in the
// named parameter, and that every sibling value was redacted.
func verifyExchange(p ports.DASTActiveProof, ex ports.DASTActiveExchange) error {
	if ex.Method != p.Method || ex.Status < 100 || ex.Status > 599 || !sha256RE.MatchString(ex.BodySHA256) || ex.BodyBytes < 0 ||
		len(ex.Excerpt) > ports.MaxDASTActiveExcerptBytes || len(ex.Location) > ports.MaxDASTActiveExcerptBytes {
		return invalid("exchange fields are out of bounds")
	}
	if ex.NormalizedSHA256 != "" && !sha256RE.MatchString(ex.NormalizedSHA256) {
		return invalid("normalized hash is malformed")
	}
	if (ex.BodyBytes == 0) != (ex.BodySHA256 == emptyBodySHA256) {
		return invalid("body size and body hash disagree on whether the response was empty")
	}
	if ex.Excerpt != "" && (ex.BodyBytes < minBodyBytes(ex.Excerpt) || ex.Status == http.StatusNoContent || ex.Status == http.StatusNotModified) {
		return invalid("sealed excerpt cannot come from the recorded response body")
	}
	var encoded string
	if p.Location == LocationForm {
		if ex.URL != p.Endpoint {
			return invalid("form exchange URL differs from endpoint")
		}
		encoded = ex.Body
	} else {
		base, query, found := strings.Cut(ex.URL, "?")
		if !found || base != p.Endpoint || ex.Body != "" {
			return invalid("query exchange URL differs from endpoint")
		}
		encoded = query
	}
	values, err := url.ParseQuery(encoded)
	if err != nil || len(values[p.Parameter]) != 1 || values.Get(p.Parameter) != ex.Payload {
		return invalid("payload was not sent in parameter %q", p.Parameter)
	}
	for name, vals := range values {
		if name == p.Parameter {
			continue
		}
		for _, v := range vals {
			if v != redactTag {
				return invalid("sibling value of %q is not redacted", name)
			}
		}
	}
	return nil
}

// minBodyBytes is a lower bound on the response bytes behind a non-empty excerpt. A placeholder or
// U+FFFD can be longer than the text it replaced, so an excerpt may be longer than a genuine body.
func minBodyBytes(excerpt string) int {
	kept := redactionRE.ReplaceAllString(excerpt, "")
	return max(1, len(strings.ReplaceAll(kept, "\uFFFD", "?")))
}

func roles(p ports.DASTActiveProof, want ...string) error {
	if len(p.Exchanges) != len(want) {
		return invalid("exchange roles do not match %v", want)
	}
	for i, role := range want {
		if p.Exchanges[i].Role != role {
			return invalid("exchange roles do not match %v", want)
		}
	}
	return nil
}

func verifyXSS(p ports.DASTActiveProof) error {
	if err := roles(p, RolePayload); err != nil {
		return err
	}
	ex := p.Exchanges[0]
	if p.Signature != "html_element" || !markerRE.MatchString(p.Marker) || ex.Payload != xssPayload(p.Marker) {
		return invalid("reflected XSS payload or marker is not the closed template")
	}
	if ex.ContentType != "text/html" && ex.ContentType != "application/xhtml+xml" {
		return invalid("reflected XSS response is not HTML")
	}
	if !hasStartTag([]byte(ex.Excerpt), "sx"+p.Marker) {
		return invalid("sealed excerpt does not parse the marker as an element")
	}
	return nil
}

func verifySQLiError(p ports.DASTActiveProof) error {
	if err := roles(p, RoleBaseline, RolePayload); err != nil {
		return err
	}
	base, probe := p.Exchanges[0], p.Exchanges[1]
	engine, ok := strings.CutPrefix(p.Signature, "database_error:")
	re := dbSignatureFor(engine)
	if !ok || re == nil {
		return invalid("unknown database signature %q", p.Signature)
	}
	suffix, ok := strings.CutPrefix(probe.Payload, base.Payload)
	if !ok || !slices.Contains(sqlErrorSuffixes, suffix) || p.Marker != "" {
		return invalid("error-based payload is not the baseline value plus a quote")
	}
	if !re.MatchString(probe.Excerpt) || base.Excerpt != "" || base.BodySHA256 == probe.BodySHA256 {
		return invalid("sealed excerpt does not carry the %s error signature", engine)
	}
	return nil
}

func verifySQLiBoolean(p ports.DASTActiveProof) error {
	if err := roles(p, RoleBaseline, RoleBaselineRepeat, RoleTrue, RoleFalse, RoleTrue, RoleFalse); err != nil {
		return err
	}
	var pairs []booleanPair
	switch p.Signature {
	case "boolean_differential:string":
		pairs = stringPairs
	case "boolean_differential:numeric":
		pairs = numericPairs
	default:
		return invalid("unknown boolean signature %q", p.Signature)
	}
	base, repeat := p.Exchanges[0], p.Exchanges[1]
	if p.Marker != "" || base.Payload != repeat.Payload || base.NormalizedSHA256 == "" || base.NormalizedSHA256 != repeat.NormalizedSHA256 || base.Status != repeat.Status {
		return invalid("boolean baseline was not stable")
	}
	original := base.Payload
	for i, pair := range pairs {
		t, f := p.Exchanges[2+2*i], p.Exchanges[3+2*i]
		if t.Payload != original+pair.truthy || f.Payload != original+pair.falsy {
			return invalid("boolean payloads are not the closed template pair %d", i)
		}
		if t.Status != base.Status || t.NormalizedSHA256 != base.NormalizedSHA256 {
			return invalid("true condition %d did not reproduce the baseline", i)
		}
		if f.NormalizedSHA256 == "" || (f.Status == base.Status && f.NormalizedSHA256 == base.NormalizedSHA256) {
			return invalid("false condition %d did not change the response", i)
		}
	}
	return nil
}

func verifyPathTraversal(p ports.DASTActiveProof) error {
	if err := roles(p, RoleBaseline, RolePayload); err != nil {
		return err
	}
	base, probe := p.Exchanges[0], p.Exchanges[1]
	kind, ok := strings.CutPrefix(p.Signature, "file_signature:")
	if !ok || p.Marker != "" {
		return invalid("unknown file signature %q", p.Signature)
	}
	known := false
	for _, candidate := range traversalPayloads {
		if candidate.payload == probe.Payload && candidate.signature == kind {
			known = true
		}
	}
	if !known {
		return invalid("traversal payload is not in the closed template set")
	}
	// The excerpt must be exactly the two signature lines: no other file content is evidence.
	if probe.Excerpt == "" || fileSignature(kind, []byte(probe.Excerpt)) != probe.Excerpt || base.Excerpt != "" || base.BodySHA256 == probe.BodySHA256 {
		return invalid("sealed excerpt is not exactly the %s signature", kind)
	}
	return nil
}

func verifyOpenRedirect(p ports.DASTActiveProof) error {
	if err := roles(p, RolePayload); err != nil {
		return err
	}
	ex := p.Exchanges[0]
	if p.Signature != "redirect_location" || !markerRE.MatchString(p.Marker) || !slices.Contains(redirectPayloads(p.Marker), ex.Payload) {
		return invalid("redirect payload or marker is not the closed template")
	}
	if redirectHost(p.Endpoint, ex.Status, ex.Location) != p.Marker+".invalid" {
		return invalid("sealed Location does not point at the marker host")
	}
	return nil
}

func verifySSTI(p ports.DASTActiveProof) error {
	if err := roles(p, RoleBaseline, RolePayload); err != nil {
		return err
	}
	base, probe := p.Exchanges[0], p.Exchanges[1]
	m := sstiRE.FindStringSubmatch(probe.Payload)
	if p.Signature != "arithmetic_marker" || !markerRE.MatchString(p.Marker) || m == nil || m[1] != p.Marker || m[6] != p.Marker {
		return invalid("template payload or marker is not the closed template")
	}
	pairOK := false
	for _, form := range sstiForms {
		if form.open == m[2] && form.close == m[5] {
			pairOK = true
		}
	}
	a, errA := strconv.Atoi(m[3])
	b, errB := strconv.Atoi(m[4])
	if !pairOK || errA != nil || errB != nil {
		return invalid("template expression is malformed")
	}
	if !strings.Contains(probe.Excerpt, p.Marker+strconv.Itoa(a*b)+p.Marker) || base.BodySHA256 == probe.BodySHA256 {
		return invalid("sealed excerpt does not carry the evaluated product")
	}
	return nil
}
