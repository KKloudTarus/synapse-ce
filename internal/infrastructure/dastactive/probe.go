package dastactive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ProofVersion is the active proof contract version.
const ProofVersion = 1

// Exchange roles.
const (
	RoleBaseline       = "baseline"
	RoleBaselineRepeat = "baseline_repeat"
	RolePayload        = "payload"
	RoleTrue           = "true"
	RoleFalse          = "false"
)

// Outcome reasons. A phase that stops early is Incomplete, and the proofs it found are kept.
const (
	ReasonRequestBudget = "request_budget"
	ReasonNotAuthorized = "request_not_authorized"
	ReasonRequestFailed = "request_failed"
	ReasonWallClock     = "wall_clock"
	ReasonCancelled     = "context_cancelled"

	ReasonCertificateExpired     = "certificate_expired"
	ReasonCertificateNotYetValid = "certificate_not_yet_valid"
	ReasonCertificateMismatched  = "certificate_mismatched"
	ReasonCertificateUntrusted   = "certificate_untrusted"
)

// certificateFailure is implemented by a sender error that carries a fixed certificate code.
type certificateFailure interface {
	CertificateFailureReason() string
}

// certificateReason extracts a closed certificate code from err, or returns "" for any other
// error or a code outside the closed set, so arbitrary text never becomes a stored reason.
func certificateReason(err error) string {
	var failure certificateFailure
	if !errors.As(err, &failure) {
		return ""
	}
	switch reason := failure.CertificateFailureReason(); reason {
	case ReasonCertificateExpired, ReasonCertificateNotYetValid, ReasonCertificateMismatched, ReasonCertificateUntrusted:
		return reason
	default:
		return ""
	}
}

// maxConsecutiveFailures stops a phase against a target that stopped answering.
const maxConsecutiveFailures = 5

var (
	// ErrNotAuthorized is returned by a Sender when the parent refused the request. It stops the
	// phase: the authorization window may have closed or the target left scope.
	ErrNotAuthorized = errors.New("active DAST request not authorized")
	// ErrOutOfScope is returned by a Sender for a request outside the crawl origin or inside the
	// session deny list. The request is not sent.
	ErrOutOfScope = errors.New("active DAST request outside the approved origin")

	errParamBudget = errors.New("parameter request budget exhausted")
	errScanBudget  = errors.New("scan request budget exhausted")
)

// Request is one active probe. Form carries the POST body; it is nil for GET.
type Request struct {
	Method string
	URL    string
	Form   url.Values
}

// Response is the bounded response the Sender read. Body never exceeds the plan's response cap.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Sender issues one request and reads at most the plan's response cap.
type Sender func(context.Context, Request) (Response, error)

// Options carries what the helper owns: the approved origin, the excerpt redactor, and the
// randomness source for markers.
type Options struct {
	Base   *url.URL
	Redact func(string) string
	// Nonce is 8 lowercase hex characters. It is random when empty.
	Nonce string
	// Numbers returns the two SSTI factors. It is random when nil.
	Numbers func() (int, int)
}

// NormalizePlan fills defaults and refuses a plan above any ceiling or naming an unknown check.
func NormalizePlan(plan ports.DASTActivePlan) (ports.DASTActivePlan, error) {
	if plan.MaxRequestsPerParameter == 0 {
		plan.MaxRequestsPerParameter = ports.DefaultDASTActiveRequestsPerParameter
	}
	if plan.MaxRequests == 0 {
		plan.MaxRequests = ports.DefaultDASTActiveRequests
	}
	if plan.MaxResponseBytes == 0 {
		plan.MaxResponseBytes = ports.DefaultDASTActiveResponseBytes
	}
	if plan.RequestTimeout == 0 {
		plan.RequestTimeout = ports.DefaultDASTActiveRequestTimeout
	}
	if plan.WallClock == 0 {
		plan.WallClock = ports.DefaultDASTActiveWallClock
	}
	if plan.MaxRequestsPerParameter < 1 || plan.MaxRequestsPerParameter > ports.MaxDASTActiveRequestsPerParameter ||
		plan.MaxRequests < 1 || plan.MaxRequests > ports.MaxDASTActiveRequests ||
		plan.MaxResponseBytes < 1024 || plan.MaxResponseBytes > ports.MaxDASTActiveResponseBytes ||
		plan.RequestTimeout < time.Second || plan.RequestTimeout > ports.MaxDASTActiveRequestTimeout || plan.WallClock < time.Second {
		return ports.DASTActivePlan{}, fmt.Errorf("%w: active DAST plan exceeds its ceilings", shared.ErrValidation)
	}
	if len(plan.CheckIDs) == 0 {
		return ports.DASTActivePlan{}, fmt.Errorf("%w: active DAST plan selects no check", shared.ErrValidation)
	}
	seen := map[string]bool{}
	for _, id := range plan.CheckIDs {
		if _, ok := dastcheck.ActiveCheck(id); !ok || seen[id] {
			return ports.DASTActivePlan{}, fmt.Errorf("%w: unknown or duplicate active DAST check %q", shared.ErrValidation, id)
		}
		seen[id] = true
	}
	return plan, nil
}

// OriginalValue stands for the crawled value of the probed parameter in recorded payloads. The
// crawled value may be a token or personal data, so evidence never carries it.
const OriginalValue = "[ORIGINAL]"

// observed is one completed probe. recorded is the payload as evidence shows it: payloads built
// from the crawled value record OriginalValue in its place.
type observed struct {
	point    Point
	request  Request
	payload  string
	recorded string
	role     string
	resp     Response
}

type prober struct {
	ctx       context.Context
	send      Sender
	plan      ports.DASTActivePlan
	opts      Options
	nonce     string
	seq       int
	requests  int
	failures  int
	paramUsed map[string]int
	baselines map[string]*observed
	repeats   map[string]*observed
	confirmed map[string]bool
	proofs    []ports.DASTActiveProof
	stop      error

	// prepRequests and checkRequests split requests by role: an unmodified baseline is shared
	// preparation, everything else is a check's own exchange.
	prepRequests, checkRequests int
}

// Run executes the selected checks over the points. It returns a partial outcome, never an error,
// when the phase stops early; the reason says why.
func Run(ctx context.Context, plan ports.DASTActivePlan, discovery Discovery, send Sender, opts Options) (ports.DASTActiveOutcome, error) {
	plan, err := NormalizePlan(plan)
	if err != nil {
		return ports.DASTActiveOutcome{}, err
	}
	if send == nil || opts.Base == nil {
		return ports.DASTActiveOutcome{}, fmt.Errorf("%w: active DAST requires a sender and an origin", shared.ErrValidation)
	}
	if opts.Redact == nil {
		return ports.DASTActiveOutcome{}, fmt.Errorf("%w: active DAST requires an excerpt redactor", shared.ErrValidation)
	}
	nonce := opts.Nonce
	if nonce == "" {
		var raw [4]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return ports.DASTActiveOutcome{}, fmt.Errorf("generate active DAST marker: %w", err)
		}
		nonce = hex.EncodeToString(raw[:])
	}
	if !nonceRE.MatchString(nonce) {
		return ports.DASTActiveOutcome{}, fmt.Errorf("%w: invalid active DAST nonce", shared.ErrValidation)
	}
	if opts.Numbers == nil {
		opts.Numbers = randomFactors
	}
	ctx, cancel := context.WithTimeout(ctx, plan.WallClock)
	defer cancel()
	p := &prober{ctx: ctx, send: send, plan: plan, opts: opts, nonce: nonce, paramUsed: map[string]int{},
		baselines: map[string]*observed{}, repeats: map[string]*observed{}, confirmed: map[string]bool{}}
	outcome := ports.DASTActiveOutcome{InsertionPoints: len(discovery.Points), Skipped: discovery.Skipped}
	tested := 0
	var accounting dastcheck.ActiveAccounting
	group := ""
	for _, point := range discovery.Points {
		if p.stop != nil || len(p.proofs) >= ports.MaxDASTActiveFindings {
			break
		}
		// Points are sorted, so every point of one request shape is adjacent. Baselines of the
		// previous shape are never read again.
		if point.endpointKey() != group {
			group = point.endpointKey()
			clear(p.baselines)
			clear(p.repeats)
		}
		countPoint(&accounting, p.probePoint(point))
		tested++
	}
	// A point the phase never reached is still classified, so only a pending check is not reached.
	for _, point := range discovery.Points[tested:] {
		countPoint(&accounting, p.classify(point))
	}
	outcome.Skipped += len(discovery.Points) - tested
	outcome.Requests = p.requests
	accounting.PreparationRequests, accounting.CheckRequests = p.prepRequests, p.checkRequests
	outcome.Accounting = &accounting
	outcome.Proofs = p.proofs
	if outcome.Proofs == nil {
		outcome.Proofs = []ports.DASTActiveProof{}
	}
	if p.stop != nil {
		outcome.Incomplete = true
		switch {
		case errors.Is(p.stop, errScanBudget):
			outcome.Reason = ReasonRequestBudget
		case errors.Is(p.stop, ErrNotAuthorized):
			outcome.Reason = ReasonNotAuthorized
		case errors.Is(p.stop, context.DeadlineExceeded):
			outcome.Reason = ReasonWallClock
		case errors.Is(p.stop, context.Canceled):
			outcome.Reason = ReasonCancelled
		default:
			if reason := certificateReason(p.stop); reason != "" {
				outcome.Reason = reason
			} else {
				outcome.Reason = ReasonRequestFailed
			}
		}
	}
	return outcome, nil
}

// pointClass is what happened to one insertion point. It is accounting only: computing it
// sends nothing and does not change which requests the phase sends.
type pointClass int

const (
	pointNotReached pointClass = iota
	pointChecked
	pointNotApplicable
	pointAlreadyConfirmed
)

func countPoint(accounting *dastcheck.ActiveAccounting, class pointClass) {
	switch class {
	case pointChecked:
		accounting.PointsChecked++
	case pointNotApplicable:
		accounting.PointsNotApplicable++
	case pointAlreadyConfirmed:
		accounting.PointsAlreadyConfirmed++
	default:
		accounting.PointsNotReached++
	}
}

func (p *prober) probePoint(point Point) pointClass {
	class := p.classify(point)
	before := p.checkRequests
	p.runChecks(point)
	if class == pointNotReached && p.checkRequests > before {
		class = pointChecked
	}
	return class
}

// classify says what point is before it sends anything: no selected check applies, every
// applicable check is already confirmed on its request shape, or a check is still pending.
func (p *prober) classify(point Point) pointClass {
	applicable, pending := false, false
	for _, check := range orderedChecks {
		if !slices.Contains(p.plan.CheckIDs, check.id) || !check.applies(point) {
			continue
		}
		applicable = true
		if !p.confirmed[check.id+"|"+point.endpointKey()] {
			pending = true
		}
	}
	class := pointNotReached
	switch {
	case !applicable:
		class = pointNotApplicable
	case !pending:
		class = pointAlreadyConfirmed
	}
	return class
}

// runChecks sends the baseline, then every selected check that applies to point. The baseline
// goes out before applicability is known, so a point no check applies to still costs one
// shared preparation request; accounting records that instead of crediting a check.
func (p *prober) runChecks(point Point) {
	baseline, err := p.baseline(point)
	if err != nil {
		return
	}
	for _, check := range orderedChecks {
		if p.stop != nil || len(p.proofs) >= ports.MaxDASTActiveFindings {
			return
		}
		if !slices.Contains(p.plan.CheckIDs, check.id) || p.confirmed[check.id+"|"+point.endpointKey()] || !check.applies(point) {
			continue
		}
		proof, err := check.run(p, point, baseline)
		if proof != nil {
			proof.Hash = ProofHash(*proof)
			p.proofs = append(p.proofs, *proof)
			p.confirmed[check.id+"|"+point.endpointKey()] = true
		}
		if errors.Is(err, errParamBudget) {
			return
		}
	}
}

// baseline sends the unmodified request once per request shape. It counts against the scan
// budget only, because every parameter of the request shares it.
func (p *prober) baseline(point Point) (*observed, error) {
	if b, ok := p.baselines[point.baselineKey()]; ok {
		return b, nil
	}
	b, err := p.fireOriginal(point, "", RoleBaseline, false)
	if err != nil {
		return nil, err
	}
	p.baselines[point.baselineKey()] = b
	return b, nil
}

func (p *prober) baselineRepeat(point Point) (*observed, error) {
	if b, ok := p.repeats[point.baselineKey()]; ok {
		return b, nil
	}
	b, err := p.fireOriginal(point, "", RoleBaselineRepeat, false)
	if err != nil {
		return nil, err
	}
	p.repeats[point.baselineKey()] = b
	return b, nil
}

// fireOriginal sends the crawled value followed by suffix and records it as OriginalValue+suffix.
func (p *prober) fireOriginal(point Point, suffix, role string, countParam bool) (*observed, error) {
	o, err := p.fire(point, point.Values.Get(point.Param)+suffix, role, countParam)
	if o != nil {
		o.recorded = OriginalValue + suffix
	}
	return o, err
}

// fire sends one probe with value in point.Param. Budgets are checked before the request exists.
func (p *prober) fire(point Point, value, role string, countParam bool) (*observed, error) {
	if p.stop != nil {
		return nil, p.stop
	}
	if err := p.ctx.Err(); err != nil {
		p.stop = err
		return nil, err
	}
	if p.requests >= p.plan.MaxRequests {
		p.stop = errScanBudget
		return nil, errScanBudget
	}
	if countParam && p.paramUsed[point.key()] >= p.plan.MaxRequestsPerParameter {
		return nil, errParamBudget
	}
	values := cloneValues(point.Values)
	values.Set(point.Param, value)
	request := Request{Method: point.Method, URL: point.Endpoint}
	if point.Location == LocationForm {
		request.Form = values
	} else {
		request.URL = point.Endpoint + "?" + values.Encode()
	}
	target, err := url.Parse(request.URL)
	if err != nil || !sameOrigin(p.opts.Base, target) {
		return nil, ErrOutOfScope
	}
	p.requests++
	if role == RoleBaseline {
		p.prepRequests++
	} else {
		p.checkRequests++
	}
	if countParam {
		p.paramUsed[point.key()]++
	}
	ctx, cancel := context.WithTimeout(p.ctx, p.plan.RequestTimeout)
	resp, err := p.send(ctx, request)
	cancel()
	if err != nil {
		switch {
		case errors.Is(err, ErrNotAuthorized):
			p.stop = ErrNotAuthorized
		case p.ctx.Err() != nil:
			p.stop = p.ctx.Err()
		case certificateReason(err) != "":
			p.stop = err
		case errors.Is(err, ErrOutOfScope):
		default:
			p.failures++
			if p.failures >= maxConsecutiveFailures {
				p.stop = err
			}
		}
		return nil, err
	}
	p.failures = 0
	if len(resp.Body) > p.plan.MaxResponseBytes {
		resp.Body = resp.Body[:p.plan.MaxResponseBytes]
	}
	return &observed{point: point, request: request, payload: value, recorded: value, role: role, resp: resp}, nil
}

func (p *prober) marker() string {
	p.seq++
	return fmt.Sprintf("syn%s%04x", p.nonce, p.seq&0xffff)
}

// exchange records one probe with a redacted URL: every value except the probed parameter's is
// replaced, so session or personal values in sibling fields never reach evidence.
func (p *prober) exchange(o *observed, excerpt, normalized string) ports.DASTActiveExchange {
	values := url.Values{}
	for name, vals := range o.point.Values {
		for range vals {
			values.Add(name, "[REDACTED]")
		}
	}
	values.Set(o.point.Param, o.recorded)
	ex := ports.DASTActiveExchange{
		Role: o.role, Payload: o.recorded, Method: o.point.Method, URL: dastcheck.EvidenceURL(o.point.Endpoint),
		Status: o.resp.Status, BodySHA256: sha256Hex(o.resp.Body), BodyBytes: len(o.resp.Body), NormalizedSHA256: normalized,
	}
	if o.point.Location == LocationForm {
		ex.Body = values.Encode()
	} else {
		ex.URL += "?" + values.Encode()
	}
	if o.resp.Header != nil {
		if ct := o.resp.Header.Get("Content-Type"); ct != "" {
			if media, _, err := mime.ParseMediaType(ct); err == nil {
				ex.ContentType = media
			}
		}
		if loc := o.resp.Header.Get("Location"); loc != "" {
			ex.Location = truncate(p.evidenceLocation(o, loc), ports.MaxDASTActiveExcerptBytes)
		}
	}
	if excerpt != "" {
		ex.Excerpt = truncate(p.opts.Redact(excerpt), ports.MaxDASTActiveExcerptBytes)
	}
	return ex
}

// evidenceLocation reduces a redirect target to what may be sealed. A credential or crawled value can stand
// in it raw or escaped, and replacing it in one form can leave a part of it in another. So when any form
// holds one, only the scheme and host stay.
func (p *prober) evidenceLocation(o *observed, raw string) string {
	scrub := func(s string) string { return scrubCrawled(p.opts.Redact(s), o.point.Values) }
	raw = strings.TrimSpace(raw)
	loc, beforeQuery := dastcheck.EvidenceURL(raw), raw
	if i := strings.IndexAny(beforeQuery, "?#"); i >= 0 {
		beforeQuery = beforeQuery[:i]
	}
	// The placeholder is unescaped here, so that Redact does not take it for a secret.
	kept := strings.ReplaceAll(loc, url.QueryEscape("[REDACTED]"), "[REDACTED]")
	path, _ := url.PathUnescape(kept)
	query, _ := url.QueryUnescape(kept)
	for _, form := range []string{beforeQuery, kept, path, query} {
		if scrub(form) == form {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		host := url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/[REDACTED]", RawPath: "/[REDACTED]"}
		return scrub(host.String())
	}
	return loc
}

func (p *prober) proof(check string, point Point, marker, signature string, exchanges ...ports.DASTActiveExchange) *ports.DASTActiveProof {
	return &ports.DASTActiveProof{CheckID: check, Version: ProofVersion, Method: point.Method, Endpoint: dastcheck.EvidenceURL(point.Endpoint),
		Location: point.Location, Parameter: point.Param, Marker: marker, Signature: signature, Exchanges: exchanges}
}

// ProofHash binds every field of a proof except Hash.
func ProofHash(proof ports.DASTActiveProof) string {
	proof.Hash = ""
	raw, _ := json.Marshal(proof)
	return sha256Hex(raw)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// excerpt returns only the matched text. The rest of a page can hold a private value under any name.
func (p *prober) excerpt(o *observed, needle string) string {
	idx := indexFoldASCII(o.resp.Body, needle)
	if idx < 0 {
		return ""
	}
	return string(o.resp.Body[idx : idx+len(needle)])
}

// minScrubbedValue is the shortest crawled value removed from excerpts. Shorter values carry too
// little entropy to be a credential, and removing them would corrupt unrelated text.
const minScrubbedValue = 8

// scrubCrawled replaces every reflected form of the request's crawled values with OriginalValue.
// A page that echoes a hidden session field or a reset key back would otherwise put it in evidence.
func scrubCrawled(text string, values url.Values) string {
	var forms []string
	for _, vals := range values {
		for _, v := range vals {
			if len(v) >= minScrubbedValue {
				forms = append(forms, reflectedForms(v)...)
			}
		}
	}
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	for _, form := range forms {
		text = strings.ReplaceAll(text, form, OriginalValue)
	}
	return text
}

// truncate makes s valid UTF-8 and cuts it to at most n bytes on a rune boundary. Invalid bytes
// become U+FFFD here, so the JSON round trip into sealed evidence cannot grow the excerpt past n.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isHTML(h http.Header) bool {
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && (media == "text/html" || media == "application/xhtml+xml")
}

// indexFoldASCII finds needle ignoring ASCII case. It folds bytes in place of strings.ToLower,
// which rewrites invalid UTF-8 and so shifts offsets on Latin-1 pages.
func indexFoldASCII(body []byte, needle string) int {
	n := len(needle)
	if n == 0 {
		return 0
	}
	for i := 0; i+n <= len(body); i++ {
		match := true
		for j := 0; j < n; j++ {
			if lowerASCII(body[i+j]) != lowerASCII(needle[j]) {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}
