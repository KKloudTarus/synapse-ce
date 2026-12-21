package ports

import (
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
)

// Active DAST ceilings. A scan configuration may lower each one and may never raise it.
const (
	DefaultDASTActiveRequestsPerParameter = 24
	MaxDASTActiveRequestsPerParameter     = 32
	DefaultDASTActiveRequests             = 400
	MaxDASTActiveRequests                 = 2000
	DefaultDASTActiveResponseBytes        = 64 << 10
	MaxDASTActiveResponseBytes            = 256 << 10
	DefaultDASTActiveRequestTimeout       = 10 * time.Second
	MaxDASTActiveRequestTimeout           = 30 * time.Second
	DefaultDASTActiveWallClock            = 10 * time.Minute
	MaxDASTActiveFindings                 = 64
	MaxDASTActiveExcerptBytes             = 1024
)

// DASTActivePlan is the secret-free active-check configuration a human approved. The helper runs
// it after the crawl, against the parameters the crawl discovered, and only on the crawl origin.
type DASTActivePlan struct {
	CheckIDs                []string      `json:"check_ids"`
	MaxRequestsPerParameter int           `json:"max_requests_per_parameter"`
	MaxRequests             int           `json:"max_requests"`
	MaxResponseBytes        int           `json:"max_response_bytes"`
	RequestTimeout          time.Duration `json:"request_timeout"`
	WallClock               time.Duration `json:"wall_clock"`
	// SubmitPostForms allows POST submissions to forms the crawler discovered. Without it the
	// active phase issues GET requests only.
	SubmitPostForms bool `json:"submit_post_forms"`
}

// DASTActiveOutcome is the helper's report of the active phase.
type DASTActiveOutcome struct {
	Requests        int    `json:"requests"`
	InsertionPoints int    `json:"insertion_points"`
	Skipped         int    `json:"skipped"`
	Incomplete      bool   `json:"incomplete"`
	Reason          string `json:"reason,omitempty"`
	// Accounting splits Requests into shared preparation and check work, and classifies every
	// insertion point. Helpers older than this field leave it nil.
	Accounting *dastcheck.ActiveAccounting `json:"accounting,omitempty"`
	Proofs     []DASTActiveProof           `json:"proofs"`
}

// DASTActiveExchange is one bounded, redacted request and response pair inside a proof.
// Excerpt is at most MaxDASTActiveExcerptBytes of the response, redacted in the helper.
type DASTActiveExchange struct {
	Role             string `json:"role"`
	Payload          string `json:"payload"`
	Method           string `json:"method"`
	URL              string `json:"url"`
	Body             string `json:"body,omitempty"`
	Status           int    `json:"status"`
	ContentType      string `json:"content_type,omitempty"`
	Location         string `json:"location,omitempty"`
	BodySHA256       string `json:"body_sha256"`
	NormalizedSHA256 string `json:"normalized_sha256,omitempty"`
	BodyBytes        int    `json:"body_bytes"`
	Excerpt          string `json:"excerpt,omitempty"`
}

// DASTActiveProof is the closed evidence of one active finding: which check fired, on which
// parameter, and the exchanges that prove it. Hash covers every other field.
type DASTActiveProof struct {
	CheckID   string               `json:"check_id"`
	Version   int                  `json:"version"`
	Method    string               `json:"method"`
	Endpoint  string               `json:"endpoint"`
	Location  string               `json:"location"`
	Parameter string               `json:"parameter"`
	Marker    string               `json:"marker"`
	Signature string               `json:"signature"`
	Exchanges []DASTActiveExchange `json:"exchanges"`
	Hash      string               `json:"hash"`
}

// DASTActiveProofVerifier independently re-evaluates a sealed active proof. It never sends
// traffic: it re-derives the detection predicate from the sealed exchanges.
type DASTActiveProofVerifier interface {
	VerifyActiveProof(DASTActiveProof) error
}
