package dastengine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// runActive runs the approved active checks over the crawl's discovered parameters. A crawl that
// stopped at its page, request, or wall-clock budget still yields an approved, authorized surface,
// so the active phase probes it. A crawl that lost its session, was refused, or was cancelled
// does not, and the phase does not start.
func runActive(ctx context.Context, r *helperRunner, plan ports.DASTActivePlan, crawl dastcrawl.Result) (ports.DASTActiveOutcome, error) {
	if crawl.Incomplete && crawl.Reason != "page_or_request_limit" && crawl.Reason != "wall_clock" {
		// No point was discovered and nothing was sent, so the empty accounting is exact.
		return ports.DASTActiveOutcome{Proofs: []ports.DASTActiveProof{}, Incomplete: true, Reason: "crawl_incomplete", Accounting: &dastcheck.ActiveAccounting{}}, nil
	}
	discovery := dastactive.Discover(r.base, crawl.Surface.Requests, crawl.Observations, plan.SubmitPostForms, r.session.DeniesPath)
	return dastactive.Run(ctx, plan, discovery, r.activeSender(plan.MaxResponseBytes), dastactive.Options{Base: r.base, Redact: redactSecrets})
}

// activeSender is the helper's only path from an active probe to the network. Each request is
// checked against the crawl origin and the session deny list here, then authorized by the parent
// against engagement scope and the authorization window, then rate-limited.
func (r *helperRunner) activeSender(maxBytes int) dastactive.Sender {
	return func(ctx context.Context, request dastactive.Request) (dastactive.Response, error) {
		target, err := url.Parse(request.URL)
		if err != nil || !sameOrigin(r.base, request.URL) || r.session.DeniesPath(requestPath(request.URL)) || target.User != nil {
			return dastactive.Response{}, dastactive.ErrOutOfScope
		}
		var body io.Reader
		encoded := ""
		switch request.Method {
		case http.MethodGet:
		case http.MethodPost:
			encoded = request.Form.Encode()
			body = strings.NewReader(encoded)
		default:
			return dastactive.Response{}, dastactive.ErrOutOfScope
		}
		req, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
		if err != nil {
			return dastactive.Response{}, errors.New("build active DAST request")
		}
		if request.Method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.ContentLength = int64(len(encoded))
		}
		response, err := r.send(ctx, req, false)
		if err != nil {
			if errors.Is(err, errAuthorizationDenied) {
				return dastactive.Response{}, dastactive.ErrNotAuthorized
			}
			return dastactive.Response{}, err
		}
		defer func() { _ = response.Body.Close() }()
		read, err := io.ReadAll(io.LimitReader(response.Body, int64(maxBytes)))
		if err != nil {
			return dastactive.Response{}, errors.New("read active DAST response")
		}
		return dastactive.Response{Status: response.StatusCode, Header: response.Header.Clone(), Body: read}, nil
	}
}

// redactSecrets removes key=value secrets, the helper's own credential values in raw and encoded
// forms, and URL userinfo from text bound for evidence.
func redactSecrets(text string) string {
	var secrets []string
	for _, value := range os.Environ() {
		name, secret, ok := strings.Cut(value, "=")
		if ok && strings.HasPrefix(name, "SYNAPSE_DAST_SECRET_") && secret != "" {
			secrets = append(secrets, secret)
		}
	}
	return redact.String(redactExcerpt([]byte(text)), secrets)
}
