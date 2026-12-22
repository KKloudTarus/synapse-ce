package dastactive

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeCertificateFailure struct{ reason string }

func (e fakeCertificateFailure) Error() string {
	return "DAST certificate rejected: " + e.reason
}

func (e fakeCertificateFailure) CertificateFailureReason() string { return e.reason }

func certificateTestOptions(t *testing.T) Options {
	t.Helper()
	base, err := url.Parse("https://app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	return Options{
		Base:   base,
		Redact: func(s string) string { return s },
		Nonce:  "0badc0de",
		Numbers: func() (int, int) {
			return 437, 611
		},
	}
}

func certificateTestDiscovery(n int) Discovery {
	var points []Point
	for i := 0; i < n; i++ {
		points = append(points, Point{
			Method:   "GET",
			Endpoint: fmt.Sprintf("https://app.example.test/search%d", i),
			Location: LocationQuery,
			Param:    "q",
			Values:   url.Values{"q": {"hello"}},
		})
	}
	return Discovery{Points: points}
}

// A rejected certificate stops the active phase on the first failed request and keeps its closed
// category, whether the surface has one insertion point or several.
func TestCertificateRejectionStopsAndKeepsItsCategory(t *testing.T) {
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	for _, reason := range []string{
		ReasonCertificateExpired,
		ReasonCertificateNotYetValid,
		ReasonCertificateMismatched,
		ReasonCertificateUntrusted,
	} {
		for _, points := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/%d-points", reason, points), func(t *testing.T) {
				sent := 0
				send := func(context.Context, Request) (Response, error) {
					sent++
					return Response{}, fmt.Errorf("send: %w", fakeCertificateFailure{reason: reason})
				}
				outcome, err := Run(context.Background(), plan, certificateTestDiscovery(points), send, certificateTestOptions(t))
				if err != nil {
					t.Fatal(err)
				}
				if !outcome.Incomplete || outcome.Reason != reason {
					t.Fatalf("outcome incomplete=%v reason=%q, want incomplete/%q", outcome.Incomplete, outcome.Reason, reason)
				}
				if sent != 1 || outcome.Requests != 1 {
					t.Fatalf("sent=%d requests=%d, want the phase to stop after the first rejected request", sent, outcome.Requests)
				}
			})
		}
	}
}

// When the phase context is cancelled while a request is in flight, a certificate rejection from
// the sender still records the cancellation reason, not a certificate code.
func TestCancelledPhaseKeepsContextReasonOverCertificateRejection(t *testing.T) {
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	send := func(context.Context, Request) (Response, error) {
		cancel()
		return Response{}, fmt.Errorf("send: %w", fakeCertificateFailure{reason: ReasonCertificateExpired})
	}
	outcome, err := Run(ctx, plan, certificateTestDiscovery(1), send, certificateTestOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Incomplete || outcome.Reason != ReasonCancelled {
		t.Fatalf("outcome incomplete=%v reason=%q, want incomplete/%q", outcome.Incomplete, outcome.Reason, ReasonCancelled)
	}
}

// A certificate failure carrying text outside the closed set is never stored; it falls back to the
// generic request failure after the consecutive failure limit.
func TestNonClosedCertificateReasonDoesNotLeak(t *testing.T) {
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	raw := "x509: certificate signed by unknown authority for secret.internal"
	send := func(context.Context, Request) (Response, error) {
		return Response{}, fakeCertificateFailure{reason: raw}
	}
	outcome, err := Run(context.Background(), plan, certificateTestDiscovery(maxConsecutiveFailures), send, certificateTestOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Incomplete || outcome.Reason != ReasonRequestFailed {
		t.Fatalf("outcome incomplete=%v reason=%q, want incomplete/%q", outcome.Incomplete, outcome.Reason, ReasonRequestFailed)
	}
	if outcome.Requests != maxConsecutiveFailures {
		t.Fatalf("requests=%d, want %d", outcome.Requests, maxConsecutiveFailures)
	}
}

// A transport failure without a certificate category still stops after the consecutive failure
// limit as request_failed.
func TestTransportFailureStopsAsRequestFailed(t *testing.T) {
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	send := func(context.Context, Request) (Response, error) {
		return Response{}, errors.New("dial tcp: connection refused")
	}
	outcome, err := Run(context.Background(), plan, certificateTestDiscovery(maxConsecutiveFailures), send, certificateTestOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Incomplete || outcome.Reason != ReasonRequestFailed {
		t.Fatalf("outcome incomplete=%v reason=%q, want incomplete/%q", outcome.Incomplete, outcome.Reason, ReasonRequestFailed)
	}
	if outcome.Requests != maxConsecutiveFailures {
		t.Fatalf("requests=%d, want %d", outcome.Requests, maxConsecutiveFailures)
	}
}

// Control: a healthy target completes the active phase with no reason.
func TestHealthyActivePhaseCompletesWithoutReason(t *testing.T) {
	plan := ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}}
	send := func(context.Context, Request) (Response, error) {
		return Response{Status: 200, Body: []byte("<html><body>safe</body></html>")}, nil
	}
	outcome, err := Run(context.Background(), plan, certificateTestDiscovery(1), send, certificateTestOptions(t))
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Incomplete || outcome.Reason != "" {
		t.Fatalf("outcome incomplete=%v reason=%q, want complete with no reason", outcome.Incomplete, outcome.Reason)
	}
}
