package dastactive

import (
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive/dastactivetest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func queryPoint(base *url.URL, path, param, value string) Point {
	return Point{Method: "GET", Endpoint: base.String() + path, Location: LocationQuery, Param: param, Values: url.Values{param: {value}}, injectable: true}
}

// TestRunAccountsPreparationSeparatelyFromChecks pins the read-only accounting: a point no
// selected check applies to still costs its shared baseline, and that request is recorded as
// preparation, never as check work.
func TestRunAccountsPreparationSeparatelyFromChecks(t *testing.T) {
	server := httptest.NewServer(&dastactivetest.Fixture{})
	t.Cleanup(server.Close)
	base, _ := url.Parse(server.URL)

	// Six paired observations: an open-redirect-only plan over six parameters that do not look
	// like redirect targets, plus one applicable control.
	sixInapplicable := make([]Point, 0, 7)
	for i := 1; i <= 6; i++ {
		sixInapplicable = append(sixInapplicable, queryPoint(base, fmt.Sprintf("/plain/%d", i), "q", "term"))
	}
	withControl := append(append([]Point(nil), sixInapplicable...), queryPoint(base, "/plain/7", "next", "/home"))

	cases := []struct {
		name   string
		plan   ports.DASTActivePlan
		points []Point
		want   func(t *testing.T, outcome ports.DASTActiveOutcome)
	}{
		{
			name:   "six inapplicable points are preparation only",
			plan:   ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveOpenRedirect}},
			points: sixInapplicable,
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				want := dastcheck.ActiveAccounting{PreparationRequests: 6, PointsNotApplicable: 6}
				if o.Requests != 6 || *o.Accounting != want {
					t.Fatalf("requests=%d accounting=%+v, want 6 and %+v", o.Requests, *o.Accounting, want)
				}
			},
		},
		{
			name:   "an applicable control earns check credit and the six do not",
			plan:   ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveOpenRedirect}},
			points: withControl,
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				a := *o.Accounting
				if a.PreparationRequests != 7 || a.CheckRequests != o.Requests-7 || a.CheckRequests == 0 ||
					a.PointsChecked != 1 || a.PointsNotApplicable != 6 || a.PointsAlreadyConfirmed != 0 || a.PointsNotReached != 0 {
					t.Fatalf("requests=%d accounting=%+v", o.Requests, a)
				}
			},
		},
		{
			name: "a confirmed endpoint skips its second parameter",
			plan: ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}},
			points: []Point{
				queryPoint(base, "/xss/two", "a", "x"),
				{Method: "GET", Endpoint: base.String() + "/xss/two", Location: LocationQuery, Param: "b", Values: url.Values{"a": {"x"}, "b": {"y"}}, injectable: true},
			},
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				a := *o.Accounting
				if len(o.Proofs) != 1 || a.PointsChecked != 1 || a.PointsAlreadyConfirmed != 1 || a.PreparationRequests < 1 {
					t.Fatalf("proofs=%d accounting=%+v", len(o.Proofs), a)
				}
			},
		},
		{
			name: "a budget stop leaves pending points not reached",
			plan: ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}, MaxRequests: 1},
			points: []Point{
				queryPoint(base, "/xss/vuln", "q", "x"),
				queryPoint(base, "/xss/safe", "q", "x"),
			},
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				want := dastcheck.ActiveAccounting{PreparationRequests: 1, PointsNotReached: 2}
				if !o.Incomplete || o.Reason != ReasonRequestBudget || o.Requests != 1 || *o.Accounting != want {
					t.Fatalf("incomplete=%v reason=%q requests=%d accounting=%+v, want %+v", o.Incomplete, o.Reason, o.Requests, *o.Accounting, want)
				}
			},
		},
		{
			// The repeated baseline of sqli-boolean is the check's own exchange, not preparation.
			name:   "the sqli-boolean repeated baseline is check work",
			plan:   ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveSQLiBoolean}},
			points: []Point{queryPoint(base, "/sqli/bool/vuln", "name", "apple")},
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				want := dastcheck.ActiveAccounting{PreparationRequests: 1, CheckRequests: 5, PointsChecked: 1}
				if len(o.Proofs) != 1 || o.Requests != 6 || *o.Accounting != want {
					t.Fatalf("proofs=%d requests=%d accounting=%+v, want 1, 6 and %+v", len(o.Proofs), o.Requests, *o.Accounting, want)
				}
			},
		},
		{
			name:   "a stop before inapplicable points keeps them not applicable",
			plan:   ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveOpenRedirect}, MaxRequests: 1},
			points: append([]Point{queryPoint(base, "/plain/7", "next", "/home")}, sixInapplicable[:3]...),
			want: func(t *testing.T, o ports.DASTActiveOutcome) {
				want := dastcheck.ActiveAccounting{PreparationRequests: 1, PointsNotReached: 1, PointsNotApplicable: 3}
				if !o.Incomplete || o.Reason != ReasonRequestBudget || o.Requests != 1 || *o.Accounting != want {
					t.Fatalf("incomplete=%v reason=%q requests=%d accounting=%+v, want %+v", o.Incomplete, o.Reason, o.Requests, *o.Accounting, want)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outcome, err := Run(context.Background(), tc.plan, Discovery{Points: tc.points}, clientSender(server, base, nil), fixedOptions(base))
			if err != nil {
				t.Fatal(err)
			}
			if outcome.Accounting == nil {
				t.Fatal("outcome carries no accounting")
			}
			tc.want(t, outcome)
			// Whatever the shape, the helper's accounting reconciles with its own totals.
			if got := dastcheck.ClassifyActiveActivity(outcome.Requests, outcome.InsertionPoints, outcome.Accounting); got.Status != dastcheck.ActivityRecorded {
				t.Fatalf("accounting does not reconcile: %+v", got)
			}
		})
	}
}
