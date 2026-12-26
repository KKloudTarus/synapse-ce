package dastworkflow

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestStoredActiveActivity(t *testing.T) {
	accounted, _ := json.Marshal(ActiveScanResult{Requests: 6, InsertionPoints: 6,
		Accounting: &dastcheck.ActiveAccounting{PreparationRequests: 6, PointsNotApplicable: 6}, Proofs: []ports.DASTActiveProof{}})
	// A proof set sealed before accounting existed: same totals, no split.
	legacy := []byte(`{"requests":6,"insertion_points":6,"skipped":0,"incomplete":false,"proofs":[],"findings":[],"rejected":0}`)
	// The active object of a sealed session record has the helper outcome's shape.
	session, _ := json.Marshal(ports.DASTActiveOutcome{Requests: 3, InsertionPoints: 2,
		Accounting: &dastcheck.ActiveAccounting{PreparationRequests: 1, CheckRequests: 2, PointsChecked: 1, PointsNotReached: 1}})

	cases := []struct {
		name     string
		payload  []byte
		status   dastcheck.ActivityStatus
		reason   string
		requests int
	}{
		{"accounted proof set", accounted, dastcheck.ActivityRecorded, "", 6},
		{"legacy proof set stays unknown", legacy, dastcheck.ActivityUnknown, dastcheck.ActivityReasonNotRecorded, 6},
		{"session active outcome", session, dastcheck.ActivityRecorded, "", 3},
		{"accounting that does not add up", []byte(`{"requests":7,"insertion_points":6,"accounting":{"preparation_requests":6,"check_requests":0,"points_checked":0,"points_not_applicable":6,"points_already_confirmed":0,"points_not_reached":0}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 7},
		// With zero totals an empty or partial accounting would reconcile as six zeros, so field
		// presence alone decides these cases.
		{"null accounting with zero totals", []byte(`{"requests":0,"insertion_points":0,"accounting":null}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonNotRecorded, 0},
		{"empty accounting with zero totals", []byte(`{"requests":0,"insertion_points":0,"accounting":{}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 0},
		{"null accounting field with zero totals", []byte(`{"requests":0,"insertion_points":0,"accounting":{"preparation_requests":null}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 0},
		{"one accounting field missing", []byte(`{"requests":0,"insertion_points":0,"accounting":{"preparation_requests":0,"check_requests":0,"points_checked":0,"points_not_applicable":0,"points_already_confirmed":0}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 0},
		{"one accounting field null among measured ones", []byte(`{"requests":6,"insertion_points":6,"accounting":{"preparation_requests":6,"check_requests":0,"points_checked":0,"points_not_applicable":6,"points_already_confirmed":0,"points_not_reached":null}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 6},
		// A malformed accounting value is unknown, never an unreadable record that loses the totals.
		{"accounting is an array", []byte(`{"requests":6,"insertion_points":6,"accounting":[6,0,0,6,0,0]}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 6},
		{"accounting is a scalar", []byte(`{"requests":6,"insertion_points":6,"accounting":6}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 6},
		{"accounting field is a float", []byte(`{"requests":6,"insertion_points":6,"accounting":{"preparation_requests":6.0,"check_requests":0,"points_checked":0,"points_not_applicable":6,"points_already_confirmed":0,"points_not_reached":0}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 6},
		{"accounting field overflows int", []byte(`{"requests":6,"insertion_points":6,"accounting":{"preparation_requests":6,"check_requests":0,"points_checked":0,"points_not_applicable":6,"points_already_confirmed":0,"points_not_reached":99999999999999999999}}`), dastcheck.ActivityUnknown, dastcheck.ActivityReasonInconsistent, 6},
		{"six explicit zeros with zero totals", []byte(`{"requests":0,"insertion_points":0,"accounting":{"preparation_requests":0,"check_requests":0,"points_checked":0,"points_not_applicable":0,"points_already_confirmed":0,"points_not_reached":0}}`), dastcheck.ActivityRecorded, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := StoredActiveActivity(tc.payload)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.status || got.Reason != tc.reason || got.Requests != tc.requests {
				t.Fatalf("got %+v, want status=%q reason=%q requests=%d", got, tc.status, tc.reason, tc.requests)
			}
			if (got.Accounting != nil) != (tc.status == dastcheck.ActivityRecorded) {
				t.Fatalf("accounting=%+v; want it only on a recorded activity", got.Accounting)
			}
		})
	}

	for name, payload := range map[string][]byte{
		"not json":       []byte(`{`),
		"no totals":      []byte(`{"accounting":{}}`),
		"no point total": []byte(`{"requests":1}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := StoredActiveActivity(payload); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err=%v, want validation", err)
			}
		})
	}
}

// TestActiveScanRecordsActivity runs the workflow over helper outcomes with and without
// accounting and reads the sealed proof set back.
func TestActiveScanRecordsActivity(t *testing.T) {
	accounting := dastcheck.ActiveAccounting{PreparationRequests: 7, CheckRequests: 5, PointsChecked: 1, PointsNotApplicable: 6}
	cases := []struct {
		name       string
		outcome    ports.DASTActiveOutcome
		status     dastcheck.ActivityStatus
		reason     string
		requests   int
		accounting *dastcheck.ActiveAccounting
	}{
		{"helper accounting is carried and sealed", ports.DASTActiveOutcome{Requests: 12, InsertionPoints: 7, Accounting: &accounting, Proofs: []ports.DASTActiveProof{}},
			dastcheck.ActivityRecorded, "", 12, &accounting},
		{"a helper without accounting stays unknown", ports.DASTActiveOutcome{Requests: 3, Proofs: []ports.DASTActiveProof{xssProof("https://scan.example.test:443/search")}},
			dastcheck.ActivityUnknown, dastcheck.ActivityReasonNotRecorded, 3, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newActiveHarness(t, true)
			h.session.outcome = tc.outcome
			config := activeScanConfig()
			actionID := h.approve(t, config)
			result, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config)
			if err != nil {
				t.Fatal(err)
			}
			if result.Active == nil {
				t.Fatal("no active result")
			}
			if (result.Active.Accounting == nil) != (tc.accounting == nil) || (tc.accounting != nil && *result.Active.Accounting != *tc.accounting) {
				t.Fatalf("accounting=%+v, want %+v", result.Active.Accounting, tc.accounting)
			}
			check := func(where string, a dastcheck.ActiveActivity) {
				t.Helper()
				if a.Status != tc.status || a.Reason != tc.reason || a.Requests != tc.requests || (a.Accounting == nil) != (tc.accounting == nil) {
					t.Fatalf("%s activity=%+v", where, a)
				}
			}
			check("result", result.Active.Activity)
			items, err := h.ev.List(context.Background(), "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			sealed := 0
			for _, item := range items {
				if item.Kind != evidenceKindActiveSet {
					continue
				}
				sealed++
				stored, err := StoredActiveActivity(item.Content)
				if err != nil {
					t.Fatal(err)
				}
				check("sealed", stored)
			}
			if sealed != 1 {
				t.Fatalf("sealed active proof sets=%d", sealed)
			}
		})
	}
}
