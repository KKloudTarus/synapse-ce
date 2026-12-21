package dastcheck

import (
	"math"
	"testing"
)

func TestClassifyActiveActivity(t *testing.T) {
	valid := ActiveAccounting{PreparationRequests: 7, CheckRequests: 5, PointsChecked: 1, PointsNotApplicable: 6}
	cases := []struct {
		name            string
		requests        int
		insertionPoints int
		accounting      *ActiveAccounting
		status          ActivityStatus
		reason          string
	}{
		{"legacy record without accounting", 12, 7, nil, ActivityUnknown, ActivityReasonNotRecorded},
		{"reconciled accounting", 12, 7, &valid, ActivityRecorded, ""},
		{"nothing sent and nothing discovered", 0, 0, &ActiveAccounting{}, ActivityRecorded, ""},
		{"preparation only", 6, 6, &ActiveAccounting{PreparationRequests: 6, PointsNotApplicable: 6}, ActivityRecorded, ""},
		{"requests do not add up", 13, 7, &valid, ActivityUnknown, ActivityReasonInconsistent},
		{"points do not add up", 12, 8, &valid, ActivityUnknown, ActivityReasonInconsistent},
		{"negative count", 12, 7, &ActiveAccounting{PreparationRequests: 13, CheckRequests: -1, PointsChecked: 1, PointsNotApplicable: 6}, ActivityUnknown, ActivityReasonInconsistent},
		{"negative total", -1, 0, &ActiveAccounting{PreparationRequests: -1}, ActivityUnknown, ActivityReasonInconsistent},
		{"check credit without a check request", 6, 6, &ActiveAccounting{PreparationRequests: 6, PointsChecked: 1, PointsNotApplicable: 5}, ActivityUnknown, ActivityReasonInconsistent},
		{"check requests without a checked point", 9, 6, &ActiveAccounting{PreparationRequests: 6, CheckRequests: 3, PointsNotApplicable: 6}, ActivityUnknown, ActivityReasonInconsistent},
		{"fewer check requests than checked points", 3, 2, &ActiveAccounting{PreparationRequests: 2, CheckRequests: 1, PointsChecked: 2}, ActivityUnknown, ActivityReasonInconsistent},
		{"one check request per checked point", 4, 2, &ActiveAccounting{PreparationRequests: 2, CheckRequests: 2, PointsChecked: 2}, ActivityRecorded, ""},
		{"point counters that wrap to the total", 0, 1, &ActiveAccounting{PointsNotApplicable: math.MaxInt, PointsAlreadyConfirmed: math.MaxInt, PointsNotReached: 3}, ActivityUnknown, ActivityReasonInconsistent},
		{"checked points that wrap to the total", math.MaxInt, 1, &ActiveAccounting{PreparationRequests: 0, CheckRequests: math.MaxInt, PointsChecked: math.MaxInt, PointsNotApplicable: math.MaxInt, PointsNotReached: 3}, ActivityUnknown, ActivityReasonInconsistent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyActiveActivity(tc.requests, tc.insertionPoints, tc.accounting)
			if got.Status != tc.status || got.Reason != tc.reason {
				t.Fatalf("status=%q reason=%q, want %q %q", got.Status, got.Reason, tc.status, tc.reason)
			}
			// The recorded totals are kept whatever the status.
			if got.Requests != tc.requests || got.InsertionPoints != tc.insertionPoints {
				t.Fatalf("totals=%d/%d, want %d/%d", got.Requests, got.InsertionPoints, tc.requests, tc.insertionPoints)
			}
			// Only a reconciled record carries an accounting, so an unknown one earns no check credit.
			if (got.Accounting != nil) != (tc.status == ActivityRecorded) {
				t.Fatalf("accounting=%+v for status %q", got.Accounting, got.Status)
			}
		})
	}
}

func TestClassifyActiveActivityCopiesAccounting(t *testing.T) {
	in := ActiveAccounting{PreparationRequests: 1, PointsNotApplicable: 1}
	got := ClassifyActiveActivity(1, 1, &in)
	in.PreparationRequests = 99
	if got.Accounting.PreparationRequests != 1 {
		t.Fatalf("projection aliases its input: %+v", got.Accounting)
	}
}
