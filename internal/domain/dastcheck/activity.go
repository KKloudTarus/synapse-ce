package dastcheck

import "math"

// ActiveAccounting splits the activity an active DAST phase recorded. The total request count
// stays on the outcome; this record says which of those requests were shared preparation and
// which were check-specific exchanges, and what happened to every discovered insertion point.
//
// Every request is either preparation or check work, and every insertion point is in exactly one
// point class, so the record reconciles with the outcome's totals.
type ActiveAccounting struct {
	// PreparationRequests are unmodified baseline requests. One baseline serves every parameter
	// of a request shape, and it is sent before the helper knows whether any check applies.
	PreparationRequests int `json:"preparation_requests"`
	// CheckRequests are requests a check sent for its own exchange.
	CheckRequests int `json:"check_requests"`
	// PointsChecked received at least one check-specific exchange.
	PointsChecked int `json:"points_checked"`
	// PointsNotApplicable had no selected check that applies to the parameter.
	PointsNotApplicable int `json:"points_not_applicable"`
	// PointsAlreadyConfirmed had applicable checks, all already confirmed on the same endpoint.
	PointsAlreadyConfirmed int `json:"points_already_confirmed"`
	// PointsNotReached had a pending applicable check that sent nothing: the phase stopped, a
	// budget ran out, or the baseline failed.
	PointsNotReached int `json:"points_not_reached"`
}

// ActivityStatus says whether a stored active phase can be split into preparation and checks.
type ActivityStatus string

const (
	// ActivityRecorded means the stored record carries an accounting that reconciles with its totals.
	ActivityRecorded ActivityStatus = "recorded"
	// ActivityUnknown means the record cannot say which requests were check work.
	ActivityUnknown ActivityStatus = "unknown"
)

// Reasons an active phase's activity is unknown. They come from a closed set.
const (
	ActivityReasonNotRecorded  = "not_recorded"
	ActivityReasonInconsistent = "inconsistent"
)

// ActiveActivity is the read-only projection of a stored active phase. Requests and
// InsertionPoints are always the recorded totals. Accounting is present only when the status
// is recorded, so an older record never earns check credit for requests it cannot attribute.
type ActiveActivity struct {
	Status          ActivityStatus    `json:"status"`
	Reason          string            `json:"reason,omitempty"`
	Requests        int               `json:"requests"`
	InsertionPoints int               `json:"insertion_points"`
	Accounting      *ActiveAccounting `json:"accounting,omitempty"`
}

// ClassifyActiveActivity projects a stored active phase. It never infers an accounting: a
// record without one, or with one that does not reconcile with its totals, is unknown.
func ClassifyActiveActivity(requests, insertionPoints int, accounting *ActiveAccounting) ActiveActivity {
	out := ActiveActivity{Status: ActivityUnknown, Requests: requests, InsertionPoints: insertionPoints}
	if accounting == nil {
		out.Reason = ActivityReasonNotRecorded
		return out
	}
	if !accounting.reconciles(requests, insertionPoints) {
		out.Reason = ActivityReasonInconsistent
		return out
	}
	kept := *accounting
	out.Status, out.Accounting = ActivityRecorded, &kept
	return out
}

func (a ActiveAccounting) reconciles(requests, insertionPoints int) bool {
	counts := []int{requests, insertionPoints, a.PreparationRequests, a.CheckRequests,
		a.PointsChecked, a.PointsNotApplicable, a.PointsAlreadyConfirmed, a.PointsNotReached}
	for _, n := range counts {
		if n < 0 {
			return false
		}
	}
	if sum, ok := sumNonNegative(a.PreparationRequests, a.CheckRequests); !ok || sum != requests {
		return false
	}
	if sum, ok := sumNonNegative(a.PointsChecked, a.PointsNotApplicable, a.PointsAlreadyConfirmed, a.PointsNotReached); !ok || sum != insertionPoints {
		return false
	}
	// A checked point received at least one check exchange, and every check request belongs to a
	// checked point. Check requests therefore cover the checked points, and both are zero together.
	if a.CheckRequests < a.PointsChecked {
		return false
	}
	return (a.PointsChecked == 0) == (a.CheckRequests == 0)
}

// sumNonNegative adds non-negative counts and reports false when the sum would overflow, so wrapped
// counters can never add up to a stated total.
func sumNonNegative(counts ...int) (int, bool) {
	total := 0
	for _, n := range counts {
		if n > math.MaxInt-total {
			return 0, false
		}
		total += n
	}
	return total, true
}
