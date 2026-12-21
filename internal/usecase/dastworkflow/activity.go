package dastworkflow

import (
	"encoding/json"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// activeActivityRecord is the part of a stored active phase that carries its activity totals. Both
// the sealed active proof set and the active object of a sealed session record have this shape.
type activeActivityRecord struct {
	Requests        *int            `json:"requests"`
	InsertionPoints *int            `json:"insertion_points"`
	Accounting      json.RawMessage `json:"accounting"`
}

// storedActiveAccounting decodes a stored accounting with each field's presence kept. A missing or
// null field decodes to nil, so it stays distinct from a recorded zero.
type storedActiveAccounting struct {
	PreparationRequests    *int `json:"preparation_requests"`
	CheckRequests          *int `json:"check_requests"`
	PointsChecked          *int `json:"points_checked"`
	PointsNotApplicable    *int `json:"points_not_applicable"`
	PointsAlreadyConfirmed *int `json:"points_already_confirmed"`
	PointsNotReached       *int `json:"points_not_reached"`
}

// complete returns the accounting when all six fields are present, and false when any is missing
// or null.
func (a storedActiveAccounting) complete() (dastcheck.ActiveAccounting, bool) {
	fields := []*int{a.PreparationRequests, a.CheckRequests, a.PointsChecked,
		a.PointsNotApplicable, a.PointsAlreadyConfirmed, a.PointsNotReached}
	for _, field := range fields {
		if field == nil {
			return dastcheck.ActiveAccounting{}, false
		}
	}
	return dastcheck.ActiveAccounting{
		PreparationRequests:    *a.PreparationRequests,
		CheckRequests:          *a.CheckRequests,
		PointsChecked:          *a.PointsChecked,
		PointsNotApplicable:    *a.PointsNotApplicable,
		PointsAlreadyConfirmed: *a.PointsAlreadyConfirmed,
		PointsNotReached:       *a.PointsNotReached,
	}, true
}

// StoredActiveActivity projects a stored active phase record into observed activity and check
// work. It reads only the stored record: a record written before accounting existed keeps its
// request count and stays unknown, and no request is credited to a check it cannot be tied to.
// An accounting value that is not an object of six integer fields is unknown as inconsistent: a
// missing count is never read as a measured zero, and a malformed one never hides the totals.
func StoredActiveActivity(payload []byte) (dastcheck.ActiveActivity, error) {
	var stored activeActivityRecord
	if err := json.Unmarshal(payload, &stored); err != nil {
		return dastcheck.ActiveActivity{}, fmt.Errorf("%w: stored active DAST phase is not readable", shared.ErrValidation)
	}
	if stored.Requests == nil || stored.InsertionPoints == nil {
		return dastcheck.ActiveActivity{}, fmt.Errorf("%w: stored active DAST phase has no activity totals", shared.ErrValidation)
	}
	if len(stored.Accounting) == 0 || string(stored.Accounting) == "null" {
		return dastcheck.ClassifyActiveActivity(*stored.Requests, *stored.InsertionPoints, nil), nil
	}
	var fields storedActiveAccounting
	accounting, ok := dastcheck.ActiveAccounting{}, false
	if json.Unmarshal(stored.Accounting, &fields) == nil {
		accounting, ok = fields.complete()
	}
	if !ok {
		return dastcheck.ActiveActivity{
			Status:          dastcheck.ActivityUnknown,
			Reason:          dastcheck.ActivityReasonInconsistent,
			Requests:        *stored.Requests,
			InsertionPoints: *stored.InsertionPoints,
		}, nil
	}
	return dastcheck.ClassifyActiveActivity(*stored.Requests, *stored.InsertionPoints, &accounting), nil
}
