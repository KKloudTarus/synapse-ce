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
	Requests        *int                        `json:"requests"`
	InsertionPoints *int                        `json:"insertion_points"`
	Accounting      *dastcheck.ActiveAccounting `json:"accounting"`
}

// StoredActiveActivity projects a stored active phase record into observed activity and check
// work. It reads only the stored record: a record written before accounting existed keeps its
// request count and stays unknown, and no request is credited to a check it cannot be tied to.
func StoredActiveActivity(payload []byte) (dastcheck.ActiveActivity, error) {
	var stored activeActivityRecord
	if err := json.Unmarshal(payload, &stored); err != nil {
		return dastcheck.ActiveActivity{}, fmt.Errorf("%w: stored active DAST phase is not readable", shared.ErrValidation)
	}
	if stored.Requests == nil || stored.InsertionPoints == nil {
		return dastcheck.ActiveActivity{}, fmt.Errorf("%w: stored active DAST phase has no activity totals", shared.ErrValidation)
	}
	return dastcheck.ClassifyActiveActivity(*stored.Requests, *stored.InsertionPoints, stored.Accounting), nil
}
