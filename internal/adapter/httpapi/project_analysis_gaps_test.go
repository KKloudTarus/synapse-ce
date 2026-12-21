package httpapi

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

func TestProjectAnalysisResponseCarriesRatingGapsAndIncompleteGate(t *testing.T) {
	gaps := []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed, Reason: "analysis_failed"}}}}
	analysis, err := projectanalysis.Build(projectanalysis.Input{
		ID: "a1", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo", CreatedAt: time.Unix(100, 0).UTC(), LinesOfCode: 100,
		RatingGaps: gaps,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(projectAnalysisDTO(analysis))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Gate struct {
			Passed     bool `json:"passed"`
			Incomplete bool `json:"incomplete"`
		} `json:"gate"`
		Rating struct {
			Gaps []rating.Gap `json:"gaps"`
		} `json:"rating"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Gate.Passed || !got.Gate.Incomplete {
		t.Fatalf("gate = %+v, want not passed and incomplete (the default gate reads the reliability grade)", got.Gate)
	}
	if len(got.Rating.Gaps) != 1 || got.Rating.Gaps[0].Dimension != rating.Reliability || got.Rating.Gaps[0].Missing[0].Status != rating.CheckFailed {
		t.Fatalf("rating gaps = %+v", got.Rating.Gaps)
	}

	complete, err := projectanalysis.Build(projectanalysis.Input{ID: "a2", TenantID: "tenant", ProjectID: "project", ProjectKey: "demo", CreatedAt: time.Unix(100, 0).UTC(), LinesOfCode: 100})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(projectAnalysisDTO(complete))
	if err != nil {
		t.Fatal(err)
	}
	var plain struct {
		Gate   map[string]any `json:"gate"`
		Rating map[string]any `json:"rating"`
	}
	if err := json.Unmarshal(raw, &plain); err != nil {
		t.Fatal(err)
	}
	if _, ok := plain.Gate["incomplete"]; ok {
		t.Fatalf("a complete gate must omit incomplete: %s", raw)
	}
	if _, ok := plain.Rating["gaps"]; ok {
		t.Fatalf("a fully supported rating must omit gaps: %s", raw)
	}
}
