package sca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func sealedLicenseReplay(t *testing.T) (importedLicenseFixture, func() (bool, error)) {
	t.Helper()
	f := newImportedLicenseFixture(t)
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: "catalog.cdx.json"}
	digest := strings.Repeat("a", 64)
	started := f.svc.clock.Now()
	result := &ScanResult{ScanMode: ScanModeLicenses, ExecutionMode: ScanModeLicenses}
	result.setEnginePlan(f.svc.engineOutcomePlan(ScanOptions{Mode: ScanModeLicenses}, true, false))
	result.completeEngine("inventory")
	result.completeEngine("dependency_resolution")
	result.completeEngine("licenses")
	id, err := f.svc.persistAssessmentScanRun(f.ctx, f.eng.ID, "license-job", started, request, result, digest)
	if err != nil {
		t.Fatal(err)
	}
	return f, func() (bool, error) {
		return f.svc.resumeSealedAssessmentScanRun(f.ctx, importedLicenseRecovery, f.eng.ID, id, started, request, result, digest)
	}
}

func TestSealedLicenseReplayChecksEngineFacts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lane   string
		change func(*scanrun.Lane)
		accept bool
	}{
		{"failed license engine", "license", func(l *scanrun.Lane) {
			l.EngineOutcomes[0].Execution = scanrun.EngineFailed
			l.EngineOutcomes[0].Coverage = scanrun.CoverageUnknown
			l.EngineOutcomes[0].Reason = scanrun.ReasonEngineError
		}, false},
		{"missing license facts", "license", func(l *scanrun.Lane) { l.EngineOutcomes = nil }, false},
		{"different inventory counts", "sca", func(l *scanrun.Lane) {
			l.EngineOutcomes[0].Counts = map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: 1}
		}, false},
		{"equivalent inventory order", "sca", func(l *scanrun.Lane) { slices.Reverse(l.EngineOutcomes) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, replay := sealedLicenseReplay(t)
			f.runs.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					if run.Lanes[i].LaneKey == tc.lane {
						tc.change(&run.Lanes[i])
						rehash(t, run)
						return
					}
				}
				t.Fatalf("missing %s lane", tc.lane)
			}
			resumed, err := replay()
			if tc.accept {
				if !resumed || err != nil {
					t.Fatalf("equivalent replay = %v, %v", resumed, err)
				}
			} else if resumed || !errors.Is(err, errSealedRunResumeRefused) || !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "engine outcomes") {
				t.Fatalf("replay = %v, %v, want an engine outcome refusal", resumed, err)
			}
		})
	}
}

func TestSealedLicenseReplayChecksFindingAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, lane string
		kinds      []string
	}{
		{"changed license authority", "license", []string{"vulnerability"}},
		{"extra inventory authority", "sca", []string{"vulnerability", "license"}},
		{"missing license authority", "license", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, replay := sealedLicenseReplay(t)
			f.runs.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					if run.Lanes[i].LaneKey == tc.lane {
						run.Lanes[i].AuthoritativeFindingKinds = tc.kinds
						rehash(t, run)
						return
					}
				}
				t.Fatalf("missing %s lane", tc.lane)
			}
			resumed, err := replay()
			if resumed || !errors.Is(err, errSealedRunResumeRefused) || !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "authoritative finding kinds") {
				t.Fatalf("replay = %v, %v, want a finding authority refusal", resumed, err)
			}
		})
	}
}

type unreadableLicenseRun struct {
	*tamperingRuns
	err error
}

func (s unreadableLicenseRun) GetScanRun(context.Context, shared.ID, string) (scanrun.ScanRun, error) {
	return scanrun.ScanRun{}, s.err
}

func TestSealedLicenseReplayClassifiesRunReadErrors(t *testing.T) {
	f, replay := sealedLicenseReplay(t)
	var outcomes []scanrun.EngineOutcome
	for _, tc := range []struct {
		name    string
		err     error
		refused bool
	}{
		{"invalid lane", shared.ErrValidation, true},
		{"malformed lane JSON", json.Unmarshal([]byte("["), &outcomes), true},
		{"wrong lane JSON type", json.Unmarshal([]byte("[false]"), &outcomes), true},
		{"forbidden", shared.ErrForbidden, false},
		{"conflict", shared.ErrConflict, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, fmt.Errorf("read native run: %w", tc.err)}, f.tx)
			resumed, err := replay()
			if resumed || !errors.Is(err, tc.err) || errors.Is(err, ports.ErrRetryable) || errors.Is(err, errSealedRunResumeRefused) != tc.refused {
				t.Fatalf("resume = %v, err=%v, want permanent failure preserving its cause", resumed, err)
			}
		})
	}
	f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, shared.ErrNotFound}, f.tx)
	if resumed, err := replay(); resumed || err != nil {
		t.Fatalf("absent run = %v, %v, want first delivery", resumed, err)
	}
}

type unreadableLicenseEvidence struct {
	*tamperingRuns
	err error
}

func (s unreadableLicenseEvidence) GetScanRunEvidence(context.Context, shared.ID, string) (ports.ScanRunEvidence, error) {
	return ports.ScanRunEvidence{}, s.err
}

func TestSealedLicenseReplayClassifiesEvidenceReadErrors(t *testing.T) {
	f, replay := sealedLicenseReplay(t)
	invalid := (ports.ScanRunEvidence{TenantID: f.eng.TenantID, RunID: "license-job", Payload: []byte("{}")}).Validate()
	f.svc.SetScanRunProvenance(unreadableLicenseEvidence{f.runs, invalid}, f.tx)
	if resumed, err := replay(); resumed || !errors.Is(err, invalid) || !errors.Is(err, errSealedRunResumeRefused) || !errors.Is(err, shared.ErrConflict) || !strings.Contains(truncateErr(err), "start a new license scan") {
		t.Fatalf("bad evidence replay = %v, %v, want integrity refusal with recovery action and cause", resumed, err)
	}
	unavailable := errors.New("storage unavailable")
	f.svc.SetScanRunProvenance(unreadableLicenseEvidence{f.runs, unavailable}, f.tx)
	if resumed, err := replay(); resumed || !errors.Is(err, unavailable) || !errors.Is(err, ports.ErrRetryable) || errors.Is(err, errSealedRunResumeRefused) {
		t.Fatalf("unavailable evidence replay = %v, %v, want storage failure", resumed, err)
	}
}

type failingLicenseProjection struct{}

func (failingLicenseProjection) AssessmentScanRunSealed(context.Context, shared.ID, shared.ID, shared.ID) error {
	return errors.New(strings.Repeat("projection unavailable ", 20))
}

func TestImportedLicenseProjectionFailureNamesRecovery(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.sealedRun(t, job.ID)
	f.svc.SetScanRunObserver(failingLicenseProjection{})
	done := f.deliver(t, job.ID, delivery{})
	if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "start a new license scan") || !strings.Contains(done.Error, "projection unavailable") || done.NotificationSnapshot.Kind != "" {
		t.Fatalf("projection failure = %s (%q), want failed job with recovery guidance and cause", done.Status, done.Error)
	}
}
