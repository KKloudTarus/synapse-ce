package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/sensorstateship"
)

type fakeSensorStateTransport struct {
	response fleetclient.SensorStateShipResponse
	err      error
	calls    int
}

func (f *fakeSensorStateTransport) RegisterTelemetrySigningKey(context.Context, string, fleetagent.AgentSigningKey, string) error {
	return nil
}

func (f *fakeSensorStateTransport) ShipSensorState(_ context.Context, _ string, _ fleetagent.SensorStateReport) (fleetclient.SensorStateShipResponse, error) {
	f.calls++
	return f.response, f.err
}

func TestSensorStateTransportAdapterMapsACK(t *testing.T) {
	api := &fakeSensorStateTransport{response: fleetclient.SensorStateShipResponse{Acknowledged: true, ReportID: "report-1"}}
	ack, err := (sensorStateTransportAdapter{api: api}).ShipSensorState(context.Background(), "token", fleetagent.SensorStateReport{ReportID: "report-1"})
	if err != nil {
		t.Fatal(err)
	}
	if api.calls != 1 || ack != (sensorstateship.ACK{Acknowledged: true, ReportID: "report-1"}) {
		t.Fatalf("mapped ACK=%+v calls=%d", ack, api.calls)
	}
}

func TestSensorStateTransportAdapterPreservesRetryError(t *testing.T) {
	want := &fleetclient.HTTPStatusError{StatusCode: 429, RetryAfter: 3 * time.Second}
	api := &fakeSensorStateTransport{err: want}
	_, err := (sensorStateTransportAdapter{api: api}).ShipSensorState(context.Background(), "token", fleetagent.SensorStateReport{ReportID: "report-1"})
	if err != want {
		t.Fatalf("adapter error=%v, want original transport error", err)
	}
}

func TestSensorStateTransportAdapterMapsConflictToReportConflict(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		conflict bool
	}{
		{name: "409 conflict", err: &fleetclient.HTTPStatusError{StatusCode: http.StatusConflict}, conflict: true},
		{name: "wrapped 409", err: fmt.Errorf("ship: %w", &fleetclient.HTTPStatusError{StatusCode: http.StatusConflict}), conflict: true},
		{name: "429 retry", err: &fleetclient.HTTPStatusError{StatusCode: http.StatusTooManyRequests}},
		{name: "403 refused", err: &fleetclient.HTTPStatusError{StatusCode: http.StatusForbidden}},
		{name: "network", err: errors.New("connection reset")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeSensorStateTransport{err: tc.err}
			_, err := (sensorStateTransportAdapter{api: api}).ShipSensorState(context.Background(), "token", fleetagent.SensorStateReport{ReportID: "report-1"})
			if errors.Is(err, sensorstateship.ErrReportConflict) != tc.conflict {
				t.Fatalf("err=%v conflict=%t, want %t", err, errors.Is(err, sensorstateship.ErrReportConflict), tc.conflict)
			}
			var status *fleetclient.HTTPStatusError
			if _, isStatus := tc.err.(*fleetclient.HTTPStatusError); isStatus && !errors.As(err, &status) {
				t.Fatalf("mapped error lost the HTTP status used for retry decisions: %v", err)
			}
		})
	}
}
