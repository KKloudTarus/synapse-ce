//go:build linux

package ebpf

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/agentspool"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/spool"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestDecodedClocksSurviveSpoolReopen(t *testing.T) {
	for _, ns := range []time.Duration{1, 123456789, 999999999} {
		t.Run(ns.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Advance only the fake clock, including to the edges of a second.
				time.Sleep(ns)
				checkDecodedClocks(t, ns)
			})
		})
	}
}

func checkDecodedClocks(t *testing.T, ns time.Duration) {
	id := agentspool.SensorIdentity{AgentID: "agent", AgentSession: "session", AssetID: "host", BootID: "boot", SensorID: "ebpf", SensorVersion: "1"}
	cfg := spool.Config{Dir: t.TempDir(), Session: "session", Boot: "boot"}
	wal, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	// lifecycleSensor.Start leaves the kernel untouched. Inject only synthetic records.
	source := &lifecycleSensor{Sensor: NewSensor(id.AssetID, id.AgentID, detection.Classes()), ready: make(chan struct{})}
	sensor, err := agentspool.NewDurableSensor(source, wal, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := sensor.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer sensor.Close()

	const marker = "synthetic" + "Marker123"
	proc := rawExec{Start: 42, Kind: 1, PID: 123}
	copy(proc.Filename[:], "/bin/example")
	copy(proc.Arg1[:], "--password="+marker)
	file := rawFile{PID: 123}
	copy(file.Filename[:], "/etc/example")
	priv := rawPriv{PID: 123}
	copy(priv.Kind[:], "setuid")
	raw := map[detection.Class][]byte{
		detection.ClassProcess:   mustBytes(t, proc),
		detection.ClassFile:      mustBytes(t, file),
		detection.ClassNetwork:   mustBytes(t, rawNet{PID: 123, DPort: 53, Proto: 17}),
		detection.ClassPrivilege: mustBytes(t, priv),
	}
	type coordinate struct {
		class detection.Class
		seq   uint64
	}
	type expectation struct {
		name              string
		decoded, occurred time.Time
		unavailable       bool
	}
	want := make(map[coordinate]expectation)
	observed := time.Now().UTC()
	for i, program := range classPrograms() {
		class := program.class
		buf := raw[class]
		epoch := observed.Add(-10 * time.Second)
		lag := time.Duration(4+i) * time.Second
		fixed := time.Unix(900000001+int64(i), int64(ns)).UTC()
		for index, tc := range []struct {
			name        string
			epoch       time.Time
			ticks       uint64
			at          time.Time
			unavailable bool
		}{
			{"fixed", time.Unix(900000000, 0), uint64(time.Duration(i+1)*time.Second + ns), fixed, false},
			{"lagged", epoch, uint64(10*time.Second - lag), observed.Add(-lag), false},
			{"equal", epoch, uint64(10 * time.Second), observed, false},
			{"future", epoch, uint64(10*time.Second + 1), observed.Add(1), true},
			{"missing epoch", time.Time{}, 1, observed, true},
			{"missing ticks", epoch, 0, observed, true},
			{"overflow", epoch, math.MaxUint64, observed, true},
			{"legacy", epoch, uint64(time.Second), observed.Add(-9 * time.Second), true},
		} {
			// Ktime is the leading uint64 in all four raw records.
			binary.LittleEndian.PutUint64(buf, tc.ticks)
			event, ok := program.decode(id.AssetID, buf, tc.epoch)
			if !ok || event.Class != class || !event.At.Equal(tc.at) {
				t.Errorf("%s %s: decoded=%v, want %v (ok=%v)", class, tc.name, event.At, tc.at, ok)
			}
			if tc.name == "legacy" {
				// The wire form carries At alone. A round trip must not confer source provenance.
				data, err := json.Marshal(event)
				if err != nil {
					t.Fatal(err)
				}
				event = detection.Event{}
				if err := json.Unmarshal(data, &event); err != nil {
					t.Fatal(err)
				}
			}
			source.events <- event
			if got := <-sensor.Events(); got.Class != class || !got.At.Equal(event.At) {
				t.Fatal("sensor changed the event forwarded to detection")
			}
			occurred := tc.at
			if tc.unavailable {
				occurred = observed
			}
			want[coordinate{class, uint64(index + 1)}] = expectation{tc.name, event.At, occurred, tc.unavailable}
		}
	}
	if err := sensor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	records, err := reader.Peek(t.Context(), ports.PeekSpoolRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(want) {
		t.Fatalf("reopened %d records, want %d", len(records), len(want))
	}
	streams := make(map[detection.Class]shared.ID)
	for _, record := range records {
		if err := record.Validate(); err != nil {
			t.Fatal(err)
		}
		var env telemetry.TelemetryEnvelope
		if err := json.Unmarshal(record.Payload, &env); err != nil {
			t.Fatal(err)
		}
		if err := env.Validate(); err != nil {
			t.Fatal(err)
		}
		key := coordinate{record.EventClass, env.Sequence}
		expected, ok := want[key]
		if !ok || env.EventClass != key.class {
			t.Fatalf("unexpected or duplicate class/sequence %v", key)
		}
		delete(want, key)
		if stream := streams[key.class]; stream != "" && stream != env.StreamID {
			t.Fatalf("%v: stream changed", key)
		}
		streams[key.class] = env.StreamID
		eventID := telemetry.DeriveEventID(id.AssetID, id.BootID, env.StreamID, key.seq, key.class, expected.occurred.UnixNano())
		unavailable := env.DataQuality.Has(telemetry.QualityKernelTimestampUnavailable)
		t.Logf("%s %s seq=%d id=%s decoded=%s expected=%s occurred=%s observed=%s unavailable=%t", key.class, expected.name, key.seq, env.EventID, expected.decoded.Format(time.RFC3339Nano), expected.occurred.Format(time.RFC3339Nano), env.OccurredAt.Format(time.RFC3339Nano), env.ObservedAt.Format(time.RFC3339Nano), unavailable)
		if env.EventID != eventID || record.EventID != eventID || env.AgentID != id.AgentID || env.AgentSessionID != id.AgentSession || env.BootID != id.BootID || env.AssetID != id.AssetID {
			t.Errorf("%v: incorrect event identity, expected %s", key, eventID)
		}
		if !record.ObservedAt.Equal(observed) || !env.ObservedAt.Equal(observed) || !env.OccurredAt.Equal(expected.occurred) || unavailable != expected.unavailable {
			t.Errorf("%v: want occurred=%s observed=%s unavailable=%t", key, expected.occurred, observed, expected.unavailable)
		}
		if key.class == detection.ClassProcess && (bytes.Contains(record.Payload, []byte(marker)) || !env.DataQuality.Has(telemetry.QualityRedacted) || env.RedactionPolicyDigest == "") {
			t.Fatalf("%v: missing source redaction", key)
		}
	}
}
