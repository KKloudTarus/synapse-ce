//go:build linux

// Package ebpf also hosts the agent-side detection SENSOR (issue #422): host-wide eBPF observers for the
// four detection event classes. Unlike the per-run cgroup connect-logger in this package, the sensor
// attaches system-wide (syscall tracepoints for exec/file/privilege, kprobes for network) and streams
// decoded domain events to the agent-side engine (internal/usecase/fleet/detect).
//
// Each class is a SEPARATE eBPF object with its OWN ring-buffer map, loaded and attached independently.
// A class that fails to load or attach — because a program is unsupported or the kernel lacks a feature
// — is reported as an observation GAP for that class, and the OTHER classes keep running: a missing
// feature disables one class with a coverage report, never the whole engine (issue #422 reqs 1, 5, 6).
package ebpf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The sensor is consumed by the agent-side engine through ports.DetectionSensor, never as a concrete
// type — the dependency points inward (usecase ← infrastructure).
var _ ports.DetectionSensor = (*Sensor)(nil)

// Rebuild the committed amd64 and arm64 artifacts after editing .bpf.c sources with
// make ebpf-generate on Linux. Production binaries embed only their architecture's objects.

// ErrSensorUnavailable means the detection sensor cannot run here at all (no privilege, no eBPF). It is
// distinct from a single class failing to load — that is a coverage gap, not a total failure.
var ErrSensorUnavailable = errors.New("ebpf detection sensor unavailable")

// classProgram describes how to load and attach one event class: its embedded object, the ring-buffer
// map name, and the (program name, attach) pairs. A class may attach more than one program (privilege
// hooks both setuid and setresuid; network hooks udp_sendmsg and tcp_connect).
type classProgram struct {
	class        detection.Class
	obj          []byte
	requiresCORE bool
	mapName      string
	attach       []progAttach
	// decode maps one raw ring-buffer record to a domain event. epoch is the wall-clock instant of kernel
	// monotonic time zero (boot), so a decoder derives the event's occurred-at from the kernel timestamp
	// in the record — not the userspace drain time.
	decode func(host shared.ID, raw []byte, epoch time.Time) (detection.Event, bool)
}

type attachKind int

const (
	attachTracepoint attachKind = iota
	attachKprobe
)

type progAttach struct {
	prog  string // program (C function) name in the object
	kind  attachKind
	group string // tracepoint group (e.g. "syscalls"); unused for kprobes
	name  string // tracepoint name or kprobe symbol
}

func classPrograms() []classProgram {
	return []classProgram{
		{
			class: detection.ClassProcess, obj: execObj, requiresCORE: true, mapName: "exec_events",
			attach: []progAttach{
				{prog: "enter_execve", kind: attachTracepoint, group: "syscalls", name: "sys_enter_execve"},
				{prog: "enter_execveat", kind: attachTracepoint, group: "syscalls", name: "sys_enter_execveat"},
				{prog: "exit_execve", kind: attachTracepoint, group: "syscalls", name: "sys_exit_execve"},
				{prog: "exit_execveat", kind: attachTracepoint, group: "syscalls", name: "sys_exit_execveat"},
				{prog: "process_exec", kind: attachTracepoint, group: "sched", name: "sched_process_exec"},
				{prog: "process_exit", kind: attachTracepoint, group: "sched", name: "sched_process_exit"},
			},
			decode: decodeExec,
		},
		{
			class: detection.ClassFile, obj: fileObj, mapName: "file_events",
			attach: []progAttach{{prog: "detect_openat", kind: attachTracepoint, group: "syscalls", name: "sys_enter_openat"}},
			decode: decodeFile,
		},
		{
			class: detection.ClassPrivilege, obj: privObj, mapName: "priv_events",
			attach: []progAttach{
				{prog: "detect_setuid", kind: attachTracepoint, group: "syscalls", name: "sys_enter_setuid"},
				{prog: "detect_setresuid", kind: attachTracepoint, group: "syscalls", name: "sys_enter_setresuid"},
			},
			decode: decodePriv,
		},
		{
			class: detection.ClassNetwork, obj: netObj, requiresCORE: true, mapName: "net_events",
			attach: []progAttach{
				{prog: "detect_udp_sendmsg", kind: attachKprobe, name: "udp_sendmsg"},
				{prog: "detect_tcp_connect", kind: attachKprobe, name: "tcp_connect"},
			},
			decode: decodeNet,
		},
	}
}

// Sensor is a live set of per-class observers. It owns the loaded objects, the attach links, and the
// ring-buffer drains; Events streams decoded domain events and Coverage reports which classes are active
// and which are gaps.
type Sensor struct {
	host      shared.ID
	agentID   shared.ID
	requested map[detection.Class]bool

	mu           sync.Mutex
	loaded       []*loadedClass
	coverage     []detection.ClassCoverage
	finalDropped map[detection.Class]uint64

	// ktimeEpoch is the wall-clock instant of kernel monotonic time zero (boot), captured at Start; a
	// decoder adds a record's bpf_ktime_get_ns() to it to recover the event's true occurred-at instead of
	// stamping the userspace drain time (fixes the D4 "no kernel occurred-at" defect).
	ktimeEpoch time.Time

	events  chan detection.Event
	wg      sync.WaitGroup
	started bool
	closed  bool
}

type loadedClass struct {
	class            detection.Class
	coll             *ebpf.Collection
	links            []link.Link
	rd               *ringbuf.Reader
	dropped          atomic.Uint64 // events observed but dropped because the consumer was behind
	kernelDropped    func() (uint64, error)
	kernelReadFailed bool   // protected by Sensor.mu; a failed read permanently degrades coverage
	kernelCount      uint64 // protected by Sensor.mu; retain the last successful read
}

// NewSensor builds a sensor for the requested classes. A class not requested is reported as
// StateDisabled — switched off by configuration is still a coverage gap, not a clean host.
func NewSensor(host, agentID shared.ID, classes []detection.Class) *Sensor {
	req := make(map[detection.Class]bool, len(classes))
	for _, c := range classes {
		req[c] = true
	}
	return &Sensor{host: host, agentID: agentID, requested: req, events: make(chan detection.Event, 1024)}
}

// Start loads and attaches every requested class independently. It returns ErrSensorUnavailable only if
// the environment cannot host eBPF at all (memlock); a per-class load/attach failure is recorded as a
// coverage gap and does not fail Start. After Start, Coverage reports the outcome for every class.
func (s *Sensor) Start(ctx context.Context) error {
	// Start exactly once. A second Start (or Start after Close) would re-attach every class, append a
	// duplicate set of coverage records (which the domain roll-up rejects), and — after Close has closed
	// the events channel — panic on send-on-closed in the new drains. Guard against all of that.
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return fmt.Errorf("%w: sensor already closed", ErrSensorUnavailable)
	}
	if s.started {
		s.mu.Unlock()
		return fmt.Errorf("%w: sensor already started", ErrSensorUnavailable)
	}
	s.started = true
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrSensorUnavailable, err)
	}
	// Capture the boot epoch once, before any class is attached, so every decoded event maps its kernel
	// monotonic timestamp to the same wall-clock reference. This write happens-before the drain goroutines
	// are launched below (and they are the only readers), so the lock-free access is race-free.
	s.ktimeEpoch = captureKtimeEpoch()
	if embeddedObjectArch == "" {
		for _, cp := range classPrograms() {
			if s.requested[cp.class] {
				s.recordGap(cp.class, detection.StateFailed, "no architecture-matched eBPF objects for linux/"+runtime.GOARCH)
			}
		}
		s.markDisabledClasses()
		return fmt.Errorf("%w: unsupported architecture linux/%s", ErrSensorUnavailable, runtime.GOARCH)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		// Nothing can load. Report every requested class as a failed gap and surface the total failure.
		for _, cp := range classPrograms() {
			s.recordGap(cp.class, detection.StateFailed, "remove memlock rlimit: "+err.Error())
		}
		s.markDisabledClasses()
		return fmt.Errorf("%w: %v", ErrSensorUnavailable, err)
	}

	var coreCache *btf.Cache
	var coreCapabilities map[detection.Class]HostCapabilities
	if s.requested[detection.ClassNetwork] || s.requested[detection.ClassProcess] {
		coreCache = btf.NewCache()
		coreCapabilities = make(map[detection.Class]HostCapabilities)
		load := func() (kernelTypeLookup, error) {
			spec, err := coreCache.Kernel()
			if err != nil {
				return nil, err
			}
			return spec.AnyTypeByName, nil
		}
		coreCapabilities[detection.ClassNetwork] = probeHostCapabilities(runtime.GOARCH, embeddedObjectArch, load)
		coreCapabilities[detection.ClassProcess] = probeClassCapabilities(runtime.GOARCH, embeddedObjectArch, load, []string{"task_struct", "signal_struct"})
	}

	for _, cp := range classPrograms() {
		if !s.requested[cp.class] {
			continue // reported as StateDisabled below
		}
		if cp.requiresCORE && !coreCapabilities[cp.class].CORE {
			s.recordGap(cp.class, detection.StateDegraded, coreCapabilities[cp.class].Reason)
			continue
		}
		lc, err := s.loadClass(cp, coreCache)
		if err != nil {
			s.recordGap(cp.class, gapStateFor(err), err.Error())
			continue
		}
		s.mu.Lock()
		s.loaded = append(s.loaded, lc)
		s.coverage = append(s.coverage, detection.ClassCoverage{
			Class: cp.class, HostID: s.host, AgentID: s.agentID, State: detection.StateActive, Since: time.Now().UTC(),
		})
		s.mu.Unlock()
		s.wg.Add(1)
		go s.drain(lc, cp.decode)
	}
	s.markDisabledClasses()

	// Fail closed when classes were requested but NONE came up: a caller that checks only the returned
	// error (not Coverage) must still learn the sensor is not observing. Coverage already carries the
	// per-class reasons; this makes the error contract match them.
	if len(s.requested) > 0 && s.activeCount() == 0 {
		return fmt.Errorf("%w: no requested class could be loaded", ErrSensorUnavailable)
	}
	return nil
}

// activeCount reports how many classes reached StateActive.
func (s *Sensor) activeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.coverage {
		if c.State == detection.StateActive {
			n++
		}
	}
	return n
}

// gapStateFor classifies a class failure: a missing kernel feature/symbol degrades the class (the engine
// keeps running the rest); anything else is a hard failure. Both are observation gaps.
func gapStateFor(err error) detection.ClassState {
	if errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, link.ErrNotSupported) {
		return detection.StateDegraded
	}
	return detection.StateFailed
}

func (s *Sensor) loadClass(cp classProgram, cache *btf.Cache) (*loadedClass, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(cp.obj))
	if err != nil {
		return nil, fmt.Errorf("load spec: %w", err)
	}
	return s.loadClassSpec(cp, spec, cache)
}

func (s *Sensor) loadClassSpec(cp classProgram, spec *ebpf.CollectionSpec, cache *btf.Cache) (*loadedClass, error) {
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: cache})
	if err != nil {
		return nil, fmt.Errorf("load programs: %w", err)
	}
	lc := &loadedClass{class: cp.class, coll: coll}
	if cp.class == detection.ClassProcess {
		counter := coll.Maps["process_dropped"]
		if counter == nil {
			lc.closeAll()
			return nil, errors.New("process loss counter missing from object")
		}
		lc.kernelDropped = func() (uint64, error) {
			var count uint64
			err := counter.Lookup(uint32(0), &count)
			return count, err
		}
	}
	for _, pa := range cp.attach {
		prog := coll.Programs[pa.prog]
		if prog == nil {
			lc.closeAll()
			return nil, fmt.Errorf("program %q missing from object", pa.prog)
		}
		var l link.Link
		var lerr error
		switch pa.kind {
		case attachTracepoint:
			l, lerr = link.Tracepoint(pa.group, pa.name, prog, nil)
		case attachKprobe:
			l, lerr = link.Kprobe(pa.name, prog, nil)
		}
		if lerr != nil {
			lc.closeAll()
			return nil, fmt.Errorf("attach %s: %w", pa.name, lerr)
		}
		lc.links = append(lc.links, l)
	}
	rd, err := ringbuf.NewReader(coll.Maps[cp.mapName])
	if err != nil {
		lc.closeAll()
		return nil, fmt.Errorf("ring buffer %q: %w", cp.mapName, err)
	}
	lc.rd = rd
	return lc, nil
}

func (s *Sensor) drain(lc *loadedClass, decode func(shared.ID, []byte, time.Time) (detection.Event, bool)) {
	defer s.wg.Done()
	for {
		rec, err := lc.rd.Read()
		if err != nil {
			return // reader closed on Close()
		}
		ev, ok := decode(s.host, rec.RawSample, s.ktimeEpoch)
		if !ok {
			continue
		}
		select {
		case s.events <- ev:
		default:
			// The consumer is behind. Drop rather than block the drain — a blocked drain would stall the
			// ring buffer. The drop is COUNTED, not silent: Dropped() surfaces it so pressure is visible
			// (the engine treats a class with drops as degraded rather than fully observed).
			lc.dropped.Add(1)
		}
	}
}

func (s *Sensor) recordGap(class detection.Class, state detection.ClassState, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coverage = append(s.coverage, detection.ClassCoverage{
		Class: class, HostID: s.host, AgentID: s.agentID, State: state, Reason: reason, Since: time.Now().UTC(),
	})
}

// markDisabledClasses records every requested-but-not and not-requested class that has no coverage entry
// yet as StateDisabled, so Coverage always reports all four classes — a class is never silently absent.
func (s *Sensor) markDisabledClasses() {
	s.mu.Lock()
	defer s.mu.Unlock()
	have := make(map[detection.Class]bool, len(s.coverage))
	for _, c := range s.coverage {
		have[c.Class] = true
	}
	for _, cls := range detection.Classes() {
		if have[cls] {
			continue
		}
		s.coverage = append(s.coverage, detection.ClassCoverage{
			Class: cls, HostID: s.host, AgentID: s.agentID, State: detection.StateDisabled,
			Reason: "class not enabled by configuration", Since: time.Now().UTC(),
		})
	}
}

// Events streams decoded domain events from every active class.
func (s *Sensor) Events() <-chan detection.Event { return s.events }

// Coverage returns a snapshot of the per-class observation status, one entry per class.
func (s *Sensor) Coverage() []detection.ClassCoverage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]detection.ClassCoverage, len(s.coverage))
	copy(out, s.coverage)
	return out
}

// Dropped reports userspace and process-kernel losses. A counter read failure also permanently
// degrades the class, since its observation completeness is then unknown.
func (s *Sensor) Dropped() map[detection.Class]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		out := make(map[detection.Class]uint64, len(s.finalDropped))
		for class, count := range s.finalDropped {
			out[class] = count
		}
		return out
	}
	return s.droppedLocked()
}

func (s *Sensor) droppedLocked() map[detection.Class]uint64 {
	out := make(map[detection.Class]uint64, len(s.loaded))
	for _, lc := range s.loaded {
		n := lc.dropped.Load()
		if lc.kernelDropped != nil {
			kernel, err := lc.kernelDropped()
			if err != nil {
				lc.kernelReadFailed = true
			} else {
				lc.kernelCount = kernel
			}
			n += lc.kernelCount
			if lc.kernelReadFailed {
				n++
			}
		}
		if n > 0 {
			out[lc.class] = n
		}
	}
	return out
}

// Close detaches every class, stops the drains, and closes the event channel.
func (s *Sensor) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for i := range s.coverage {
		if s.coverage[i].State == detection.StateActive {
			s.coverage[i].State = detection.StateDegraded
			s.coverage[i].Reason = "sensor stopped"
		}
	}

	for _, lc := range s.loaded {
		lc.detachLinks()
		if lc.rd != nil {
			_ = lc.rd.Close() // unblocks its drain
		}
	}
	// Drains do not take s.mu. Keep readers out until producers have detached and all
	// userspace loss accounting is final, then snapshot before closing the maps.
	s.wg.Wait()
	s.finalDropped = s.droppedLocked()
	for _, lc := range s.loaded {
		lc.closeAll()
	}
	s.loaded = nil
	close(s.events)
	return nil
}

func (lc *loadedClass) detachLinks() {
	for _, l := range lc.links {
		_ = l.Close()
	}
	lc.links = nil
}

func (lc *loadedClass) closeAll() {
	lc.detachLinks()
	if lc.rd != nil {
		_ = lc.rd.Close()
		lc.rd = nil
	}
	if lc.coll != nil {
		lc.coll.Close()
		lc.coll = nil
	}
}

// ---- decoders: mirror the C event structs (fixed layout, little-endian host) ------------------------

type rawExec struct {
	Ktime    uint64
	Start    uint64
	PID      uint32
	UID      uint32
	Kind     uint32
	Comm     [16]byte
	Filename [256]byte
	Arg1     [48]byte
	Arg2     [48]byte
}

func decodeExec(host shared.ID, raw []byte, epoch time.Time) (detection.Event, bool) {
	var e rawExec
	if binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e) != nil {
		return detection.Event{}, false
	}
	var kind string
	switch e.Kind {
	case 1:
		kind = "exec"
	case 2:
		kind = "exit"
	default:
		return detection.Event{}, false
	}
	if e.PID == 0 || e.Start == 0 {
		return detection.Event{}, false
	}
	at, fromKernel := kernelOccurredAt(epoch, e.Ktime)
	var args []string
	if a := cstr(e.Arg1[:]); a != "" {
		args = append(args, a)
	}
	if a := cstr(e.Arg2[:]); a != "" {
		args = append(args, a)
	}
	// Prefer the executed path where captured; otherwise use the post-exec kernel comm.
	path := cstr(e.Filename[:])
	comm := cstr(e.Comm[:])
	if path != "" {
		comm = filepath.Base(path)
	}
	return detection.Event{
		Class: detection.ClassProcess, At: at, AtFromKernel: fromKernel, Host: host,
		Process: &detection.ProcessEvent{Kind: kind, PID: int(e.PID), StartTimeNanos: e.Start, UID: int(e.UID), Comm: comm, Path: path, Args: args},
	}, true
}

type rawFile struct {
	Ktime    uint64
	PID      uint32
	UID      uint32
	Comm     [16]byte
	Filename [256]byte
}

func decodeFile(host shared.ID, raw []byte, epoch time.Time) (detection.Event, bool) {
	var e rawFile
	if binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e) != nil {
		return detection.Event{}, false
	}
	at, fromKernel := kernelOccurredAt(epoch, e.Ktime)
	return detection.Event{
		Class: detection.ClassFile, At: at, AtFromKernel: fromKernel, Host: host,
		File: &detection.FileEvent{PID: int(e.PID), Comm: cstr(e.Comm[:]), Path: cstr(e.Filename[:]), Op: "open"},
	}, true
}

type rawPriv struct {
	Ktime uint64
	PID   uint32
	UID   uint32
	ToUID uint32
	Comm  [16]byte
	Kind  [12]byte
}

func decodePriv(host shared.ID, raw []byte, epoch time.Time) (detection.Event, bool) {
	var e rawPriv
	if binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e) != nil {
		return detection.Event{}, false
	}
	at, fromKernel := kernelOccurredAt(epoch, e.Ktime)
	return detection.Event{
		Class: detection.ClassPrivilege, At: at, AtFromKernel: fromKernel, Host: host,
		Privilege: &detection.PrivilegeEvent{PID: int(e.PID), Comm: cstr(e.Comm[:]), ToUID: int(e.ToUID), Kind: cstr(e.Kind[:])},
	}, true
}

type rawNet struct {
	Ktime uint64
	PID   uint32
	DAddr uint32 // network byte order
	DPort uint16 // host order (BPF ntohs'd it)
	Proto uint8
	Pad   uint8
	Comm  [16]byte
}

func decodeNet(host shared.ID, raw []byte, epoch time.Time) (detection.Event, bool) {
	var e rawNet
	if binary.Read(bytes.NewReader(raw), binary.LittleEndian, &e) != nil {
		return detection.Event{}, false
	}
	at, fromKernel := kernelOccurredAt(epoch, e.Ktime)
	proto := "tcp"
	if e.Proto == 17 {
		proto = "udp"
	}
	var ipb [4]byte
	binary.BigEndian.PutUint32(ipb[:], ntohl(e.DAddr))
	return detection.Event{
		Class: detection.ClassNetwork, At: at, AtFromKernel: fromKernel, Host: host,
		Network: &detection.NetworkEvent{
			PID: int(e.PID), Comm: cstr(e.Comm[:]), Proto: proto,
			RemoteAddr: netip.AddrFrom4(ipb).String(), RemotePort: int(e.DPort), Direction: "egress",
		},
	}, true
}

// ntohl converts a network-order (big-endian) uint32 read into little-endian host memory back to a plain
// host uint32 whose bytes are the address octets in order.
func ntohl(n uint32) uint32 {
	return (n&0xff)<<24 | (n&0xff00)<<8 | (n&0xff0000)>>8 | (n&0xff000000)>>24
}

// captureKtimeEpoch returns the wall-clock instant of kernel monotonic time zero (boot), by pairing a
// CLOCK_MONOTONIC reading with the wall clock at the same moment. Adding a record's bpf_ktime_get_ns()
// (also CLOCK_MONOTONIC) to this epoch recovers the event's true occurred-at. A zero return (clock read
// failed) makes decoders fall back to the userspace drain time.
func captureKtimeEpoch() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return time.Time{}
	}
	mono := time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)*time.Nanosecond
	return time.Now().UTC().Add(-mono)
}

// kernelOccurredAt reports whether At came from the kernel. Detection still needs a
// userspace time when the epoch is missing or the offset cannot fit in time.Duration.
func kernelOccurredAt(epoch time.Time, ktimeNs uint64) (time.Time, bool) {
	if epoch.IsZero() || ktimeNs == 0 || ktimeNs > math.MaxInt64 {
		return time.Now().UTC(), false
	}
	return epoch.Add(time.Duration(ktimeNs)).UTC(), true
}

// cstr trims a fixed C char array at its first NUL and returns the Go string.
func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
