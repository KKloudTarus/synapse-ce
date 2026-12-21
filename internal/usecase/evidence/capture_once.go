package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// MaxCaptureKeyLength bounds a manual capture idempotency key.
const MaxCaptureKeyLength = 128

// ErrCaptureRetry reports a keyed capture that is not settled: another request with the same key
// holds the reservation, or the capture audit event is not recorded yet. The caller retries with
// the same key. A replay then returns the committed link and completes the audit write.
var ErrCaptureRetry = errors.New("capture not settled; retry with the same idempotency key")

// captureLockPrefix namespaces keyed-capture reservations in a shared run locker.
const captureLockPrefix = "evidence-capture:"

// SetCaptureLock installs a cross-process reservation for keyed captures. Without one the service
// reserves keys within this process only. The reservation is held while the capture reads and
// writes through the stores, so it must not pin a connection those stores need: production wires
// a row-lease locker (ports.LeaseRunLocker), which borrows a pooled connection only for each claim,
// renewal and release.
func (s *Service) SetCaptureLock(l ports.RunLocker) { s.captureLock = l }

// reserveCapture claims the reservation for key. With a lease locker the returned context is the
// lease context, so a capture whose lease is lost stops instead of writing after another request
// may have claimed the key.
func (s *Service) reserveCapture(ctx context.Context, key string) (context.Context, func(), bool, error) {
	locker := s.captureLocker()
	if leased, ok := locker.(ports.LeaseRunLocker); ok {
		return leased.TryLockLeased(ctx, key)
	}
	release, reserved, err := locker.TryLock(ctx, key)
	return ctx, release, reserved, err
}

func (s *Service) captureLocker() ports.RunLocker {
	if s.captureLock != nil {
		return s.captureLock
	}
	return &s.localCaptureLock
}

// localCaptureLock is the in-process reservation used when no shared locker is wired.
type localCaptureLock struct {
	mu   sync.Mutex
	held map[string]struct{}
}

func (l *localCaptureLock) TryLock(_ context.Context, key string) (func(), bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, busy := l.held[key]; busy {
		return nil, false, nil
	}
	if l.held == nil {
		l.held = map[string]struct{}{}
	}
	l.held[key] = struct{}{}
	return func() {
		l.mu.Lock()
		delete(l.held, key)
		l.mu.Unlock()
	}, true, nil
}

// captureOnceContext domain-separates the reserved evidence id a keyed manual capture derives, so it
// never collides with SealOnce ids or a caller-chosen reserved id.
const captureOnceContext = "synapse-evidence-manual-capture:v1"

// ValidateCaptureKey checks a client-supplied idempotency key for a manual capture: 1 to
// MaxCaptureKeyLength visible ASCII characters. Callers run it before storing any bytes.
func ValidateCaptureKey(key string) error {
	if key == "" || len(key) > MaxCaptureKeyLength {
		return fmt.Errorf("%w: idempotency key must be 1 to %d characters", shared.ErrValidation, MaxCaptureKeyLength)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return fmt.Errorf("%w: idempotency key must use visible ASCII characters", shared.ErrValidation)
		}
	}
	return nil
}

// captureOnceID scopes a capture key to one engagement (and so one tenant), one submitter and the
// manual capture operation. Different submitters or engagements never share a result.
func captureOnceID(engagementID shared.ID, actor, key string) shared.ID {
	h := sha256.New()
	var lenbuf [8]byte
	write := func(str string) {
		binary.BigEndian.PutUint64(lenbuf[:], uint64(len(str)))
		h.Write(lenbuf[:])
		h.Write([]byte(str))
	}
	write(captureOnceContext)
	write(engagementID.String())
	write(actor)
	write(key)
	return shared.ID(hex.EncodeToString(h.Sum(nil)))
}

// captureMatches reports whether a committed link is the same manual capture: same submitter,
// effective kind, filename, note and bytes. The server capture time is ignored, so a retry keeps
// the first capture time.
func captureMatches(existing evdom.Evidence, kind, filename, note, blobSHA string, size int, actor string) bool {
	if !existing.FindingID.IsZero() || existing.Kind != kind || existing.StorageRef != blobSHA || existing.CreatedBy != actor {
		return false
	}
	var stored artifactPayload
	if err := json.Unmarshal(existing.Content, &stored); err != nil {
		return false
	}
	return stored.Kind == kind && stored.Filename == filename && stored.Note == note &&
		stored.BlobSHA256 == blobSHA && stored.Size == size
}

// CaptureArtifactOnce is CaptureArtifact keyed by a client idempotency key. The first request
// stores the bytes and seals one link under an id derived from (engagement, submitter, key). A
// retry with the same data returns that link with replayed=true and appends nothing. A retry with
// different bytes, kind, filename or note under the same key fails with shared.ErrConflict and
// leaves the committed link unchanged. Identical bytes under a different key are a new capture.
// A replay is acknowledged only while the stored object is readable: a missing object is restored
// from the retried bytes, and a corrupt one fails with evdom.ErrChainBroken.
//
// The key is reserved before any bytes are written, so a concurrent request with different data
// under the same key stores nothing: it gets ErrCaptureRetry and, on retry, ErrConflict. Success
// is reported only once the capture audit event is recorded; until then the caller gets
// ErrCaptureRetry and keeps its key. Keyed captures therefore need an idempotent audit log.
func (s *Service) CaptureArtifactOnce(ctx context.Context, engagementID shared.ID, actor, key, kind, filename string, data []byte, note string) (evdom.Evidence, bool, error) {
	if err := ValidateCaptureKey(key); err != nil {
		return evdom.Evidence{}, false, err
	}
	if strings.TrimSpace(actor) == "" {
		return evdom.Evidence{}, false, fmt.Errorf("%w: a keyed capture needs an authenticated submitter", shared.ErrValidation)
	}
	if s.blobs == nil {
		return evdom.Evidence{}, false, fmt.Errorf("%w: artifact storage is not configured", shared.ErrValidation)
	}
	if len(data) == 0 {
		return evdom.Evidence{}, false, fmt.Errorf("%w: artifact is empty", shared.ErrValidation)
	}
	// A plain audit log cannot complete on retry an event the first request lost, so a keyed
	// capture could report success with no audit record. Refuse it as a server misconfiguration.
	if _, ok := s.audit.(ports.IdempotentAuditLogger); !ok {
		return evdom.Evidence{}, false, errors.New("keyed evidence capture needs an idempotent audit log")
	}
	sum := sha256.Sum256(data)
	blobSHA := hex.EncodeToString(sum[:])
	id := captureOnceID(engagementID, actor, key)
	reservedCtx, release, reserved, err := s.reserveCapture(ctx, captureLockPrefix+id.String())
	if err != nil {
		return evdom.Evidence{}, false, fmt.Errorf("reserve capture key: %w", err)
	}
	if !reserved {
		return evdom.Evidence{}, false, fmt.Errorf("%w: another request holds this key", ErrCaptureRetry)
	}
	defer release()
	callerCtx := ctx
	ctx = reservedCtx
	if err := captureStopped(callerCtx, ctx, nil); err != nil {
		return evdom.Evidence{}, false, err
	}
	matches := func(existing evdom.Evidence) bool {
		return captureMatches(existing, kind, filename, note, blobSHA, len(data), actor)
	}
	// A committed capture is resolved before any bytes are written, so a conflicting reuse
	// stores nothing.
	if existing, found, err := s.LookupSealedByID(ctx, engagementID, id); err != nil {
		return evdom.Evidence{}, false, captureStopped(callerCtx, ctx, err)
	} else if found {
		if !matches(existing) {
			return evdom.Evidence{}, false, fmt.Errorf("idempotency key already used for a different capture: %w", shared.ErrConflict)
		}
		// The link alone does not prove the artifact can be read: the blob store may have lost
		// the object while the ledger survived, for example a restart on development storage.
		if err := s.ensureStoredArtifact(callerCtx, ctx, blobSHA, data); err != nil {
			return evdom.Evidence{}, false, err
		}
		if err := s.auditCaptureOnce(ctx, engagementID, existing, actor, kind, blobSHA); err != nil {
			return evdom.Evidence{}, false, err
		}
		return existing, true, nil
	}
	// A lost lease means another request may hold the key now. Stop before writing bytes.
	if err := captureStopped(callerCtx, ctx, nil); err != nil {
		return evdom.Evidence{}, false, err
	}
	if err := s.blobs.Put(ctx, blobSHA, data); err != nil {
		return evdom.Evidence{}, false, captureStopped(callerCtx, ctx, fmt.Errorf("store artifact: %w", err))
	}
	payload, err := json.Marshal(artifactPayload{
		Kind:        kind,
		Filename:    filename,
		Note:        note,
		BlobSHA256:  blobSHA,
		Size:        len(data),
		CapturedAt:  s.clock.Now().UTC().Format(time.RFC3339),
		ContentType: sniffContentType(data),
	})
	if err != nil {
		return evdom.Evidence{}, false, fmt.Errorf("marshal artifact payload: %w", err)
	}
	link, created, err := s.sealReserved(ctx, id, engagementID, "", kind, payload, blobSHA, actor, matches)
	if err != nil {
		if errors.Is(err, shared.ErrConflict) {
			return evdom.Evidence{}, false, fmt.Errorf("idempotency key already used for a different capture: %w", shared.ErrConflict)
		}
		return evdom.Evidence{}, false, captureStopped(callerCtx, ctx, err)
	}
	if err := s.auditCaptureOnce(ctx, engagementID, link, actor, kind, blobSHA); err != nil {
		return evdom.Evidence{}, false, err
	}
	return link, !created, nil
}

// ensureStoredArtifact confirms that the object a replayed capture names is readable before the
// replay is acknowledged. The request carries the bytes whose hash the link stores, so a missing
// object is restored from them. A failed read or restore is ErrCaptureRetry, and the caller keeps
// its key. An object whose bytes no longer match its hash is evdom.ErrChainBroken and is never
// overwritten, so tampering stays visible.
func (s *Service) ensureStoredArtifact(callerCtx, ctx context.Context, blobSHA string, data []byte) error {
	stored, err := s.blobs.Get(ctx, blobSHA)
	if err == nil {
		sum := sha256.Sum256(stored)
		if hex.EncodeToString(sum[:]) != blobSHA {
			return fmt.Errorf("%w: stored artifact bytes do not match their hash", evdom.ErrChainBroken)
		}
		return nil
	}
	if stopped := captureStopped(callerCtx, ctx, nil); stopped != nil {
		return stopped
	}
	if !errors.Is(err, shared.ErrNotFound) {
		return fmt.Errorf("%w: read stored artifact: %w", ErrCaptureRetry, err)
	}
	if err := s.blobs.Put(ctx, blobSHA, data); err != nil {
		if stopped := captureStopped(callerCtx, ctx, nil); stopped != nil {
			return stopped
		}
		return fmt.Errorf("%w: restore artifact: %w", ErrCaptureRetry, err)
	}
	return nil
}

// captureStopped classifies how work under a capture reservation ended. A caller that went away
// gets its own context error: nobody is waiting for a retry hint. A reservation that ended while
// the caller still waits is ErrCaptureRetry, because another request may hold the key now and a
// retry with the same key settles the capture. Otherwise err is returned unchanged, so a nil err
// means the capture may continue.
func captureStopped(callerCtx, reservedCtx context.Context, err error) error {
	if callerErr := callerCtx.Err(); callerErr != nil {
		return fmt.Errorf("capture canceled by the caller: %w", callerErr)
	}
	if leaseErr := reservedCtx.Err(); leaseErr != nil {
		return fmt.Errorf("%w: capture reservation ended: %v", ErrCaptureRetry, leaseErr)
	}
	return err
}

// auditCaptureOnce records the capture audit event for a keyed capture under a key derived from the
// evidence id and a timestamp taken from the sealed payload, so a retry completes an audit write an
// earlier request lost and never adds a second event. A failed write returns ErrCaptureRetry, so
// the caller does not see success before the event exists.
func (s *Service) auditCaptureOnce(ctx context.Context, engagementID shared.ID, link evdom.Evidence, actor, kind, blobSHA string) error {
	at := link.CreatedAt.UTC().Truncate(time.Second)
	var stored artifactPayload
	if err := json.Unmarshal(link.Content, &stored); err == nil {
		if parsed, perr := time.Parse(time.RFC3339, stored.CapturedAt); perr == nil {
			at = parsed.UTC()
		}
	}
	entry := ports.AuditEntry{
		Actor:  actor,
		Action: "evidence.captured",
		Target: engagementID.String(),
		Metadata: map[string]string{
			"engagement":      engagementID.String(),
			"kind":            kind,
			"blob_sha256":     blobSHA,
			"evidence_id":     link.ID.String(),
			"idempotency_key": "evidence.captured:" + link.ID.String(),
		},
		At: at,
	}
	once, ok := s.audit.(ports.IdempotentAuditLogger)
	if !ok {
		return errors.New("keyed evidence capture needs an idempotent audit log")
	}
	if err := once.RecordOnce(ctx, entry); err != nil {
		s.logger().Error("evidence capture not audited", "engagement", engagementID.String(), "err", err)
		return fmt.Errorf("%w: capture audit event not recorded", ErrCaptureRetry)
	}
	return nil
}
