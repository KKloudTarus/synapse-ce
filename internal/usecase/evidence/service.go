// Package evidence is the tamper-evident evidence vault: it appends sealed,
// hash-chained links, stores artifacts content-addressed in a blob store, and
// verifies the chain on read – emitting an append-only tamper ALERT on any
// mismatch. SCA, recon, and manual capture all
// funnel through it, so there is ONE chain and one verify path per engagement.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Service is the evidence vault use case.
type Service struct {
	store             ports.EvidenceStore
	blobs             ports.BlobStore // optional; nil disables artifact capture/retrieval
	audit             ports.AuditLogger
	clock             ports.Clock
	ids               ports.IDGenerator
	signer            ports.ChainSigner        // optional; nil disables chain-head attestation
	tsa               ports.TimestampAuthority // optional; nil disables external RFC-3161 anchoring
	tsStore           ports.TimestampStore     // optional; the out-of-band token store
	log               *slog.Logger             // optional; defaults to slog.Default()
	notificationTx    ports.IndependentTenantTransactionRunner
	notifications     ports.NotificationOutbox
	notificationFacts ports.NotificationLifecycleFactsReader
	captureLock       ports.RunLocker  // optional; cross-process reservation for keyed captures
	localCaptureLock  localCaptureLock // in-process reservation when captureLock is nil
}

// anchorTimeout bounds the per-call wait on the TSA so a slow/down authority never
// hangs the seal/verify path (the report still succeeds, the
// head just stays pending-anchor).
const anchorTimeout = 5 * time.Second

// SetLogger sets the logger used to surface dropped audit/alert writes (a dropped
// tamper alert must not vanish silently). Optional – defaults to slog.Default().
func (s *Service) SetLogger(l *slog.Logger) { s.log = l }

// SetNotifications enables mandatory, transactional capture for an evidence-chain
// failure. The independent verification result remains fail-closed if alert capture
// itself cannot commit.
func (s *Service) SetNotifications(tx ports.TenantTransactionRunner, outbox ports.NotificationOutbox, facts ports.NotificationLifecycleFactsReader) error {
	if tx == nil || outbox == nil || facts == nil {
		return fmt.Errorf("%w: evidence notification dependencies are required", shared.ErrValidation)
	}
	independent, ok := tx.(ports.IndependentTenantTransactionRunner)
	if !ok {
		return fmt.Errorf("%w: evidence notification transaction runner must support independent transactions", shared.ErrValidation)
	}
	s.notificationTx, s.notifications, s.notificationFacts = independent, outbox, facts
	return nil
}

// SetSigner enables chain-head attestation: when set, Verify attaches
// a deterministic ed25519 signature over the chain head, proving origin on top of
// integrity. Optional – nil leaves the chain integrity-only.
func (s *Service) SetSigner(signer ports.ChainSigner) { s.signer = signer }

// SetTimestamper enables external RFC-3161 anchoring: when both are set, Verify
// attaches a trusted timestamp over the verified head (tamper-PROOF, not just
// tamper-evident). The token is stored + returned OUT-OF-BAND so report bytes are
// unchanged. Best-effort + bounded: an unreachable TSA leaves the head
// pending-anchor, never failing the verify/report.
func (s *Service) SetTimestamper(tsa ports.TimestampAuthority, store ports.TimestampStore) {
	s.tsa, s.tsStore = tsa, store
}

// AttestationEnabled reports whether chain-head attestation (signer) or external anchoring
// (TSA) is wired. It is the cue for a writer such as the recon worker to proactively
// Verify+attest+anchor a head it just sealed (tamper-proof at seal time), rather than leaving
// the head un-anchored until a later read. False ⇒ a proactive Verify would only add a chain
// read with no attestation, so the caller can skip it.
func (s *Service) AttestationEnabled() bool { return s.signer != nil || s.tsa != nil }

func (s *Service) logger() *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.Default()
}

// NewService validates its dependencies and returns the vault. blobs may be nil
// (artifact capture is then unavailable, but sealing + verification still work).
func NewService(store ports.EvidenceStore, blobs ports.BlobStore, audit ports.AuditLogger, clock ports.Clock, ids ports.IDGenerator) (*Service, error) {
	if store == nil || audit == nil || clock == nil || ids == nil {
		return nil, fmt.Errorf("%w: evidence vault requires store, audit, clock, and ids", shared.ErrValidation)
	}
	return &Service{store: store, blobs: blobs, audit: audit, clock: clock, ids: ids}, nil
}

// Report is an engagement's evidence ledger plus its verification status. When a
// signer is configured and the chain is intact, Attestation carries a detached
// ed25519 signature over Head (origin / non-repudiation).
type Report struct {
	Items       []evdom.Evidence   `json:"items"`
	Intact      bool               `json:"intact"`
	Head        string             `json:"head"`
	Verified    int                `json:"verified"` // number of links in the chain
	Error       string             `json:"error,omitempty"`
	Attestation *evdom.Attestation `json:"attestation,omitempty"`
	// Anchored is true when Head carries an external RFC-3161 timestamp (tamper-proof);
	// Timestamp is that token. Both empty/false = tamper-evident + signed only.
	Anchored  bool                  `json:"anchored"`
	Timestamp *ports.TimestampToken `json:"timestamp,omitempty"`
}

// artifactPayload is the canonical sealed content for a captured artifact. The
// blob's sha256 is INSIDE the sealed content, so tampering the stored blob is
// detectable against the chain.
type artifactPayload struct {
	Kind       string `json:"kind"`
	Filename   string `json:"filename,omitempty"`
	Note       string `json:"note,omitempty"`
	BlobSHA256 string `json:"blob_sha256"`
	Size       int    `json:"size"`
	CapturedAt string `json:"captured_at"`
	// ContentType is the server's sniff of the stored bytes at capture (sniffContentType), never
	// the client's filename or MIME header. It is sealed with the blob digest, so a reader can trust
	// it without fetching the blob. Links captured before it existed leave it empty.
	ContentType string `json:"content_type,omitempty"`
}

// sealedContentType returns the payload's sealed content type, or "" when the payload does not
// bind it to the referenced blob (a legacy link, or a payload whose digest disagrees).
func sealedContentType(p artifactPayload, storageRef string) string {
	if p.BlobSHA256 != storageRef || p.Size <= 0 {
		return ""
	}
	return p.ContentType
}

// sniffContentType classifies artifact bytes the way the report's exhibit filter does: it uses
// only the leading bytes, so the sealed value equals what a full read would conclude.
func sniffContentType(data []byte) string {
	return http.DetectContentType(data)
}

// Seal appends one sealed link (kind + canonical content) bound to the chain head.
// Used by SCA scan summaries and recon.
func (s *Service) Seal(ctx context.Context, engagementID shared.ID, kind string, content []byte, createdBy string) (evdom.Evidence, error) {
	return s.sealRef(ctx, engagementID, kind, content, "", createdBy)
}

// ReservedLookupError identifies a failed read before an append was attempted.
type ReservedLookupError struct{ error }

func (e ReservedLookupError) Unwrap() error { return e.error }

// SealWithID appends a general evidence link with a caller-reserved identity, making
// commit-ambiguous queue retries idempotent without weakening the engagement's linear chain.
//
// Matching is FIRST-COMMIT-AUTHORITATIVE, not byte-exact (exactContent=false): a redelivery under
// the same reserved id/kind/ref/creator returns the already-sealed link even if its content differs.
// This is deliberate for queued work whose payload may legitimately vary across a retry (e.g. a scan
// re-run whose AI-triage telemetry differs) while the sealed, finding-linked evidence must stay
// byte-stable to the first commit. Callers that need a divergent redelivery to fail closed instead
// must seal with byte-exact reservation (see appendReserved's exactContent path).
func (s *Service) SealWithID(ctx context.Context, evidenceID, engagementID shared.ID, kind string, content []byte, createdBy string) (evdom.Evidence, error) {
	return s.sealRefWithID(ctx, evidenceID, engagementID, "", kind, content, "", createdBy, false)
}

// SealForFinding appends one sealed link bound to the chain head with a
// FindingID link. Used by the promotion service to seal finding-linked
// promotion application evidence.
func (s *Service) SealForFinding(ctx context.Context, engagementID, findingID shared.ID, kind string, content []byte, createdBy string) (evdom.Evidence, error) {
	return s.sealRefForFinding(ctx, engagementID, findingID, kind, content, "", createdBy)
}

// LookupSealedForFinding returns the most recent sealed evidence link of the
// given kind for the specified finding, or (zero, false, nil) if none exists.
// Delegates to the underlying store.
// LookupSealedByID returns a sealed evidence link by stable ID.
func (s *Service) LookupSealedByID(ctx context.Context, engagementID, evidenceID shared.ID) (evdom.Evidence, bool, error) {
	if lookup, ok := s.store.(ports.EvidenceLookup); ok {
		return lookup.LookupSealedByID(ctx, engagementID, evidenceID)
	}
	items, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return evdom.Evidence{}, false, fmt.Errorf("list evidence: %w", err)
	}
	for _, item := range items {
		if item.ID == evidenceID {
			return item, true, nil
		}
	}
	return evdom.Evidence{}, false, nil
}

// LookupAttestedByID verifies the complete chain before returning one link and the
// detached signature over the current chain head. Callers must pin Attestation.PublicKey.
func (s *Service) LookupAttestedByID(ctx context.Context, engagementID, evidenceID shared.ID) (evdom.Evidence, *evdom.Attestation, bool, error) {
	rep, err := s.Verify(ctx, engagementID)
	if err != nil {
		return evdom.Evidence{}, nil, false, err
	}
	if !rep.Intact {
		return evdom.Evidence{}, nil, false, fmt.Errorf("%w: %s", evdom.ErrChainBroken, rep.Error)
	}
	for _, item := range rep.Items {
		if item.ID == evidenceID {
			return item, rep.Attestation, true, nil
		}
	}
	return evdom.Evidence{}, rep.Attestation, false, nil
}

// appendReserved appends a deterministic reserved evidence ID exactly once.
// A retry compares the existing complete payload before accepting it; a
// conflicting reuse fails closed without adding another chain link.
func reservedEvidenceMatches(existing, requested evdom.Evidence, exactContent bool) bool {
	return existing.FindingID == requested.FindingID &&
		existing.Kind == requested.Kind &&
		(!exactContent || string(existing.Content) == string(requested.Content)) &&
		existing.StorageRef == requested.StorageRef &&
		existing.CreatedBy == requested.CreatedBy
}

func (s *Service) appendReserved(ctx context.Context, link evdom.Evidence, matches func(evdom.Evidence) bool) (evdom.Evidence, bool, error) {
	if existing, found, err := s.LookupSealedByID(ctx, link.EngagementID, link.ID); err != nil {
		return evdom.Evidence{}, false, ReservedLookupError{err}
	} else if found {
		if matches(existing) {
			return existing, false, nil
		}
		return evdom.Evidence{}, false, fmt.Errorf("evidence id %s conflicts: %w", link.ID, shared.ErrConflict)
	}
	if err := s.store.Append(ctx, []evdom.Evidence{link}); err != nil {
		if errors.Is(err, shared.ErrConflict) {
			existing, found, lookupErr := s.LookupSealedByID(ctx, link.EngagementID, link.ID)
			if lookupErr != nil {
				return evdom.Evidence{}, false, fmt.Errorf("read reserved evidence after conflict: %w", lookupErr)
			}
			if found {
				if matches(existing) {
					return existing, false, nil
				}
				return evdom.Evidence{}, false, fmt.Errorf("evidence id %s conflicts: %w", link.ID, shared.ErrConflict)
			}
		}
		return evdom.Evidence{}, false, fmt.Errorf("append evidence: %w", err)
	}
	s.anchorSealedHead(ctx, link.EngagementID, link.Hash)
	return link, true, nil
}

// SealForFindingWithID appends a finding-linked evidence link with its caller-
// reserved stable ID. It is used only by crash-recoverable application flows.
func (s *Service) SealForFindingWithID(ctx context.Context, evidenceID, engagementID, findingID shared.ID, kind string, content []byte, storageRef, createdBy string) (evdom.Evidence, error) {
	return s.sealRefWithID(ctx, evidenceID, engagementID, findingID, kind, content, storageRef, createdBy, true)
}

// sealOnceContext domain-separates the deterministic reserved id an idempotency-keyed seal derives, so
// the same (engagement, kind, key) never collides with a caller-chosen reserved id or another kind.
const sealOnceContext = "synapse-evidence-seal-once:v1"

// SealOnce appends one sealed link IDEMPOTENTLY on (engagementID, kind, idempotencyKey): it derives a
// deterministic reserved evidence id from those three and seals exactly once, so a retry after a crash
// between the seal and a caller's projection write returns the FIRST link and appends nothing.
func (s *Service) SealOnce(ctx context.Context, engagementID shared.ID, kind, idempotencyKey string, content []byte, createdBy string) (evdom.Evidence, error) {
	if engagementID.IsZero() {
		return evdom.Evidence{}, fmt.Errorf("%w: seal-once needs an engagement", shared.ErrValidation)
	}
	if kind == "" || idempotencyKey == "" {
		return evdom.Evidence{}, fmt.Errorf("%w: seal-once needs a kind and an idempotency key", shared.ErrValidation)
	}
	return s.sealRefWithID(ctx, sealOnceID(engagementID, kind, idempotencyKey), engagementID, "", kind, content, "", createdBy, true)
}

func sealOnceID(engagementID shared.ID, kind, idempotencyKey string) shared.ID {
	h := sha256.New()
	var lenbuf [8]byte
	write := func(str string) {
		binary.BigEndian.PutUint64(lenbuf[:], uint64(len(str)))
		h.Write(lenbuf[:])
		h.Write([]byte(str))
	}
	write(sealOnceContext)
	write(engagementID.String())
	write(kind)
	write(idempotencyKey)
	return shared.ID(hex.EncodeToString(h.Sum(nil)))
}

func retryableHeadConflict(err error) bool {
	return errors.Is(err, shared.ErrConflict) && !errors.Is(err, evdom.ErrIDInUse)
}

func (s *Service) sealRefWithID(ctx context.Context, evidenceID, engagementID, findingID shared.ID, kind string, content []byte, storageRef, createdBy string, exactContent bool) (evdom.Evidence, error) {
	requested := evdom.Evidence{FindingID: findingID, Kind: kind, Content: content, StorageRef: storageRef, CreatedBy: createdBy}
	ev, _, err := s.sealReserved(ctx, evidenceID, engagementID, findingID, kind, content, storageRef, createdBy, func(existing evdom.Evidence) bool {
		return reservedEvidenceMatches(existing, requested, exactContent)
	})
	return ev, err
}

// sealReserved appends one link under a caller-reserved id, re-chaining on head contention.
// matches decides whether an already-committed link under that id is the same operation; it
// reports created=false when it returns that existing link and appends nothing.
func (s *Service) sealReserved(ctx context.Context, evidenceID, engagementID, findingID shared.ID, kind string, content []byte, storageRef, createdBy string, matches func(evdom.Evidence) bool) (evdom.Evidence, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return evdom.Evidence{}, false, err
		}
		if existing, found, err := s.LookupSealedByID(ctx, engagementID, evidenceID); err != nil {
			return evdom.Evidence{}, false, ReservedLookupError{err}
		} else if found {
			if matches(existing) {
				return existing, false, nil
			}
			return evdom.Evidence{}, false, fmt.Errorf("evidence id %s conflicts: %w", evidenceID, shared.ErrConflict)
		}
		prev, err := s.store.Head(ctx, engagementID)
		if err != nil {
			return evdom.Evidence{}, false, ReservedLookupError{fmt.Errorf("evidence head: %w", err)}
		}
		link := evdom.Evidence{ID: evidenceID, EngagementID: engagementID, FindingID: findingID, Kind: kind, Content: content, StorageRef: storageRef, PreviousHash: prev, CreatedBy: createdBy, CreatedAt: s.clock.Now()}.Seal()
		ev, created, err := s.appendReserved(ctx, link, matches)
		if err == nil {
			return ev, created, nil
		}
		var lookup ReservedLookupError
		if !retryableHeadConflict(err) || errors.As(err, &lookup) {
			return evdom.Evidence{}, false, err
		}
		select {
		case <-ctx.Done():
			return evdom.Evidence{}, false, ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

func (s *Service) sealRefForFinding(ctx context.Context, engagementID, findingID shared.ID, kind string, content []byte, storageRef, createdBy string) (evdom.Evidence, error) {
	for {
		if err := ctx.Err(); err != nil {
			return evdom.Evidence{}, err
		}
		prev, err := s.store.Head(ctx, engagementID)
		if err != nil {
			return evdom.Evidence{}, fmt.Errorf("evidence head: %w", err)
		}
		link := evdom.Evidence{
			ID:           s.ids.NewID(),
			EngagementID: engagementID,
			FindingID:    findingID,
			Kind:         kind,
			Content:      content,
			StorageRef:   storageRef,
			PreviousHash: prev,
			CreatedBy:    createdBy,
			CreatedAt:    s.clock.Now(),
		}.Seal()
		err = s.store.Append(ctx, []evdom.Evidence{link})
		if err == nil {
			s.anchorSealedHead(ctx, engagementID, link.Hash)
			return link, nil
		}
		if !retryableHeadConflict(err) {
			return evdom.Evidence{}, fmt.Errorf("append evidence: %w", err)
		}
		select {
		case <-ctx.Done():
			return evdom.Evidence{}, ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}

func (s *Service) sealRef(ctx context.Context, engagementID shared.ID, kind string, content []byte, storageRef, createdBy string) (evdom.Evidence, error) {
	// Concurrency-safe append: two writers (e.g. the API + the worker) sealing to
	// the same engagement chain can both read the same head and FORK it. The store enforces
	// one child per parent (unique engagement+previous_hash → ErrConflict); on conflict we
	// re-read the now-advanced head and re-chain, so the chain stays strictly linear under
	// multi-writer contention – never a forked (corrupt) custody chain.
	const maxAttempts = 16
	for attempt := 0; ; attempt++ {
		prev, err := s.store.Head(ctx, engagementID)
		if err != nil {
			// Never fork the append-only chain with an empty previous_hash on a transient
			// Head failure – fail the seal instead.
			return evdom.Evidence{}, fmt.Errorf("evidence head: %w", err)
		}
		link := evdom.Evidence{
			ID:           s.ids.NewID(),
			EngagementID: engagementID,
			Kind:         kind,
			Content:      content,
			StorageRef:   storageRef,
			PreviousHash: prev,
			CreatedBy:    createdBy,
			CreatedAt:    s.clock.Now(),
		}.Seal()
		err = s.store.Append(ctx, []evdom.Evidence{link})
		if err == nil {
			// Retain (externally anchor) the freshly-sealed head so out-of-band tail-truncation
			// detection covers EVERY writer's heads – recon, SCA, manual capture, agent – not
			// just paths that later call Verify. Best-effort + bounded; no-op without a TSA.
			s.anchorSealedHead(ctx, engagementID, link.Hash)
			return link, nil
		}
		if retryableHeadConflict(err) && attempt < maxAttempts {
			continue // another writer linked this head first – re-read + re-chain
		}
		return evdom.Evidence{}, fmt.Errorf("append evidence: %w", err)
	}
}

// CaptureArtifact stores a binary artifact content-addressed in the blob store and
// seals an evidence link referencing it by sha256, then audits the capture. The
// engagement owns the chain; kind tags the evidence (screenshot|http|terminal_log|…).
func (s *Service) CaptureArtifact(ctx context.Context, engagementID shared.ID, actor, kind, filename string, data []byte, note string) (evdom.Evidence, error) {
	if s.blobs == nil {
		return evdom.Evidence{}, fmt.Errorf("%w: artifact storage is not configured", shared.ErrValidation)
	}
	if len(data) == 0 {
		return evdom.Evidence{}, fmt.Errorf("%w: artifact is empty", shared.ErrValidation)
	}
	sum := sha256.Sum256(data)
	blobSHA := hex.EncodeToString(sum[:])
	if err := s.blobs.Put(ctx, blobSHA, data); err != nil {
		return evdom.Evidence{}, fmt.Errorf("store artifact: %w", err)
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
		return evdom.Evidence{}, fmt.Errorf("marshal artifact payload: %w", err)
	}
	link, err := s.sealRef(ctx, engagementID, kind, payload, blobSHA, actor)
	if err != nil {
		return evdom.Evidence{}, err
	}
	if err := s.audit.Record(ctx, ports.AuditEntry{
		Actor:    actor,
		Action:   "evidence.captured",
		Target:   engagementID.String(),
		Metadata: map[string]string{"engagement": engagementID.String(), "kind": kind, "blob_sha256": blobSHA},
		At:       s.clock.Now(),
	}); err != nil {
		s.logger().Error("evidence capture not audited", "engagement", engagementID.String(), "err", err)
	}
	return link, nil
}

// Verify lists the chain, verifies it, and on a mismatch records an append-only
// tamper ALERT before returning Intact=false. This is the single
// verify-on-read path used by the API and before any report is produced.
func (s *Service) Verify(ctx context.Context, engagementID shared.ID) (Report, error) {
	items, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return Report{}, fmt.Errorf("list evidence: %w", err)
	}
	rep := Report{Items: items, Verified: len(items), Intact: true}
	if len(items) > 0 {
		rep.Head = items[len(items)-1].Hash
	}
	if err := evdom.VerifyChain(items); err != nil {
		rep.Intact = false
		rep.Error = err.Error()
		s.alertTampered(ctx, engagementID, rep.Head, "chain_invalid")
		return rep, nil
	}
	// Out-of-band TAIL-TRUNCATION detection: the append-only trigger (migration 0033)
	// blocks an in-band DELETE, but a superuser who disables the trigger could delete the tail –
	// and VerifyChain on the shortened-but-still-linear chain would pass. Every sealed head is
	// anchored, so its hash is RETAINED out-of-band in the timestamp store; if the latest retained
	// head is no longer present in the current chain, links were truncated from the end. Detect it.
	if s.tsStore != nil {
		if retained, ok, herr := s.tsStore.LatestHead(ctx, ChainEvidence, engagementID); herr == nil && ok && retained != "" && !containsHash(items, retained) {
			rep.Intact = false
			rep.Error = "tail-truncation detected: a retained (externally-anchored) head is missing from the chain"
			s.alertTampered(ctx, engagementID, rep.Head, "tail_truncation")
			return rep, nil
		}
	}
	// Attest the verified head: a deterministic signature proving this chain
	// originated here. Only on an intact, non-empty chain – never sign a broken or
	// empty head. A signing failure is non-fatal: integrity still holds, so the
	// report is returned without an attestation rather than failing the read.
	if s.signer != nil && rep.Head != "" {
		att, err := s.signer.Sign(ctx, rep.Head)
		if err != nil {
			s.logger().Error("evidence head not attested", "engagement", engagementID.String(), "err", err)
		} else {
			rep.Attestation = &att
		}
	}
	// External anchor: attach an RFC-3161 timestamp over the verified head,
	// out-of-band so report bytes are unchanged. Best-effort + bounded.
	s.anchorHead(ctx, ChainEvidence, engagementID, &rep)
	return rep, nil
}

// VerifyChainError is the error-shaped view of Verify for callers that only need a go/no-go: it runs the
// same verify-on-read path and returns a non-nil error WRAPPING evdom.ErrChainBroken when the chain is
// not intact (a tampered chain or a detected tail-truncation), nil when intact. Verify itself signals a
// broken chain via Report.Intact=false with a NIL error (the error is reserved for I/O), so a bridge that
// forwarded Verify's raw error would report a tampered chain as healthy; this method closes that trap for
// the detection-ledger EvidenceChain bridge (and any other go/no-go caller).
func (s *Service) VerifyChainError(ctx context.Context, engagementID shared.ID) error {
	rep, err := s.Verify(ctx, engagementID)
	if err != nil {
		return err
	}
	if !rep.Intact {
		return fmt.Errorf("%w: %s", evdom.ErrChainBroken, rep.Error)
	}
	return nil
}

// ChainEvidence/ChainAudit name the two custody chains in the out-of-band token store.
const ChainEvidence = "evidence"

// anchorHead attaches an external RFC-3161 timestamp to an intact, non-empty head: it
// first looks for an already-stored token (cheap, the common case), and only if absent
// requests one from the TSA under a bounded timeout and stores it. A missing/slow TSA
// leaves the head pending-anchor (Anchored=false) and never fails the caller – the
// report still succeeds. Exported as AnchorHead for the audit service
// to reuse the same logic over its head.
func (s *Service) anchorHead(ctx context.Context, chain string, engagementID shared.ID, rep *Report) {
	if s.tsStore == nil || !rep.Intact || rep.Head == "" {
		return
	}
	if tok, err := s.tsStore.Get(ctx, chain, engagementID, rep.Head); err == nil && tok != nil {
		rep.Timestamp, rep.Anchored = tok, true
		return
	}
	if s.tsa == nil {
		return // a store but no authority can only attach already-anchored tokens
	}
	actx, cancel := context.WithTimeout(ctx, anchorTimeout)
	defer cancel()
	tok, err := s.tsa.Timestamp(actx, []byte(rep.Head))
	if err != nil {
		s.logger().Warn("evidence head not externally anchored (pending)", "engagement", engagementID.String(), "err", err)
		return
	}
	if err := s.tsStore.Put(ctx, chain, engagementID, rep.Head, tok); err != nil {
		s.logger().Error("evidence timestamp not stored", "engagement", engagementID.String(), "err", err)
	}
	rep.Timestamp, rep.Anchored = &tok, true
}

// anchorSealedHead externally timestamps (RFC-3161) a freshly-sealed head so it is RETAINED
// out-of-band in the token store – the basis for tail-truncation detection over EVERY writer's
// heads, not only paths that later call Verify. Best-effort + bounded; a no-op when no TSA is
// configured (the in-band 0033 append-only trigger still applies) and never fails the seal.
func (s *Service) anchorSealedHead(ctx context.Context, engagementID shared.ID, head string) {
	if s.tsa == nil || s.tsStore == nil || head == "" {
		return
	}
	if deferred, ok := ctx.Value(deferredAnchorsKey{}).(*deferredAnchors); ok {
		deferred.add(s, engagementID, head)
		return
	}
	actx, cancel := context.WithTimeout(ctx, anchorTimeout)
	defer cancel()
	if tok, err := s.tsStore.Get(actx, ChainEvidence, engagementID, head); err == nil && tok != nil {
		return // already retained
	}
	tok, err := s.tsa.Timestamp(actx, []byte(head))
	if err != nil {
		s.logger().Warn("sealed head not externally anchored (pending)", "engagement", engagementID.String(), "err", err)
		return
	}
	if err := s.tsStore.Put(actx, ChainEvidence, engagementID, head, tok); err != nil {
		s.logger().Error("sealed head timestamp not stored", "engagement", engagementID.String(), "err", err)
	}
}

// containsHash reports whether any chain item carries the given head hash – used by
// tail-truncation detection to confirm a retained (anchored) head is still present.
func containsHash(items []evdom.Evidence, h string) bool {
	for i := range items {
		if items[i].Hash == h {
			return true
		}
	}
	return false
}

// List returns the engagement's chain (oldest first) for the timeline.
func (s *Service) List(ctx context.Context, engagementID shared.ID) ([]evdom.Evidence, error) {
	return s.store.ListByEngagement(ctx, engagementID)
}

// Get returns one evidence item only when it belongs to engagementID.
func (s *Service) Get(ctx context.Context, engagementID, evidenceID shared.ID) (evdom.Evidence, error) {
	items, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return evdom.Evidence{}, fmt.Errorf("list evidence: %w", err)
	}
	for _, item := range items {
		if item.ID == evidenceID {
			return item, nil
		}
	}
	return evdom.Evidence{}, fmt.Errorf("evidence %s: %w", evidenceID, shared.ErrNotFound)
}

var _ ports.ReportEvidenceProvider = (*Service)(nil)

// ListArtifacts returns the captured binary artifacts in the engagement's chain
// (oldest first), parsed from their sealed payloads – for the report's evidence
// exhibits. Only links sealed on this instance that reference an out-of-line blob
// (StorageRef set) are artifacts; sealed scan/summary links and imported links are skipped.
func (s *Service) ListArtifacts(ctx context.Context, engagementID shared.ID) ([]ports.EvidenceArtifact, error) {
	items, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", err)
	}
	return artifactMetadata(items), nil
}

func artifactMetadata(items []evdom.Evidence) []ports.EvidenceArtifact {
	var out []ports.EvidenceArtifact
	for _, it := range items {
		// An imported link's blob is not served (ArtifactForEngagement), so it is not an exhibit either:
		// listing it would make every consumer fail to read it.
		if it.StorageRef == "" || it.Imported {
			continue
		}
		var p artifactPayload
		if err := json.Unmarshal(it.Content, &p); err != nil {
			continue // tolerate a non-artifact payload that happens to carry a ref
		}
		out = append(out, ports.EvidenceArtifact{
			Kind:     p.Kind,
			Filename: p.Filename,
			Note:     p.Note,
			SHA256:   it.StorageRef,
			Size:     p.Size,
			// Trust the sealed type only when the payload names the same blob the link references.
			ContentType: sealedContentType(p, it.StorageRef),
		})
	}
	return out
}

// ArtifactBytes returns a captured artifact's bytes, engagement-scoped and
// re-verified against its sha (the vault's tamper-checked read path).
func (s *Service) ArtifactBytes(ctx context.Context, engagementID shared.ID, sha256hex string) ([]byte, error) {
	return s.ArtifactForEngagement(ctx, engagementID, sha256hex)
}

// ImportVerified re-verifies a hash chain and, only if it is intact, appends it verbatim (hashes +
// content preserved) to the ledger. Used by engagement import: a bundle whose chain does not verify is
// rejected before any write, so a tampered chain can never be materialized. Callers may remap
// EngagementID and ID first, which the hash does not cover. FindingID IS covered: a caller that remaps
// it must first copy the sealed value into SealedFindingID, which the hash then binds instead.
func (s *Service) ImportVerified(ctx context.Context, items []evdom.Evidence) error {
	if err := evdom.VerifyChain(items); err != nil {
		return fmt.Errorf("%w: imported evidence chain failed verification – import rejected", shared.ErrValidation)
	}
	if len(items) == 0 {
		return nil
	}
	// Import only into an engagement with NO existing chain (audit): the imported chain
	// carries its own genesis (previous_hash=""), so merging it onto a non-empty chain would
	// create two genesis links – which the fork-guard (unique engagement+previous_hash)
	// rejects on Postgres AND the in-memory guard rejects too. Check upfront for a CLEAR
	// error rather than a generic append conflict; re-basing isn't an option (it would
	// change previous_hash and break the verified seals).
	head, err := s.store.Head(ctx, items[0].EngagementID)
	if err != nil {
		return fmt.Errorf("evidence head: %w", err)
	}
	if head != "" {
		return fmt.Errorf("%w: cannot import an evidence chain onto an engagement that already has evidence", shared.ErrConflict)
	}
	imported := make([]evdom.Evidence, len(items))
	for i, it := range items {
		it.Imported = true
		imported[i] = it
	}
	if err := s.store.Append(ctx, imported); err != nil {
		return fmt.Errorf("append imported evidence: %w", err)
	}
	return nil
}

// ArtifactForEngagement returns a captured artifact's bytes – but ONLY if a link sealed
// on this instance in that engagement's chain references the blob; an imported link does not count. This scopes reads to the
// engagement (no cross-engagement custody leak) and closes the existence oracle a
// global-by-sha lookup would expose. The sha must be a 64-char lowercase hex
// digest; the bytes are re-verified against it on read (tamper check).
func (s *Service) ArtifactForEngagement(ctx context.Context, engagementID shared.ID, sha256hex string) ([]byte, error) {
	if s.blobs == nil {
		return nil, fmt.Errorf("%w: artifact storage is not configured", shared.ErrValidation)
	}
	if !isSHA256Hex(sha256hex) {
		return nil, fmt.Errorf("%w: artifact id must be a sha256 hex digest", shared.ErrValidation)
	}
	items, err := s.store.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", err)
	}
	// Only a link sealed on this instance counts. Blobs share one content-addressed namespace across
	// tenants, and an imported link's StorageRef was chosen by the bundle's author, so it could name an
	// artifact another tenant captured.
	referenced := false
	for _, it := range items {
		if it.StorageRef == sha256hex && !it.Imported {
			referenced = true
			break
		}
	}
	if !referenced {
		return nil, fmt.Errorf("%w: artifact is not in this engagement's chain", shared.ErrNotFound)
	}
	return s.readArtifact(ctx, sha256hex)
}

// Both the standalone and snapshot paths establish membership before fetching bytes.
func (s *Service) readArtifact(ctx context.Context, sha256hex string) ([]byte, error) {
	data, err := s.blobs.Get(ctx, sha256hex)
	if err != nil {
		return nil, fmt.Errorf("get artifact: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != sha256hex {
		return nil, fmt.Errorf("%w: artifact bytes do not match their hash (tampered)", evdom.ErrChainBroken)
	}
	return data, nil
}

// isSHA256Hex reports whether s is exactly 64 lowercase hex chars.
func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// alertTampered records the tamper alert and its mandatory notification from an
// independent short transaction. A failed alert never changes the verification
// result: callers still receive an unreportable broken-chain result.
func (s *Service) alertTampered(ctx context.Context, engagementID shared.ID, observedChain, reasonCode string) {
	if engagementID.IsZero() {
		s.logger().Error("evidence tamper alert lacks engagement", "reason_code", reasonCode)
		return
	}
	occurredAt := s.clock.Now().UTC()
	if s.notifications == nil {
		if err := s.recordTamperAudit(ctx, engagementID, observedChain, reasonCode, occurredAt); err != nil {
			s.logger().Error("evidence tamper alert not recorded", "engagement", engagementID.String(), "reason_code", reasonCode, "operation", "audit_append_failed")
		}
		return
	}
	tenant, ok := shared.TenantFrom(ctx)
	if !ok || tenant.IsZero() {
		s.logger().Error("evidence tamper alert lacks tenant", "engagement", engagementID.String(), "reason_code", reasonCode)
		s.recordTamperAuditFallback(ctx, engagementID, observedChain, reasonCode, occurredAt)
		return
	}
	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.notificationTx.RunIndependent(alertCtx, tenant, func(txCtx context.Context) error {
		if err := s.appendChainBroken(txCtx, tenant, engagementID, observedChain, reasonCode, occurredAt); err != nil {
			return err
		}
		return s.recordTamperAudit(txCtx, engagementID, observedChain, reasonCode, occurredAt)
	}); err != nil {
		// The chain is already broken. Do not replace that custody failure with an
		// alert-delivery error or include untrusted error text in an audit record.
		s.logger().Error("evidence tamper alert not recorded", "engagement", engagementID.String(), "reason_code", reasonCode, "operation", "alert_commit_failed")
		s.recordTamperAuditFallback(ctx, engagementID, observedChain, reasonCode, occurredAt)
	}
}

// Preserve the custody audit when notification facts or the outbox are unavailable.
// A fresh independent transaction keeps the audit outside a failed report transaction;
// First-observation audit recording also recovers an ambiguous alert commit.
func (s *Service) recordTamperAuditFallback(ctx context.Context, engagementID shared.ID, observedChain, reasonCode string, occurredAt time.Time) {
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	record := func(txCtx context.Context) error {
		return s.recordTamperAudit(txCtx, engagementID, observedChain, reasonCode, occurredAt)
	}
	var err error
	if tenant, ok := shared.TenantFrom(ctx); ok && !tenant.IsZero() && s.notificationTx != nil {
		err = s.notificationTx.RunIndependent(auditCtx, tenant, record)
	} else {
		err = record(auditCtx)
	}
	if err != nil {
		s.logger().Error("evidence tamper audit not recorded", "engagement", engagementID.String(), "reason_code", reasonCode, "operation", "audit_append_failed")
	}
}

func (s *Service) recordTamperAudit(ctx context.Context, engagementID shared.ID, observedChain, reasonCode string, occurredAt time.Time) error {
	entry := ports.AuditEntry{
		Actor: "system", Action: "evidence.tampered", Target: engagementID.String(), At: occurredAt,
		Metadata: map[string]string{
			"engagement": engagementID.String(), "reason_code": reasonCode,
			"observed_chain": observedChainFingerprint(observedChain), "idempotency_key": evidenceTamperKey(engagementID, observedChain, reasonCode),
		},
	}
	if tenant, ok := shared.TenantFrom(ctx); ok && !tenant.IsZero() {
		if observer, ok := s.audit.(ports.FirstObservationAuditLogger); ok {
			return observer.RecordFirstObservation(ctx, entry)
		}
	}
	if idempotent, ok := s.audit.(ports.IdempotentAuditLogger); ok {
		return idempotent.RecordOnce(ctx, entry)
	}
	return s.audit.Record(ctx, entry)
}

func (s *Service) appendChainBroken(ctx context.Context, tenant, engagementID shared.ID, observedChain, reasonCode string, occurredAt time.Time) error {
	facts, err := s.notificationFacts.SnapshotNotificationLifecycleFacts(ctx, tenant, engagementID, "system")
	if err != nil {
		return fmt.Errorf("snapshot evidence notification facts: %w", err)
	}
	engagementName := privacy.ScrubURLCredentials(notification.ScrubPersonalText(strings.TrimSpace(facts.EngagementName), 500))
	data := map[string]any{
		"title": "Evidence chain broken", "summary": "Evidence verification failed and reporting is blocked.",
		"engagement_id": engagementID, "evidence_chain_id": engagementID.String(), "reason_code": reasonCode,
		"lead_user_id": facts.LeadUserID.String(),
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode evidence-chain notification data: %w", err)
	}
	record, err := notification.SnapshotSourceRecord(notification.SourceRecord{
		TenantID: tenant, SourceKind: "evidence_chain", SourceID: evidenceTamperKey(engagementID, observedChain, reasonCode),
		EventType: notification.EventEvidenceChainBroken, EngagementID: engagementID, Severity: shared.SeverityCritical,
		OccurredAt: occurredAt, Data: raw, SubjectKind: "evidence_chain", SubjectID: engagementID.String(),
	}, map[string]string{"reason_code": reasonCode, "engagement_name": engagementName})
	if err != nil {
		return fmt.Errorf("snapshot evidence-chain notification: %w", err)
	}
	if err := s.notifications.Append(ctx, record); err != nil {
		return fmt.Errorf("append evidence-chain notification: %w", err)
	}
	return nil
}

func evidenceTamperKey(engagementID shared.ID, observedChain, reasonCode string) string {
	return "evidence-chain:" + engagementID.String() + ":" + observedChainFingerprint(observedChain) + ":" + reasonCode
}

func observedChainFingerprint(observedChain string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(observedChain)))
	return hex.EncodeToString(sum[:])
}
