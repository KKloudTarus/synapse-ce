package ports

import (
	"context"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
)

// DeliverySendResult is what one peer's send of one batch returned from its ingress.
type DeliverySendResult struct {
	Outcome deliverytrial.Outcome
	// RetryAfter is the wait the ingress asked for on a refusal. Zero when it named none.
	RetryAfter time.Duration
	// Detail keeps the recorded reason for a failed send, such as a transport error.
	Detail string
}

// DeliverySender sends one batch of event identities for one enrolled peer through the ingress
// the trial arm assigns to that peer. A dedicated arm gives each peer its own ingress; a shared
// arm routes every peer through one ingress to the same backend.
type DeliverySender interface {
	Send(ctx context.Context, client string, eventIDs []string) (DeliverySendResult, error)
}

// DeliveryArrangement opens the ingress senders for one trial arm and closes them afterwards.
// It is the boundary between the trial runner and the transport, so the runner records the same
// evidence whether the ingress is an in-process fake or a live deployment.
type DeliveryArrangement interface {
	Open(ctx context.Context, arm deliverytrial.Arm, clients []string) (DeliverySender, error)
	Close(ctx context.Context) error
}

// DeliveryStoreReader reads the event identities the backend store holds for a trial's clients,
// with the time each was written. The runner reads it once, after the drain deadline.
type DeliveryStoreReader interface {
	StoredEvents(ctx context.Context, clients []string) ([]deliverytrial.StoredEvent, error)
}

// DeliveryClock is the time source of a trial. A live run uses the wall clock; an offline run
// uses a virtual clock so the same protocol always records the same evidence.
type DeliveryClock interface {
	Now() time.Time
	// WaitUntil blocks until t or until ctx is done.
	WaitUntil(ctx context.Context, t time.Time) error
}
