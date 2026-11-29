// Package identitycompose builds the identity maintenance the API and the control worker share (#1559
// section 4). The writer heartbeat is per replica of the writing app and stays with it; cleanup and
// retained security delivery are global obligations, run by one owner.
package identitycompose

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/identityrecovery"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Interval is how often each maintenance pass runs.
const Interval = time.Minute

// Maintenance holds the identity store and recovery service both tasks use.
type Maintenance struct {
	// cleanupNext and alertNext are where each task's next pass starts in the tenant list, so a pass cut
	// short by its bound does not leave the same tenants unreached every time. Each task keeps its own:
	// two passes advancing one shared offset can cancel each other out.
	cleanupNext      atomic.Int64
	alertNext        atomic.Int64
	cfg              config.Config
	store            *postgres.IdentityFoundationStore
	recovery         *identityrecovery.Service
	mailerConfigured bool
	clock            ports.Clock
	ids              ports.IDGenerator
	log              *slog.Logger
}

// New builds the identity maintenance over pool. sender may be nil; recovery alerts are delivered only
// when SMTP is configured.
func New(cfg config.Config, pool *pgxpool.Pool, sender *notificationsender.Sender, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (*Maintenance, error) {
	if pool == nil {
		return nil, fmt.Errorf("%w: identity maintenance needs PostgreSQL", shared.ErrValidation)
	}
	store, err := postgres.NewIdentityFoundationStore(pool)
	if err != nil {
		return nil, fmt.Errorf("identity maintenance store: %w", err)
	}
	recovery, err := identityrecovery.NewService(store, clock, ids)
	if err != nil {
		return nil, fmt.Errorf("identity recovery service: %w", err)
	}
	mailerConfigured := sender != nil && cfg.NotificationSMTPHost != "" && cfg.NotificationSMTPFrom != ""
	if mailerConfigured {
		recovery.SetAlertMailer(sender)
	}
	return &Maintenance{cfg: cfg, store: store, recovery: recovery, mailerConfigured: mailerConfigured, clock: clock, ids: ids, log: log}, nil
}

// HeartbeatTask records, every Interval and independently per tenant, that this replica of the writing
// app is alive, so a slow tenant cannot delay another's writer liveness evidence. It runs on every
// replica of the app that writes identity data and returns when ctx ends.
func (m *Maintenance) HeartbeatTask() func(context.Context) {
	tenants := append([]string{}, m.cfg.IdentityCutoverReadTenants...)
	defaultTenant := shared.TenantOrDefault(shared.ID(m.cfg.OIDCTenantID)).String()
	found := false
	for _, t := range tenants {
		if t == defaultTenant {
			found = true
		}
	}
	if !found {
		tenants = append(tenants, defaultTenant)
	}
	instance := m.ids.NewID().String()
	return func(ctx context.Context) {
		var wait sync.WaitGroup
		for _, tenant := range tenants {
			wait.Add(1)
			go func(tenant string) {
				defer wait.Done()
				periodic(ctx, Interval, func() {
					bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
					defer cancel()
					generation := "legacy:" + buildinfo.App()
					if m.cfg.IdentityCutoverMutationForTenant(tenant) {
						generation = "shared-authentication:" + buildinfo.App()
					}
					if err := m.store.RecordCutoverWriterHeartbeat(bounded, shared.ID(tenant), generation, instance, m.clock.Now().UTC()); err != nil && ctx.Err() == nil {
						m.log.Warn("identity writer heartbeat failed", "tenant_id", tenant)
					}
				})
			}(tenant)
		}
		wait.Wait()
	}
}

// tenantConcurrency bounds how many tenants one maintenance pass works on at once, so one slow tenant
// (a stuck lock, a hung mail relay) delays only its own slot.
const tenantConcurrency = 4

// CleanupTask expires identity authorizations and enterprise session retries for every tenant, every
// Interval, until ctx ends. It is database work only; alert delivery runs as its own task so a slow mail
// relay cannot delay it.
func (m *Maintenance) CleanupTask() func(context.Context) {
	return func(ctx context.Context) {
		periodic(ctx, Interval, func() {
			m.eachTenant(ctx, &m.cleanupNext, func(bounded context.Context, tenant shared.ID) {
				if _, err := m.store.CleanupIdentityAuthorizations(bounded, tenant, m.clock.Now().UTC(), 100); err != nil && ctx.Err() == nil {
					m.log.Warn("identity authorization cleanup failed", "tenant_id", tenant)
				}
				if _, err := m.store.CleanupEnterpriseSessionRetries(bounded, tenant, m.clock.Now().UTC(), 100); err != nil && ctx.Err() == nil {
					m.log.Warn("identity session retry cleanup failed", "tenant_id", tenant)
				}
			})
		})
	}
}

// AlertTask delivers retained recovery alerts for every tenant, every Interval, until ctx ends. Without
// SMTP it returns nil: the alerts stay retained until a process with a mailer delivers them.
func (m *Maintenance) AlertTask() func(context.Context) {
	if !m.mailerConfigured {
		return nil
	}
	return func(ctx context.Context) {
		periodic(ctx, Interval, func() {
			m.eachTenant(ctx, &m.alertNext, func(bounded context.Context, tenant shared.ID) {
				if err := m.recovery.DeliverAlerts(bounded, tenant, 100); err != nil && ctx.Err() == nil {
					m.log.Warn("identity recovery alert delivery remains pending", "tenant_id", tenant)
				}
			})
		})
	}
}

// MailerConfigured reports whether this process can deliver recovery alerts.
func (m *Maintenance) MailerConfigured() bool { return m.mailerConfigured }

// eachTenant runs fn for every maintenance tenant on at most tenantConcurrency goroutines, each call
// bounded by 20s. The pass as a whole ends by the next Interval, so a pass never stacks on the next one.
func (m *Maintenance) eachTenant(ctx context.Context, next *atomic.Int64, fn func(context.Context, shared.ID)) {
	passTenants(ctx, next, m.store.IdentityMaintenanceTenants, func() {
		if ctx.Err() == nil {
			m.log.Warn("identity maintenance tenant enumeration failed")
		}
	}, Interval, 20*time.Second, fn)
}

// passTenants runs one pass bounded by passBound: it lists the tenants, starts at *next, runs fn over
// them tenantConcurrency at a time with perTenant each, and advances *next by how many it started.
func passTenants(ctx context.Context, next *atomic.Int64, list func(context.Context) ([]shared.ID, error), listFailed func(), passBound, perTenant time.Duration, fn func(context.Context, shared.ID)) {
	passCtx, cancel := context.WithTimeout(ctx, passBound)
	defer cancel()
	tenants, err := list(passCtx)
	if err != nil {
		listFailed()
		return
	}
	started := forTenants(passCtx, rotate(tenants, next.Load()), tenantConcurrency, perTenant, fn)
	next.Add(int64(started))
}

// rotate returns tenants starting at offset modulo their count.
func rotate(tenants []shared.ID, offset int64) []shared.ID {
	if len(tenants) == 0 {
		return tenants
	}
	i := int(offset % int64(len(tenants)))
	return append(append([]shared.ID{}, tenants[i:]...), tenants[:i]...)
}

// forTenants runs fn for each tenant on at most limit goroutines, each call bounded by perTenant, and
// stops starting new ones when ctx ends. It returns how many it started, once every one has returned.
func forTenants(ctx context.Context, tenants []shared.ID, limit int, perTenant time.Duration, fn func(context.Context, shared.ID)) int {
	slots := make(chan struct{}, limit)
	var wait sync.WaitGroup
	defer wait.Wait()
	started := 0
	for _, tenant := range tenants {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return started
		}
		if ctx.Err() != nil {
			<-slots
			return started
		}
		started++
		wait.Add(1)
		go func(tenant shared.ID) {
			defer wait.Done()
			defer func() { <-slots }()
			bounded, cancel := context.WithTimeout(ctx, perTenant)
			defer cancel()
			fn(bounded, tenant)
		}(tenant)
	}
	return started
}

// periodic runs fn now and then every interval until ctx ends.
func periodic(ctx context.Context, interval time.Duration, fn func()) {
	if ctx.Err() != nil {
		return
	}
	fn()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn()
		}
	}
}
