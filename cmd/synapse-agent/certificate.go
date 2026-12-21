package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
)

func runCertificateCommand(ctx context.Context, cfg config, out io.Writer) error {
	if cfg.certificateStatus && cfg.renewCertificate || cfg.once {
		return errors.New("select just one of -certificate-status, -renew-certificate, or -once")
	}
	store := fleetclient.NewCredentialStore(cfg.stateDir)
	if cfg.renewCertificate {
		status, err := fleetclient.New(cfg.baseURL, 30*time.Second).RenewCertificate(ctx, store)
		if err != nil {
			if !status.NotAfter.IsZero() {
				_, _ = fmt.Fprintln(out, certificateValidity(status, time.Now()))
			}
			return fmt.Errorf("renewal incomplete: %w", err)
		}
		if status.CleanupOnly {
			_, err = fmt.Fprintf(out, "previous installation cleanup complete, expiry unchanged, %s, run -renew-certificate again to extend validity\n", certificateValidity(status, time.Now()))
			return err
		}
		_, err = fmt.Fprintf(out, "renewal complete, %s, restart the agent and verify its heartbeat\n", certificateValidity(status, time.Now()))
		return err
	}
	status, err := store.CertificateStatus()
	now := time.Now()
	if err != nil {
		if !status.NotAfter.IsZero() {
			_, _ = fmt.Fprintln(out, certificateValidity(status, now))
		}
		return err
	}
	message := certificateMessage(status, now)
	if status.Pending || now.Before(status.NotBefore) || !now.Before(status.NotAfter) {
		return errors.New(message)
	}
	_, err = fmt.Fprintln(out, message)
	return err
}

func certificateValidity(status fleetclient.CertificateStatus, now time.Time) string {
	remaining := max(status.NotAfter.Sub(now).Truncate(time.Second), 0)
	return fmt.Sprintf("expires=%s remaining=%s", status.NotAfter.UTC().Format(time.RFC3339), remaining)
}

func certificateMessage(status fleetclient.CertificateStatus, now time.Time) string {
	validity := certificateValidity(status, now)
	switch {
	case status.Pending:
		return validity + " renewal pending, keep the service stopped and retry -renew-certificate with the same fleet URL"
	case now.Before(status.NotBefore):
		return validity + " not yet valid, check the host clock"
	case !now.Before(status.NotAfter):
		return validity + " expired, operator intervention required to restore the fleet identity"
	case status.CleanupOnly:
		return validity + " certificate installed, stop the service and run -renew-certificate for cleanup before another renewal"
	default:
		return validity + " valid locally, stop the service and run -renew-certificate before expiry"
	}
}
