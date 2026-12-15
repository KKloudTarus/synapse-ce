package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetca"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
)

func TestCertificateStatusShowsExpiryAndNextAction(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		status fleetclient.CertificateStatus
		want   []string
	}{
		{"valid", fleetclient.CertificateStatus{NotAfter: now.Add(time.Hour)}, []string{"2030-01-02T04:04:05Z", "1h0m0s", "-renew-certificate"}},
		{"expired", fleetclient.CertificateStatus{NotAfter: now}, []string{"expired", "0s", "intervention"}},
		{"pending", fleetclient.CertificateStatus{NotAfter: now, Pending: true}, []string{"pending", "-renew-certificate"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := certificateMessage(tc.status, now)
			for _, part := range tc.want {
				if !strings.Contains(message, part) {
					t.Errorf("%q missing %q", message, part)
				}
			}
		})
	}
}

func TestCertificateCommandReadsOnlyLocalState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root, signer, err := fleetca.GenerateCA("fleet", 24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := fleetca.New(root, signer, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	csr, key, err := fleetclient.GenerateKeyAndCSR("host")
	if err != nil {
		t.Fatal(err)
	}
	leaf, previous, err := ca.Issue(csr, "agent", "tenant", now)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{stateDir: t.TempDir(), certificateStatus: true, enrolToken: "never-print"}
	cred := fleetclient.Credential{AgentID: "agent", Token: cfg.enrolToken, CertificatePEM: string(leaf)}
	if err := fleetclient.NewCredentialStore(cfg.stateDir).Persist(cred, key); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runCertificateCommand(t.Context(), cfg, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), now.Add(time.Hour).Format(time.RFC3339)) || strings.Contains(output.String(), cred.Token) || strings.Contains(output.String(), "-----BEGIN") {
		t.Fatal("local status missing expiry or disclosing credential material")
	}
	cfg.renewCertificate = true
	if err := runCertificateCommand(t.Context(), cfg, &output); err == nil {
		t.Fatal("conflicting commands accepted")
	}
	cfg.certificateStatus = false
	if err := runCertificateCommand(t.Context(), cfg, &output); err == nil {
		t.Fatal("renewal without fleet URL accepted")
	}

	// Simulate a crash after promotion but before the staging file was removed.
	block, _ := pem.Decode(leaf)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ca.Renew(old, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	cfg.baseURL = "https://fleet.test"
	cfg.stateDir = t.TempDir()
	cred.CertificatePEM = string(next)
	if err := fleetclient.NewCredentialStore(cfg.stateDir).Persist(cred, key); err != nil {
		t.Fatal(err)
	}
	stage, err := json.Marshal(map[string]string{
		"control_plane": cfg.baseURL, "previous_fingerprint": previous, "certificate_pem": string(next),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.stateDir, "certificate-renewal.json"), stage, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, renew := range []bool{false, true} {
		cfg.certificateStatus, cfg.renewCertificate = !renew, renew
		output.Reset()
		if err := runCertificateCommand(t.Context(), cfg, &output); err != nil {
			t.Fatal(err)
		}
		msg := output.String()
		if strings.Contains(msg, "renewal complete") || !strings.Contains(msg, "cleanup") ||
			!strings.Contains(msg, "-renew-certificate") || !strings.Contains(msg, now.Add(time.Hour+time.Second).Format(time.RFC3339)) {
			t.Errorf("cleanup reported as a new renewal (renew=%v)", renew)
		}
	}
}
