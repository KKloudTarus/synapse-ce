package config

import (
	"errors"
	"strings"
	"testing"
)

// TestValidateRemovedSettingsRefusesTheLegacyAlertWebhook: a deployment that still sets
// SYNAPSE_ALERT_WEBHOOK_URL after its removal in 0.6.0 (#1792) must not start, the error must name the
// replacement and the variable to unset, and it must never echo the URL, which can embed a credential.
func TestValidateRemovedSettingsRefusesTheLegacyAlertWebhook(t *testing.T) {
	const secretURL = "https://user:s3cr3t-token@hooks.example.com/synapse?key=abc123"
	for _, tc := range []struct {
		name, value string
		set         bool
		wantErr     bool
	}{
		{name: "unset"},
		{name: "set empty", set: true},
		{name: "set to whitespace", value: "  ", set: true},
		{name: "set to a url", value: secretURL, set: true, wantErr: true},
		{name: "set to any non-blank value", value: "x", set: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv("SYNAPSE_ALERT_WEBHOOK_URL", tc.value)
			} else {
				t.Setenv("SYNAPSE_ALERT_WEBHOOK_URL", "")
			}
			err := Load().ValidateRemovedSettings()
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateRemovedSettings() = %v, want error=%v", err, tc.wantErr)
			}
			if err == nil {
				return
			}
			if !errors.Is(err, ErrRemovedSetting) {
				t.Fatalf("error %v does not wrap ErrRemovedSetting", err)
			}
			msg := err.Error()
			for _, want := range []string{"SYNAPSE_ALERT_WEBHOOK_URL", "0.6.0", "incident.created", "Settings > Alerting", "unset"} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not mention %q", msg, want)
				}
			}
			for _, leak := range []string{"s3cr3t", "hooks.example.com", "abc123"} {
				if strings.Contains(msg, leak) {
					t.Errorf("error %q leaks the configured value (%q)", msg, leak)
				}
			}
		})
	}
}
