package config

import "testing"

func TestDASTActiveChecksNeedOptInAndNonProduction(t *testing.T) {
	for _, tc := range []struct {
		env     string
		enabled bool
		want    bool
	}{
		{"development", true, true},
		{"dev", true, true},
		{"local", true, true},
		{"test", true, true},
		{"ci", true, true},
		{" Development\n", true, true},
		{"development", false, false},
		{"production", true, false},
		{"prod", true, false},
		{"staging", true, false},
		{"", true, false},
		{"prodution", true, false},
	} {
		if got := (Config{Environment: tc.env, DASTActiveEnabled: tc.enabled}).DASTActiveChecksAllowed(); got != tc.want {
			t.Errorf("Environment %q enabled=%t: DASTActiveChecksAllowed() = %t, want %t", tc.env, tc.enabled, got, tc.want)
		}
	}
}

func TestDASTActiveChecksDefaultOffWhenLoaded(t *testing.T) {
	t.Setenv("SYNAPSE_ENV", "")
	t.Setenv("SYNAPSE_DAST_ACTIVE_ENABLED", "")
	if Load().DASTActiveChecksAllowed() {
		t.Fatal("active DAST enabled without the opt-in")
	}
	t.Setenv("SYNAPSE_DAST_ACTIVE_ENABLED", "true")
	t.Setenv("SYNAPSE_ENV", "production")
	if Load().DASTActiveChecksAllowed() {
		t.Fatal("active DAST enabled in production")
	}
	t.Setenv("SYNAPSE_ENV", "development")
	if !Load().DASTActiveChecksAllowed() {
		t.Fatal("opt-in ignored in development")
	}
}
