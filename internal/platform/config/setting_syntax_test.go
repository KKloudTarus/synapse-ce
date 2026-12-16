package config

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const settingSyntaxTestKey = "SYNAPSE_SETTING_SYNTAX_TEST_VALUE"

// setOrUnset gives the test key a value, or removes it when unset is true, restoring it afterwards.
func setOrUnset(t *testing.T, value string, unset bool) {
	t.Helper()
	t.Setenv(settingSyntaxTestKey, value)
	if unset {
		if err := os.Unsetenv(settingSyntaxTestKey); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEnvReaderDuration(t *testing.T) {
	const def = 720 * time.Hour
	for _, tc := range []struct {
		name          string
		value         string
		unset         bool
		want          time.Duration
		wantMalformed bool
	}{
		{name: "unset keeps the default", unset: true, want: def},
		{name: "empty keeps the default", value: "", want: def},
		{name: "blank keeps the default", value: "   ", want: def},
		{name: "valid", value: "24h", want: 24 * time.Hour},
		{name: "surrounding whitespace is trimmed", value: " 15m\t", want: 15 * time.Minute},
		{name: "compound", value: "1h30m", want: 90 * time.Minute},
		{name: "negative parses; range checks belong to the setting", value: "-5m", want: -5 * time.Minute},
		{name: "day unit is not Go syntax", value: "2d", want: def, wantMalformed: true},
		{name: "bare number has no unit", value: "30", want: def, wantMalformed: true},
		{name: "word", value: "forever", want: def, wantMalformed: true},
		{name: "inner space", value: "1 h", want: def, wantMalformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, tc.value, tc.unset)
			env := &envReader{}
			if got := env.duration(settingSyntaxTestKey, def); got != tc.want {
				t.Fatalf("duration = %v, want %v", got, tc.want)
			}
			assertMalformed(t, env, tc.wantMalformed, settingKindDuration)
		})
	}
}

func TestEnvReaderInteger(t *testing.T) {
	const def = 5
	for _, tc := range []struct {
		name          string
		value         string
		unset         bool
		want          int
		wantMalformed bool
	}{
		{name: "unset keeps the default", unset: true, want: def},
		{name: "empty keeps the default", value: "", want: def},
		{name: "blank keeps the default", value: " \t ", want: def},
		{name: "valid", value: "42", want: 42},
		{name: "surrounding whitespace is trimmed", value: " 7 ", want: 7},
		{name: "zero", value: "0", want: 0},
		{name: "negative parses; range checks belong to the setting", value: "-3", want: -3},
		{name: "word", value: "five", want: def, wantMalformed: true},
		{name: "decimal", value: "2.5", want: def, wantMalformed: true},
		{name: "unit suffix", value: "10s", want: def, wantMalformed: true},
		{name: "hex is not base 10", value: "0x10", want: def, wantMalformed: true},
		{name: "overflow", value: "99999999999999999999", want: def, wantMalformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, tc.value, tc.unset)
			env := &envReader{}
			if got := env.integer(settingSyntaxTestKey, def); got != tc.want {
				t.Fatalf("integer = %d, want %d", got, tc.want)
			}
			assertMalformed(t, env, tc.wantMalformed, settingKindInteger)
		})
	}
}

func TestEnvReaderInteger64(t *testing.T) {
	const def int64 = 1 << 30
	for _, tc := range []struct {
		name          string
		value         string
		unset         bool
		want          int64
		wantMalformed bool
	}{
		{name: "unset keeps the default", unset: true, want: def},
		{name: "empty keeps the default", value: "", want: def},
		{name: "valid beyond int32", value: "8589934592", want: 8589934592},
		{name: "surrounding whitespace is trimmed", value: "\t12 ", want: 12},
		{name: "negative parses", value: "-1", want: -1},
		{name: "size suffix", value: "8GiB", want: def, wantMalformed: true},
		{name: "overflow", value: "9223372036854775808", want: def, wantMalformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, tc.value, tc.unset)
			env := &envReader{}
			if got := env.integer64(settingSyntaxTestKey, def); got != tc.want {
				t.Fatalf("integer64 = %d, want %d", got, tc.want)
			}
			assertMalformed(t, env, tc.wantMalformed, settingKindInteger)
		})
	}
}

func TestEnvReaderBoolean(t *testing.T) {
	for _, tc := range []struct {
		name          string
		value         string
		unset         bool
		def           bool
		want          bool
		wantMalformed bool
	}{
		{name: "unset keeps the default", unset: true, def: true, want: true},
		{name: "empty keeps the default", value: "", def: true, want: true},
		{name: "true", value: "true", want: true},
		{name: "one", value: "1", want: true},
		{name: "false overrides a true default", value: "false", def: true, want: false},
		{name: "surrounding whitespace is trimmed", value: " TRUE ", want: true},
		{name: "yes is not accepted", value: "yes", def: true, want: true, wantMalformed: true},
		{name: "on is not accepted", value: "on", want: false, wantMalformed: true},
		{name: "enabled is not accepted", value: "enabled", want: false, wantMalformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, tc.value, tc.unset)
			env := &envReader{}
			if got := env.boolean(settingSyntaxTestKey, tc.def); got != tc.want {
				t.Fatalf("boolean = %v, want %v", got, tc.want)
			}
			assertMalformed(t, env, tc.wantMalformed, settingKindBool)
		})
	}
}

func assertMalformed(t *testing.T, env *envReader, want bool, kind string) {
	t.Helper()
	if !want {
		if len(env.malformed) != 0 {
			t.Fatalf("malformed = %v, want none", env.malformed)
		}
		return
	}
	if len(env.malformed) != 1 || env.malformed[0] != (malformedSetting{key: settingSyntaxTestKey, kind: kind}) {
		t.Fatalf("malformed = %v, want one %s entry for %s", env.malformed, kind, settingSyntaxTestKey)
	}
}

func TestEnvReaderRecordsAKeyOnce(t *testing.T) {
	t.Setenv(settingSyntaxTestKey, "nope")
	env := &envReader{}
	env.duration(settingSyntaxTestKey, time.Second)
	env.duration(settingSyntaxTestKey, time.Minute)
	if len(env.malformed) != 1 {
		t.Fatalf("malformed = %v, want the key once", env.malformed)
	}
}

func TestLoadReportsEveryMalformedTypedSetting(t *testing.T) {
	// The values are distinctive so the test can prove none of them reaches the error text.
	t.Setenv("SYNAPSE_FLEET_CERT_TTL", "2d-value-marker")
	t.Setenv("SYNAPSE_DAST_RATE_PER_SEC", "five-value-marker")
	t.Setenv("SYNAPSE_METRICS_ENABLED", "yes-value-marker")
	t.Setenv(jvmTier2PointsToEnv, "maybe-value-marker")

	cfg := Load()

	err := cfg.ValidateSettingSyntax()
	if !errors.Is(err, ErrMalformedSetting) {
		t.Fatalf("ValidateSettingSyntax() = %v, want ErrMalformedSetting", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"SYNAPSE_FLEET_CERT_TTL must be " + settingKindDuration,
		"SYNAPSE_DAST_RATE_PER_SEC must be " + settingKindInteger,
		"SYNAPSE_METRICS_ENABLED must be " + settingKindBool,
		jvmTier2PointsToEnv + " must be " + settingKindBool,
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q", want)
		}
	}
	if strings.Contains(msg, "value-marker") {
		t.Errorf("error echoes a configured value: %q", msg)
	}
	// Load still returns the defaults, so callers that validate get a usable Config for their message.
	if cfg.FleetCertTTL != 720*time.Hour || cfg.DASTRatePerSec != 5 || cfg.MetricsEnabled {
		t.Errorf("defaults not kept: ttl=%v rate=%d metrics=%v", cfg.FleetCertTTL, cfg.DASTRatePerSec, cfg.MetricsEnabled)
	}
}

func TestLoadAcceptsValidAndEmptyTypedSettings(t *testing.T) {
	t.Setenv("SYNAPSE_FLEET_CERT_TTL", " 24h ")
	t.Setenv("SYNAPSE_DAST_RATE_PER_SEC", "")
	t.Setenv("SYNAPSE_METRICS_ENABLED", "true")

	cfg := Load()

	if err := cfg.ValidateSettingSyntax(); err != nil {
		t.Fatalf("ValidateSettingSyntax() = %v, want nil", err)
	}
	if cfg.FleetCertTTL != 24*time.Hour || cfg.DASTRatePerSec != 5 || !cfg.MetricsEnabled {
		t.Errorf("values: ttl=%v rate=%d metrics=%v", cfg.FleetCertTTL, cfg.DASTRatePerSec, cfg.MetricsEnabled)
	}
}

func TestJVMTier2PointsToEnabledToleratesWhitespace(t *testing.T) {
	t.Setenv(jvmTier2PointsToEnv, " true ")
	if !(Config{}).JVMTier2PointsToEnabled() {
		t.Fatal("JVMTier2PointsToEnabled() = false for a padded true")
	}
}
