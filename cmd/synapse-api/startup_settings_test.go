package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestStartupReportsMalformedSettingBeforeCSPMDependency pins the order of the first startup checks. With
// CSPM enabled, SYNAPSE_FLEET_ASSETS_ENABLED=yes reads as the default false and SYNAPSE_FLEET_CERT_TTL=2d
// as the default TTL. The dependency check alone would then report only the missing fleet dependency;
// the syntax check must run first and name both variables with their accepted syntax, never the values.
func TestStartupReportsMalformedSettingBeforeCSPMDependency(t *testing.T) {
	t.Setenv("SYNAPSE_CSPM_ENABLED", "true")
	t.Setenv("SYNAPSE_CSPM_PROVIDERS", "aws")
	t.Setenv("SYNAPSE_FLEET_ASSETS_ENABLED", "yes")
	t.Setenv("SYNAPSE_FLEET_CERT_TTL", "2d")

	err := startupSettingsError(config.Load())
	if !errors.Is(err, config.ErrMalformedSetting) {
		t.Fatalf("startupSettingsError() = %v, want ErrMalformedSetting before the CSPM dependency check", err)
	}
	msg := err.Error()
	for _, want := range []string{
		"SYNAPSE_FLEET_ASSETS_ENABLED must be true or false",
		"SYNAPSE_FLEET_CERT_TTL must be a Go duration",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q must contain %q", msg, want)
		}
	}
	for _, value := range []string{"yes", "2d"} {
		if strings.Contains(msg, value) {
			t.Errorf("error %q must not contain the configured value %q", msg, value)
		}
	}
	if strings.Contains(msg, "requires SYNAPSE_FLEET_ASSETS_ENABLED") {
		t.Errorf("error %q reports the dependency instead of the malformed setting", msg)
	}
}

// TestStartupReportsCSPMDependencyWithValidSyntax keeps the dependency checks once every value parses.
func TestStartupReportsCSPMDependencyWithValidSyntax(t *testing.T) {
	tests := []struct {
		name      string
		providers string
		fleet     string
		want      string
	}{
		{name: "fleet assets disabled", providers: "aws", fleet: "false", want: "SYNAPSE_CSPM_ENABLED requires SYNAPSE_FLEET_ASSETS_ENABLED=true"},
		{name: "no providers", providers: "", fleet: "true", want: "SYNAPSE_CSPM_ENABLED requires SYNAPSE_CSPM_PROVIDERS"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_CSPM_ENABLED", "true")
			t.Setenv("SYNAPSE_CSPM_PROVIDERS", tc.providers)
			t.Setenv("SYNAPSE_FLEET_ASSETS_ENABLED", tc.fleet)
			err := startupSettingsError(config.Load())
			if err == nil || errors.Is(err, config.ErrMalformedSetting) || err.Error() != tc.want {
				t.Fatalf("startupSettingsError() = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestMainChecksSettingsRightAfterLoad pins that main runs startupSettingsError immediately after the
// logger exists and exits non-zero on failure, before any other startup work. The source is normalized
// to LF first, so a checkout with CRLF line endings (Windows with autocrlf) reads the same sequence.
func TestMainChecksSettingsRightAfterLoad(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := normalizeLineEndings(string(source))
	const sequence = "\tcfg := config.Load()\n\tlog := logging.New(cfg.LogLevel)\n\tif err := startupSettingsError(cfg); err != nil {"
	at := strings.Index(src, sequence)
	if at < 0 || strings.Count(src, "startupSettingsError(cfg)") != 1 {
		t.Fatal("main.go must call startupSettingsError(cfg) once, right after config.Load and the logger")
	}
	if !strings.Contains(src[at:min(len(src), at+400)], "os.Exit(1)") {
		t.Fatal("an invalid startup setting must stop startup with a non-zero exit")
	}
	if strings.Contains(src, "if err := cfg.ValidateSettingSyntax(); err != nil {") {
		t.Fatal("main.go must check setting syntax only through startupSettingsError")
	}
}

// normalizeLineEndings turns CRLF and lone CR line endings into LF, so a source assertion does not
// depend on how git checked the file out.
func normalizeLineEndings(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// TestNormalizeLineEndingsMatchesTheMainSequence pins the normalization against a CRLF copy of the
// sequence the main.go assertion looks for, so the assertion holds on a CRLF checkout.
func TestNormalizeLineEndingsMatchesTheMainSequence(t *testing.T) {
	const lf = "\tcfg := config.Load()\n\tlog := logging.New(cfg.LogLevel)\n\tif err := startupSettingsError(cfg); err != nil {\n\t\tos.Exit(1)\n"
	for name, in := range map[string]string{
		"lf":   lf,
		"crlf": strings.ReplaceAll(lf, "\n", "\r\n"),
		"cr":   strings.ReplaceAll(lf, "\n", "\r"),
	} {
		if got := normalizeLineEndings(in); got != lf {
			t.Errorf("%s: normalizeLineEndings() = %q, want %q", name, got, lf)
		}
	}
}
