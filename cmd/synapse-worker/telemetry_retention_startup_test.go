package main

import (
	"os"
	"strings"
	"testing"
)

// TestMainRefusesInvalidTelemetryBatchRetentionBeforeAnyDependency pins the startup refusal for
// SYNAPSE_TELEMETRY_BATCH_RETENTION. Load reads the setting through the shared typed reader, so main's
// ValidateSettingSyntax refuses a malformed value such as 365d, and ValidateTelemetryBatchRetention then
// applies the zero and minimum bounds. Both run after the logger exists and before the database, and both
// exit non-zero, so no retention sweep can delete with the 30-day default. The config package covers the
// unset, blank, padded, zero, valid and malformed inputs themselves.
func TestMainRefusesInvalidTelemetryBatchRetentionBeforeAnyDependency(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	const check = "if err := cfg.ValidateTelemetryBatchRetention(); err != nil {"
	if strings.Count(src, check) != 1 {
		t.Fatalf("main.go must call cfg.ValidateTelemetryBatchRetention exactly once")
	}
	at := strings.Index(src, check)
	logger := strings.Index(src, "log := logging.New(cfg.LogLevel)")
	database := strings.Index(src, `waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "database"`)
	retention := strings.Index(src, "telemetryBatchRetentionTask(cfg,")
	if logger < 0 || database < 0 || retention < 0 || !(logger < at && at < database && at < retention) {
		t.Fatalf("order logger=%d check=%d database=%d retention=%d, want logger < check < database and check < retention", logger, at, database, retention)
	}
	const syntaxCheck = "if err := cfg.ValidateSettingSyntax(); err != nil {"
	syntax := strings.Index(src, syntaxCheck)
	if syntax < 0 || !(logger < syntax && syntax < at) {
		t.Fatalf("order logger=%d syntax=%d check=%d, want logger < syntax < check", logger, syntax, at)
	}
	if !strings.Contains(src[syntax:syntax+200], "os.Exit(1)") {
		t.Fatal("a malformed setting must stop startup with a non-zero exit")
	}
	if !strings.Contains(src[at:at+200], "os.Exit(1)") {
		t.Fatal("an invalid telemetry batch retention must stop startup with a non-zero exit")
	}
}
