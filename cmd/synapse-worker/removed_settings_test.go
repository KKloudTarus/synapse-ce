package main

import (
	"os"
	"strings"
	"testing"
)

// TestMainRefusesRemovedSettingsBeforeAnyDependency pins the #1792 startup refusal: main checks
// cfg.ValidateRemovedSettings right after the logger exists, exits non-zero on failure, and does so before
// it reaches the database, so a still-set SYNAPSE_ALERT_WEBHOOK_URL stops the process instead of silently
// dropping incident alerts. The config package tests the message itself.
func TestMainRefusesRemovedSettingsBeforeAnyDependency(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	const check = "if err := cfg.ValidateRemovedSettings(); err != nil {"
	if strings.Count(src, check) != 1 {
		t.Fatalf("main.go must call cfg.ValidateRemovedSettings exactly once")
	}
	at := strings.Index(src, check)
	logger := strings.Index(src, "log := logging.New(cfg.LogLevel)")
	database := strings.Index(src, `waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "database"`)
	if logger < 0 || database < 0 || !(logger < at && at < database) {
		t.Fatalf("order logger=%d check=%d database=%d, want logger < check < database", logger, at, database)
	}
	if !strings.Contains(src[at:at+200], "os.Exit(1)") {
		t.Fatal("a removed setting must stop startup with a non-zero exit")
	}
}
