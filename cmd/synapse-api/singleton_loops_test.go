package main

import (
	"os"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns: under legacy the API runs every global loop and does not
// watch a control lease; under control it runs only the ones that have not moved and watches the lease.
func TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns(t *testing.T) {
	moved := []string{"loop:identity-maintenance", "loop:identity-alert-delivery", "loop:fleet-audit-reconcile", "loop:approval-sweeper", "loop:sca-stale-scan-sweeper", "loop:recon-stale-run-sweeper", "lease:api-elector"}
	stays := []string{"loop:promotion-reconcile", "loop:detection-reconcile", "loop:response-reconcile"}
	legacy := apiSingletonLoops(config.Config{SingletonOwner: config.SingletonOwnerLegacy})
	control := apiSingletonLoops(config.Config{SingletonOwner: config.SingletonOwnerControl})
	for _, id := range moved {
		if !legacy[id] || control[id] {
			t.Fatalf("%s: legacy=%v control=%v, want only legacy", id, legacy[id], control[id])
		}
	}
	for _, id := range stays {
		if !legacy[id] || !control[id] {
			t.Fatalf("%s: legacy=%v control=%v, want both", id, legacy[id], control[id])
		}
	}
	if legacy["loop:control-owner-watch"] || !control["loop:control-owner-watch"] {
		t.Fatal("the control lease watch must run under control only")
	}
	// Every gate names a row of the ownership inventory.
	doc, err := os.ReadFile("../../docs/guide/background-ownership.md")
	if err != nil {
		t.Fatal(err)
	}
	for id := range legacy {
		if !strings.Contains(string(doc), "| "+id+" |") {
			t.Fatalf("%s is not a row in background-ownership.md", id)
		}
	}
}

// TestMainReadsEveryOwnerGate: every gate in apiSingletonLoops is read by main.go, so the owner setting
// cannot be bypassed by a loop that forgot to ask. The recon stale-run sweeper shares the sca gate.
func TestMainReadsEveryOwnerGate(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for id := range apiSingletonLoops(config.Config{}) {
		if id == "loop:recon-stale-run-sweeper" {
			continue
		}
		if !strings.Contains(string(source), `apiLoops["`+id+`"]`) {
			t.Fatalf("main.go never reads the %s gate", id)
		}
	}
}
