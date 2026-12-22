package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestEveryReconServiceNamesTheWorkerSettings pins the wiring in main: a refusal of a capability-sensitive
// tool names the settings that fix it on every path, so the agent's recon service needs them too.
func TestEveryReconServiceNamesTheWorkerSettings(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	services := regexp.MustCompile(`(\w+), \w+ :?= reconuc\.NewService\(`).FindAllStringSubmatch(string(source), -1)
	if len(services) < 2 {
		t.Fatalf("found %d recon services in main.go, want the queued one and the agent one", len(services))
	}
	for _, service := range services {
		if !strings.Contains(string(source), "\t"+service[1]+".SetCapabilityRemediation(workerCapabilityRemediation)\n") {
			t.Errorf("%s refuses capability-sensitive tools without naming a setting", service[1])
		}
	}
}
