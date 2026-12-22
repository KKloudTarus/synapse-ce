package main

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/testutil/gobinbenchmark"
)

// Every part of the API that shows stored findings reads them through the DAST proof review.
func TestAPIShowsReviewedDASTFindings(t *testing.T) {
	for _, service := range []string{"reportService", "exportService", "router", "ownershipService", "workflow"} {
		gobinbenchmark.AssertMainCalls(t, service+".SetDASTProofs", "dastFindings")
	}
	for _, constructor := range []string{"businessassetuc.NewService", "attackpathuc.NewService", "riskstoryuc.NewService", "agenttools.New"} {
		gobinbenchmark.AssertMainCalls(t, constructor, "shownFindings")
	}
	// Ticket status sync reads stored findings: a failed review must not hold up unrelated tickets.
	gobinbenchmark.AssertMainCalls(t, "ticketuc.NewWorkflow", "findingRepo")
}
