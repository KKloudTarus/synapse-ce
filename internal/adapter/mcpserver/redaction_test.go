package mcpserver_test

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/mcpserver"
	dfinding "github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// mcpSyntheticMarker is benign private text embedded in a link's userinfo, not a real credential.
const mcpSyntheticMarker = "synthetic-marker-7f3a"

type markedFindReader struct{}

func (markedFindReader) ListByEngagement(context.Context, shared.ID) ([]dfinding.Finding, error) {
	link := "https://ops:" + mcpSyntheticMarker + "@internal.example/hook"
	return []dfinding.Finding{{
		ID: "f1", Title: "SSRF via " + link + " callback", Description: "Callback " + link,
		Severity: shared.SeverityHigh, Kind: dfinding.KindExploitation,
	}}, nil
}

// TestMCPFindingTextIsRedactedOnTheWire checks the serialized MCP tool results for the list title,
// the detail title and the description: none carries the marker, and the ordinary text survives.
func TestMCPFindingTextIsRedactedOnTheWire(t *testing.T) {
	cat, err := agenttools.New(markedFindReader{}, evReader{}, []ports.ReconTool{reconTool{}}, noAudit{}, idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mcpserver.New(cat, "eng-1", "secret-token", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for _, tc := range []struct {
		name string
		body string
		keep []string
	}{
		{"list_findings", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_findings","arguments":{}}}`, []string{"SSRF via https://***@internal.example/hook callback"}},
		{"get_finding_detail", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_finding_detail","arguments":{"finding_id":"f1"}}}`, []string{"SSRF via https://***@internal.example/hook callback", "Callback https://***@internal.example/hook"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, out := rpc(t, h, "secret-token", tc.body)
			res, _ := out["result"].(map[string]any)
			if res["isError"] == true {
				t.Fatal("read tool returned a tool error")
			}
			text := contentText(t, res)
			if strings.Contains(text, mcpSyntheticMarker) {
				t.Errorf("%s result retains the synthetic marker", tc.name)
			}
			for i, k := range tc.keep {
				if !strings.Contains(text, k) {
					t.Errorf("%s result lost expected ordinary text #%d", tc.name, i)
				}
			}
		})
	}
}
