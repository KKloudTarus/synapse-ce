package messageformat

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestCardWireSize(t *testing.T) {
	for _, tc := range []struct {
		channel string
		count   int
		cut     bool
	}{
		{"teams", 4600, false},
		{"teams", 4718, true},
		{"googlechat", 3100, false},
		{"googlechat", 3178, true}, // Only the thread pushes this over the limit.
		{"googlechat", 3187, true},
	} {
		t.Run(tc.channel, func(t *testing.T) {
			message := ports.RenderedMessage{Fields: map[string]string{"body": strings.Repeat("&", tc.count)}}
			format := Teams
			if tc.channel == "googlechat" {
				format = GoogleChat
			}
			formatted, err := format(message)
			if err != nil {
				t.Fatal(err)
			}
			if formatted.Truncated != tc.cut {
				t.Fatalf("preview truncation flag = %t, want %t", formatted.Truncated, tc.cut)
			}
			raw := formatted.Body
			limit := 28 << 10
			escaped := `\u0026`
			if tc.channel == "googlechat" {
				limit = 32000
				escaped = `\u0026amp;`
				var payload map[string]any
				if err := json.Unmarshal(raw, &payload); err != nil {
					t.Fatal(err)
				}
				payload["thread"] = map[string]string{"threadKey": strings.Repeat("a", 64)}
				raw, err = json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(raw) > limit || !json.Valid(raw) || !utf8.Valid(raw) {
				t.Fatalf("invalid card or wire size %d exceeds %d bytes", len(raw), limit)
			}
			kept := bytes.Count(raw, []byte(escaped))
			if kept == 0 || kept > tc.count || (kept < tc.count) != tc.cut || bytes.Contains(raw, []byte(ellipsis)) != tc.cut {
				t.Fatalf("kept %d of %d ampersands, want truncated = %t", kept, tc.count, tc.cut)
			}
		})
	}
}

func TestCardTruncationPreservesFormatting(t *testing.T) {
	for _, channel := range []string{"teams", "googlechat"} {
		t.Run(channel, func(t *testing.T) {
			message := sampleMessage()
			message.Fields["body"] = "**" + strings.Repeat("🌍&", 3700) + "**"
			raw, err := channelRenderers[channel](message)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(message.Links[0].URL)) {
				t.Fatal("card lost its link")
			}
			end := `…","type":"TextRun","weight":"Bolder"`
			if channel == "googlechat" {
				end = `…\u003c/b\u003e"`
			}
			if !utf8.Valid(raw) || !bytes.Contains(raw, []byte("🌍")) || bytes.Contains(raw, []byte(`\ufffd`)) || !bytes.Contains(raw, []byte(end)) {
				t.Fatal("truncated card lost Unicode text or bold formatting")
			}
		})
	}
}

func TestCardMarksTruncationBetweenListItems(t *testing.T) {
	message := sampleMessage()
	message.Fields["body"] = strings.Repeat("- ✓\n", 1800)
	for _, channel := range []string{"teams", "googlechat"} {
		raw, err := channelRenderers[channel](message)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte("✓")) || !bytes.Contains(raw, []byte(ellipsis)) {
			t.Errorf("%s did not retain list content and mark the cut", channel)
		}
	}
}

func TestCardRefusesOversizedLinks(t *testing.T) {
	for _, channel := range []string{"teams", "googlechat"} {
		t.Run(channel, func(t *testing.T) {
			message := sampleMessage()
			message.Links[0].URL += strings.Repeat("a", 32000)
			if raw, err := channelRenderers[channel](message); err == nil || len(raw) != 0 {
				t.Fatal("expected an error when the full link cannot fit")
			}
		})
	}
}
