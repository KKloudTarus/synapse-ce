package messageformat

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgmarkdown"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	teamsTitleRunes   = 256
	teamsMessageBytes = 28 << 10
)

// Teams formats the chat fields as a message carrying one Adaptive Card, the body a Teams
// Workflows webhook or a bot accepts.
//
// All text goes into RichTextBlock TextRuns. A TextBlock interprets a Markdown subset and Teams
// honours backslash escapes inconsistently across desktop and mobile, while a TextRun is shown
// literally and carries bold, italic and monospace as properties, so no value can become
// formatting, a link or a mention. List items are runs prefixed with a bullet, because a
// RichTextBlock has no list element. Links are Action.OpenUrl buttons.
func Teams(message ports.RenderedMessage) (ports.FormattedMessage, error) {
	return formatCard(message, teamsTitleRunes, teamsMessageBytes, teamsCard)
}

func teamsCard(message ports.RenderedMessage, title string, doc msgmarkdown.Document, links []link) any {
	var header []any
	if title != "" {
		header = append(header, teamsRichText([]map[string]any{{"type": "TextRun", "text": title, "weight": "Bolder", "size": "Large"}}))
	}
	context := []map[string]any{{"type": "TextRun", "text": "Synapse", "size": "Small", "color": "Accent", "weight": "Bolder"}}
	if label := chatSeverity(message); label != "" {
		color := "Default"
		switch message.Severity {
		case shared.SeverityCritical:
			color = "Attention"
		case shared.SeverityHigh, shared.SeverityMedium:
			color = "Warning"
		case shared.SeverityLow:
			color = "Accent"
		}
		context = append(context, map[string]any{"type": "TextRun", "text": " · " + label, "size": "Small", "weight": "Bolder", "color": color})
	}
	metadata := teamsRichText(context)
	metadata["spacing"] = "Small"
	header = append(header, metadata)
	body := []any{map[string]any{"type": "Container", "items": header}}
	for _, block := range doc.Blocks {
		switch v := block.(type) {
		case msgmarkdown.Paragraph:
			if runs := teamsRuns(v.Inlines, teamsStyle{}); len(runs) > 0 {
				body = append(body, teamsRichText(runs))
			}
		case msgmarkdown.List:
			for _, item := range v.Items {
				runs := append([]map[string]any{{"type": "TextRun", "text": "• "}}, teamsRuns(item, teamsStyle{})...)
				body = append(body, teamsRichText(runs))
			}
		}
	}
	card := map[string]any{
		"type": "AdaptiveCard", "version": "1.4",
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"body":    body,
	}
	if len(links) > 0 {
		actions := make([]any, len(links))
		for i, l := range links {
			action := map[string]any{"type": "Action.OpenUrl", "title": l.label, "url": l.url}
			if len(links) == 1 {
				action["style"] = "positive"
			}
			actions[i] = action
		}
		card["actions"] = actions
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     card,
		}},
	}
}

// Teams and Google Chat cap the encoded message, including escaping, markup and buttons.
// Try the usual body once, then bisect the visible text budget only if the card is too large.
func formatCard(message ports.RenderedMessage, titleRunes, maxBytes int,
	build func(ports.RenderedMessage, string, msgmarkdown.Document, []link) any,
) (ports.FormattedMessage, error) {
	links, err := checkLinks(message.Links)
	if err != nil {
		return ports.FormattedMessage{}, err
	}
	fullTitle := chatTitle(message)
	title := truncateRunes(fullTitle, titleRunes)
	doc := msgmarkdown.Parse(message.Fields["body"])
	bodyRunes := visibleRunes(doc)
	var best []byte
	var truncated bool
	low, high := 0, min(8000, bodyRunes)
	for budget := high; low <= high; budget = (low + high) / 2 {
		part := truncateDocument(doc, budget)
		// At an inline boundary truncateDocument has no partial text to mark.
		if budget > 0 && budget < bodyRunes && !strings.HasSuffix(headerText(part), ellipsis) {
			part.Blocks = append(part.Blocks, msgmarkdown.Paragraph{Inlines: []msgmarkdown.Inline{msgmarkdown.Text{Value: ellipsis}}})
		}
		payload, err := json.Marshal(build(message, title, part, links))
		if err != nil {
			return ports.FormattedMessage{}, err
		}
		if len(payload) > maxBytes {
			high = min(budget-1, visibleRunes(part))
			continue
		}
		best = payload
		truncated = budget < bodyRunes
		low = budget + 1
	}
	if best == nil {
		return ports.FormattedMessage{}, errors.New("messageformat: card exceeds byte limit without body")
	}
	return ports.FormattedMessage{ContentType: "application/json", Body: best, Truncated: truncated || title != fullTitle}, nil
}

type teamsStyle struct{ bold, italic, code bool }

func teamsRichText(runs []map[string]any) map[string]any {
	inlines := make([]any, len(runs))
	for i, run := range runs {
		inlines[i] = run
	}
	return map[string]any{"type": "RichTextBlock", "inlines": inlines}
}

func teamsRuns(inlines []msgmarkdown.Inline, style teamsStyle) []map[string]any {
	var out []map[string]any
	for _, n := range inlines {
		switch v := n.(type) {
		case msgmarkdown.Text:
			if v.Value != "" {
				out = append(out, teamsRun(v.Value, style))
			}
		case msgmarkdown.Strong:
			bold := style
			bold.bold = true
			out = append(out, teamsRuns(v.Children, bold)...)
		case msgmarkdown.Emphasis:
			italic := style
			italic.italic = true
			out = append(out, teamsRuns(v.Children, italic)...)
		case msgmarkdown.Code:
			if v.Value != "" {
				code := style
				code.code = true
				out = append(out, teamsRun(v.Value, code))
			}
		case msgmarkdown.LineBreak:
			out = append(out, teamsRun("\n", teamsStyle{}))
		}
	}
	return out
}

func teamsRun(text string, style teamsStyle) map[string]any {
	run := map[string]any{"type": "TextRun", "text": text}
	if style.bold {
		run["weight"] = "Bolder"
	}
	if style.italic {
		run["italic"] = true
	}
	if style.code {
		run["fontType"] = "Monospace"
	}
	return run
}
