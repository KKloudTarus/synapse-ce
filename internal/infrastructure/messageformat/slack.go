package messageformat

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgmarkdown"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Slack formats the chat fields ("title", "body") as Block Kit for incoming webhooks and
// chat.postMessage.
//
// The body is a rich_text block. Its text elements are shown literally and styling is carried by a
// style object, so no character of a value is ever read as mrkdwn: Slack mrkdwn has no way to
// escape "*", "_", "~" or "`", and would turn "<!channel>" or "<url|label>" into a mention or a
// link. The title is a plain_text header. Notifications and screen readers use the top-level
// text, so it includes the body and checked actions with automatic parsing disabled.
type Slack struct{}

var _ ports.NotificationFormatter = Slack{}

const (
	slackHeaderRunes   = 150
	slackFallbackRunes = 40000 // Slack truncates longer messages.
)

func (Slack) ChannelType() notification.ChannelType { return notification.ChannelSlack }

func (Slack) Format(message ports.RenderedMessage) (ports.FormattedMessage, error) {
	links, err := checkLinks(message.Links)
	if err != nil {
		return ports.FormattedMessage{}, err
	}
	fullTitle := chatTitle(message)
	title := truncateRunes(fullTitle, slackHeaderRunes)
	doc := msgmarkdown.Parse(message.Fields["body"])
	elements := slackRichText(doc)
	blocks := []any{}
	if title != "" {
		blocks = append(blocks, map[string]any{"type": "header", "text": map[string]any{"type": "plain_text", "text": title, "emoji": false}})
	}
	context := ""
	if title != "" || len(elements) > 0 || len(links) > 0 {
		context = chatContext(message)
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{
			map[string]any{"type": "plain_text", "text": context, "emoji": false},
		}})
	}
	if len(elements) > 0 {
		blocks = append(blocks, map[string]any{"type": "rich_text", "elements": elements})
	}
	if len(links) > 0 {
		// URL buttons require interactive callbacks. Native rich-text links work on webhooks too.
		var inline []any
		for i, l := range links {
			if i > 0 {
				inline = append(inline, slackText("\n", slackStyle{}))
			}
			action := map[string]any{"type": "link", "url": l.url, "text": l.label}
			if len(links) == 1 {
				action["style"] = slackStyle{Bold: true}
			}
			inline = append(inline, action)
		}
		blocks = append(blocks, map[string]any{"type": "divider"}, map[string]any{"type": "rich_text", "elements": []any{
			map[string]any{"type": "rich_text_section", "elements": inline},
		}})
	}
	payload := map[string]any{
		"text":         "",
		"blocks":       blocks,
		"unfurl_links": false,
		"unfurl_media": false,
	}
	if context != "" {
		payload["text"] = slackFallback(title, context, doc, links)
		payload["parse"] = "none"
		payload["mrkdwn"] = false
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return ports.FormattedMessage{}, err
	}
	return ports.FormattedMessage{ContentType: "application/json", Body: body, Truncated: title != fullTitle}, nil
}

// Reserve space for complete actions so truncation cannot change a destination.
func slackFallback(title, context string, doc msgmarkdown.Document, links []link) string {
	heading := strings.TrimSpace(slackLiteral(defangEmailURLs(title)) + "\n" + context)
	room := slackFallbackRunes - utf8.RuneCountInString(heading) - 4
	var actions []string
	for _, l := range links {
		line := slackLiteral(defangEmailURLs(l.label)) + ": " + escapeSlackControl(l.url)
		cost := utf8.RuneCountInString(line) + 1
		if cost+1 > room {
			actions = append(actions, ellipsis)
			room--
			break
		}
		actions = append(actions, line)
		room -= cost
	}
	parts := []string{heading}
	if body, _ := fitRendered(doc, room, func(d msgmarkdown.Document) string {
		return slackLiteral(emailText(d, nil))
	}); body != "" {
		parts = append(parts, body)
	}
	if len(actions) > 0 {
		parts = append(parts, strings.Join(actions, "\n"))
	}
	return strings.Join(parts, "\n\n")
}

func slackLiteral(value string) string {
	return strings.ReplaceAll(escapeSlackControl(value), "@", "@\u200b")
}

// escapeSlackControl escapes Slack's control sequences, even in clients that parse the fallback.
func escapeSlackControl(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(value)
}

type slackStyle struct {
	Bold   bool `json:"bold,omitempty"`
	Italic bool `json:"italic,omitempty"`
	Code   bool `json:"code,omitempty"`
}

// slackRichText converts the document into rich_text elements: a rich_text_section per paragraph,
// a bullet rich_text_list per list. Slack renders consecutive sections on one line.
func slackRichText(doc msgmarkdown.Document) []any {
	var elements []any
	for i, block := range doc.Blocks {
		switch v := block.(type) {
		case msgmarkdown.Paragraph:
			inline := slackInlines(v.Inlines, slackStyle{})
			if i < len(doc.Blocks)-1 {
				inline = append(inline, slackText("\n\n", slackStyle{}))
			}
			elements = append(elements, map[string]any{"type": "rich_text_section", "elements": inline})
		case msgmarkdown.List:
			var items []any
			for _, item := range v.Items {
				if inline := slackInlines(item, slackStyle{}); len(inline) > 0 {
					items = append(items, map[string]any{"type": "rich_text_section", "elements": inline})
				}
			}
			if len(items) > 0 {
				elements = append(elements, map[string]any{"type": "rich_text_list", "style": "bullet", "indent": 0, "elements": items})
			}
		}
	}
	return elements
}

func slackInlines(inlines []msgmarkdown.Inline, style slackStyle) []any {
	var out []any
	for _, n := range inlines {
		switch v := n.(type) {
		case msgmarkdown.Text:
			if v.Value != "" {
				out = append(out, slackText(v.Value, style))
			}
		case msgmarkdown.Strong:
			bold := style
			bold.Bold = true
			out = append(out, slackInlines(v.Children, bold)...)
		case msgmarkdown.Emphasis:
			italic := style
			italic.Italic = true
			out = append(out, slackInlines(v.Children, italic)...)
		case msgmarkdown.Code:
			if v.Value != "" {
				code := style
				code.Code = true
				out = append(out, slackText(v.Value, code))
			}
		case msgmarkdown.LineBreak:
			out = append(out, slackText("\n", slackStyle{}))
		}
	}
	return out
}

func slackText(value string, style slackStyle) map[string]any {
	element := map[string]any{"type": "text", "text": value}
	if style != (slackStyle{}) {
		element["style"] = style
	}
	return element
}

// SlackBot formats the messages of a Slack bot channel (#1383). chat.postMessage takes the same
// Block Kit as an incoming webhook, so it is Slack under the bot channel's type; the driver adds
// the conversation and switches link unfurling off.
type SlackBot struct{ Slack }

var _ ports.NotificationFormatter = SlackBot{}

func (SlackBot) ChannelType() notification.ChannelType { return notification.ChannelSlackBot }

// headerText is the text a reader sees of a title: escapes resolved, emphasis and code markers
// dropped, blocks joined by a space. A Block Kit header is plain_text, so a title rendered from a
// template, whose variable values are escaped for the Markdown subset, would otherwise show the
// backslashes ("<!channel>").
func headerText(doc msgmarkdown.Document) string {
	parts := make([]string, 0, len(doc.Blocks))
	for _, block := range doc.Blocks {
		switch v := block.(type) {
		case msgmarkdown.Paragraph:
			parts = append(parts, plainText(v.Inlines))
		case msgmarkdown.List:
			for _, item := range v.Items {
				parts = append(parts, plainText(item))
			}
		}
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}
