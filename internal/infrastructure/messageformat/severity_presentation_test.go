package messageformat

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgtemplate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestChatContextUsesLocalizedTypedSeverity(t *testing.T) {
	for _, tc := range []struct {
		severity shared.Severity
		en, vi   string
	}{
		{shared.SeverityCritical, "Critical severity", "Mức độ nghiêm trọng"},
		{shared.SeverityHigh, "High severity", "Mức độ cao"},
		{shared.SeverityMedium, "Medium severity", "Mức độ trung bình"},
		{shared.SeverityLow, "Low severity", "Mức độ thấp"},
		{shared.SeverityInfo, "Informational", "Thông tin"},
	} {
		for locale, label := range map[tenancy.Locale]string{tenancy.LocaleEnglish: tc.en, tenancy.LocaleVietnamese: tc.vi} {
			if got := chatContext(ports.RenderedMessage{Severity: tc.severity, Locale: locale}); got != "Synapse · "+label {
				t.Errorf("%s/%s context = %q", tc.severity, locale, got)
			}
		}
	}
}

func TestChatFormattersSeparateContextFromContent(t *testing.T) {
	formatters := []ports.NotificationFormatter{
		Slack{}, SlackBot{}, TeamsFormatter{}, GoogleChatFormatter{}, DiscordFormatter{},
		TelegramFormatter{}, MattermostFormatter{}, RocketChatFormatter{},
	}
	for _, formatter := range formatters {
		t.Run(string(formatter.ChannelType()), func(t *testing.T) {
			message := ports.RenderedMessage{
				Locale: tenancy.LocaleVietnamese,
				Fields: map[string]string{"title": "Phát hiện mới", "body": "Critical"},
				Links:  []ports.RenderedLink{{Label: "Mở chi tiết", URL: "https://console.example/view"}},
			}
			for _, severity := range []shared.Severity{"", shared.SeverityUnknown, "unrecognized", shared.SeverityHigh} {
				message.Severity = severity
				out, err := formatter.Format(message)
				if err != nil {
					t.Fatal(err)
				}
				body := string(out.Body)
				for _, want := range []string{"Synapse", "Phát hiện mới", "Critical", "Mở chi tiết", "https://console.example/view"} {
					if !strings.Contains(body, want) {
						t.Errorf("missing %q in %s", want, body)
					}
				}
				if strings.Contains(body, "Mức độ cao") != (severity == shared.SeverityHigh) ||
					strings.Contains(body, "SYNAPSE") || strings.ContainsAny(body, "◆🔴🟠🟡🔵⚪") {
					t.Errorf("unexpected identity or severity for %q in %s", severity, body)
				}
			}
		})
	}
}

func TestTeamsUsesHostColorsForTypedSeverity(t *testing.T) {
	for severity, color := range map[shared.Severity]string{
		shared.SeverityCritical: "Attention",
		shared.SeverityHigh:     "Warning",
		shared.SeverityMedium:   "Warning",
		shared.SeverityLow:      "Accent",
		shared.SeverityInfo:     "Default",
	} {
		out, err := Teams(ports.RenderedMessage{Severity: severity, Fields: map[string]string{"title": "New finding"}})
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Attachments []struct {
				Content struct {
					Body []struct {
						Items []struct {
							Inlines []struct{ Text, Color, Size string }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(out.Body, &payload); err != nil {
			t.Fatal(err)
		}
		header := payload.Attachments[0].Content.Body[0].Items
		if len(header) != 2 || header[0].Inlines[0].Size != "Large" || len(header[1].Inlines) != 2 ||
			header[1].Inlines[0].Text != "Synapse" || header[1].Inlines[1].Color != color {
			t.Errorf("%s header = %+v", severity, header)
		}
	}
}

func TestPreviewKnowsWhenChatTitleOrBodyWasShortened(t *testing.T) {
	for _, f := range []ports.NotificationFormatter{Slack{}, SlackBot{}, DiscordFormatter{}, TeamsFormatter{}, GoogleChatFormatter{}, TelegramFormatter{}} {
		for _, size := range []int{10, 5200} {
			got, err := f.Format(ports.RenderedMessage{Fields: map[string]string{"title": strings.Repeat("A", size), "body": strings.Repeat("&", size)}})
			if err != nil || got.Truncated != (size > 10) {
				t.Errorf("%s length %d, truncated = %v, err = %v", f.ChannelType(), size, got.Truncated, err)
			}
		}
	}
}

func TestChatDigestCutsOnlyBetweenCompleteLinks(t *testing.T) {
	m := ports.RenderedMessage{Fields: map[string]string{"body": strings.Repeat("A", 5000)}}
	for i := 0; i < 60; i++ {
		m.Links = append(m.Links, ports.RenderedLink{Label: strings.Repeat("B", 80), URL: "https://example.test/view"})
	}
	for _, formatter := range []ports.NotificationFormatter{TelegramFormatter{}, DiscordFormatter{}} {
		out, err := formatter.Format(m)
		if err != nil {
			t.Fatal(err)
		}
		var data struct {
			Text   string
			Embeds []struct{ Description string }
		}
		if err := json.Unmarshal(out.Body, &data); err != nil {
			t.Fatal(err)
		}
		body := data.Text
		if len(data.Embeds) > 0 {
			body = data.Embeds[0].Description
		}
		line := "[" + m.Links[0].Label + "](" + m.Links[0].URL + ")"
		count := strings.Count(body, line)
		if len(data.Embeds) == 0 {
			body = strings.ReplaceAll(body, line, m.Links[0].Label)
			body = strings.Replace(body, "_Synapse_", "Synapse", 1)
		}
		if count == 0 || count != strings.Count(body, m.Links[0].Label) ||
			!strings.HasSuffix(body, ellipsis) || utf8.RuneCountInString(body) > 4096 {
			t.Fatalf("%T invalid digest, length %d", formatter, utf8.RuneCountInString(body))
		}
	}
}

func TestChatTitlesResolveTemplateEscapesOnce(t *testing.T) {
	message := ports.RenderedMessage{
		Severity: shared.SeverityHigh,
		Fields:   map[string]string{"title": "Finding: " + msgtemplate.EscapeMarkdown("<!channel>"), "body": "body"},
	}
	slack, err := (Slack{}).Format(message)
	if err != nil {
		t.Fatal(err)
	}
	fallback, header, _ := slackTextsOf(t, slack.Body)
	if header != "Finding: <!channel>" || !strings.HasPrefix(fallback, "Finding: &lt;!channel&gt;\nSynapse · High severity\n\n") {
		t.Fatalf("Slack header %q, fallback %q", header, fallback)
	}
	for _, tc := range []struct {
		formatter ports.NotificationFormatter
		want      string
	}{
		{TeamsFormatter{}, "Finding: <!channel>"},
		{GoogleChatFormatter{}, "Finding: <!channel>"},
		{TelegramFormatter{}, `*Finding: <\!channel\>*`},
		{DiscordFormatter{}, `Finding\: \<\!channel\>`},
	} {
		if got := formattedChatTitle(t, tc.formatter, message); got != tc.want {
			t.Errorf("%T title %q, want %q", tc.formatter, got, tc.want)
		}
	}
}

func TestChatContextDoesNotConsumeTitleBudget(t *testing.T) {
	message := ports.RenderedMessage{Severity: shared.SeverityHigh, Fields: map[string]string{"title": strings.Repeat("é", 400), "body": "body"}}
	for _, tc := range []struct {
		formatter ports.NotificationFormatter
		limit     int
	}{
		{Slack{}, slackHeaderRunes},
		{SlackBot{}, slackHeaderRunes},
		{TelegramFormatter{}, telegramTitleRunes + 2}, // bold delimiters
		{TeamsFormatter{}, teamsTitleRunes},
		{GoogleChatFormatter{}, googleChatTitleRunes},
		{DiscordFormatter{}, discordTitleRunes},
	} {
		if got := formattedChatTitle(t, tc.formatter, message); utf8.RuneCountInString(got) != tc.limit || strings.Contains(got, "Synapse") {
			t.Errorf("%T title %q, want %d runes", tc.formatter, got, tc.limit)
		}
	}
}

func formattedChatTitle(t *testing.T, formatter ports.NotificationFormatter, message ports.RenderedMessage) string {
	t.Helper()
	out, err := formatter.Format(message)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Text    string
		Embeds  []struct{ Title string }
		CardsV2 []struct {
			Card struct{ Header struct{ Title string } }
		}
		Attachments []struct {
			Content struct {
				Body []struct {
					Items []struct{ Inlines []struct{ Text string } }
				}
			}
		}
	}
	if err := json.Unmarshal(out.Body, &payload); err != nil {
		t.Fatal(err)
	}
	switch formatter.ChannelType() {
	case "slack", "slack_bot":
		_, header, _ := slackTextsOf(t, out.Body)
		return header
	case "telegram":
		title, _, _ := strings.Cut(payload.Text, "\n")
		return title
	case "teams":
		return payload.Attachments[0].Content.Body[0].Items[0].Inlines[0].Text
	case "google_chat":
		return payload.CardsV2[0].Card.Header.Title
	case "discord":
		return payload.Embeds[0].Title
	default:
		t.Fatalf("unsupported chat formatter %T", formatter)
		return ""
	}
}
