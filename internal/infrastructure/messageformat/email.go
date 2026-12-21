package messageformat

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgmarkdown"
	"github.com/KKloudTarus/synapse-ce/internal/domain/msgtemplate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationbrand"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Email renders the same template as plain text and as a branded HTML document.
type Email struct{}

var _ ports.NotificationFormatter = Email{}

const emailSubjectRunes = 180

// The mark is MIME-related in delivered mail. Its adjacent name survives image blocking.
var emailLayout = template.Must(template.New("email").Parse(`<!doctype html><html lang="{{.Lang}}"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .Subject}}{{.Subject}}{{else}}Synapse{{end}}</title>
<style>
body{margin:0}p{margin:0 0 14px}ul{margin:10px 0 18px;padding-left:21px}li{margin:8px 0}strong{color:#172033}code{background:#eef1f6;color:#3730a3;padding:2px 5px;border-radius:4px;font-size:.92em}
@media(max-width:480px){.gutter{padding:0!important}.paper{border:0!important;border-radius:0!important}.inset{padding-left:20px!important;padding-right:20px!important}.mast{padding-left:9px!important;padding-right:20px!important}.heading{font-size:24px!important}.action{display:block!important;text-align:center}}
</style></head>
<body style="margin:0;background:#f5f7fb;color:#172033;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" class="gutter" style="padding:28px 12px">
<table role="presentation" class="paper" width="100%" cellpadding="0" cellspacing="0" style="max-width:596px;background:#fff;border:1px solid #dfe3eb;border-radius:14px;text-align:left;table-layout:fixed;overflow:hidden">
<tr><td class="mast" style="padding:2px 32px 2px 21px">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
<td width="57"><img src="cid:` + notificationbrand.LogoCID + `" alt="" width="60" height="65" style="display:block;border:0"></td>
<td style="color:#101a33;font-size:21px;font-weight:750;letter-spacing:-.6px">Synapse</td>
{{if .Severity}}<td align="right" style="padding-left:8px"><span style="display:inline-block;background:{{.Tint}};color:{{.Ink}};font-size:13px;font-weight:650;line-height:18px;padding:5px 10px;border-radius:6px">{{.Severity}}</span></td>{{end}}
</tr></table></td></tr>
{{if or .Subject .Lead}}<tr><td class="inset" style="background:#101a33;padding:24px 32px 26px;overflow-wrap:anywhere;word-break:break-word">
{{if and .Lead .Subject}}<p style="margin:0 0 7px;font-size:15px;line-height:1.4;color:#c7d2fe;font-weight:600">{{.Subject}}</p>{{end}}
<h1 class="heading" style="margin:0;color:#f8fafc;font-size:27px;font-weight:700;line-height:1.26;letter-spacing:-.55px">{{if .Lead}}{{.Lead}}{{else}}{{.Subject}}{{end}}</h1>
</td></tr>{{end}}
<tr><td class="inset" style="padding:18px 32px 28px;overflow-wrap:anywhere;word-break:break-word;font-size:15px;line-height:1.6;color:#354057">
<main>{{if .Facts}}
<table width="100%" cellpadding="0" cellspacing="0" style="table-layout:fixed;border-collapse:collapse;font-size:15px;line-height:1.5;text-align:left">
{{range $i,$row := .Facts}}<tr>
<th scope="row" width="36%" style="text-align:left;vertical-align:top;color:#5c667a;font-size:14px;font-weight:500;padding:9px 12px 9px 0;{{if $i}}border-top:1px solid #eef1f6{{end}}">{{$row.Label}}</th>
<td style="color:#172033;vertical-align:top;font-weight:600;padding:9px 0;font-variant-numeric:tabular-nums;{{if $i}}border-top:1px solid #eef1f6{{end}}">{{$row.Value}}</td>
</tr>{{end}}</table>{{end}}
{{if .Body}}{{.Body}}{{end}}
{{range $i,$link := .Links}}<div style="margin-top:{{if $i}}12px{{else}}20px{{end}}">
<a href="{{$link.URL}}" rel="noopener noreferrer" {{if not $i}}class="action" {{end}}style="{{if not $i}}display:inline-block;background:#4f46e5;border:1px solid #4338ca;border-radius:8px;color:#fff;padding:11px 18px;text-decoration:none;{{else}}color:#4338ca;text-decoration:underline;{{end}}font-size:15px;line-height:22px;font-weight:650">{{$link.Label}}</a>
</div>{{end}}</main></td></tr>
</table></td></tr></table></body></html>`))

var emailURL = regexp.MustCompile(`(?i)\b(?:https?://|www\.)[^\s<>(){}]*`)

func (Email) ChannelType() notification.ChannelType { return notification.ChannelEmail }

func (Email) Format(message ports.RenderedMessage) (ports.FormattedMessage, error) {
	links, err := checkLinks(message.Links)
	if err != nil {
		return ports.FormattedMessage{}, err
	}
	text := emailText(msgmarkdown.Parse(message.Fields["body"]), links)
	if label := emailSeverity(message.Severity, message.Locale); label != "" {
		text = label + "\n\n" + text
	}
	subject := EmailSubject(message.Fields["subject"])
	htmlBody, err := renderEmailHTML(message, subject, links)
	if err != nil {
		return ports.FormattedMessage{}, err
	}
	return ports.FormattedMessage{
		ContentType: "text/plain; charset=UTF-8",
		Body:        []byte(text),
		HTMLBody:    []byte(htmlBody),
		Subject:     subject,
	}, nil
}

// EmailSubject resolves template escapes and keeps the resulting header on one bounded line.
func EmailSubject(subject string) string {
	return truncateRunes(headerText(msgmarkdown.Parse(msgtemplate.Sanitize(subject))), emailSubjectRunes)
}

// emailText renders plain text: paragraphs separated by a blank line, list items as "- item",
// emphasis without markers, and links as "label: url" lines at the end.
func emailText(doc msgmarkdown.Document, links []link) string {
	var parts []string
	for _, block := range doc.Blocks {
		switch v := block.(type) {
		case msgmarkdown.Paragraph:
			parts = append(parts, emailPlainText(v.Inlines))
		case msgmarkdown.List:
			lines := make([]string, 0, len(v.Items))
			for _, item := range v.Items {
				lines = append(lines, "- "+emailPlainText(item))
			}
			parts = append(parts, strings.Join(lines, "\n"))
		}
	}
	if len(links) > 0 {
		lines := make([]string, 0, len(links))
		for _, l := range links {
			lines = append(lines, l.label+": "+l.url)
		}
		parts = append(parts, strings.Join(lines, "\n"))
	}
	return strings.Join(parts, "\n\n")
}

// defangEmailURLs makes explicit URL forms in message body data visibly inert. Email clients
// routinely linkify text after receiving a MIME part, so HTML escaping alone does not prevent an
// event-originated URL from becoming actionable. Checked RenderedMessage.Links are added later as
// code-owned anchors and are deliberately left unchanged.
func defangEmailURLs(value string) string {
	return emailURL.ReplaceAllStringFunc(value, defangEmailURL)
}

func defangEmailURL(value string) string {
	urlPart := strings.TrimRight(value, ".,!?;:")
	trailing := value[len(urlPart):]
	return strings.ReplaceAll(strings.ReplaceAll(urlPart, "://", "[:]//"), ".", "[.]") + trailing
}

func emailPlainText(inlines []msgmarkdown.Inline) string {
	return defangEmailURLs(plainText(inlines))
}

func plainText(inlines []msgmarkdown.Inline) string {
	var b strings.Builder
	var walk func([]msgmarkdown.Inline)
	walk = func(inlines []msgmarkdown.Inline) {
		for _, n := range inlines {
			switch v := n.(type) {
			case msgmarkdown.Text:
				b.WriteString(v.Value)
			case msgmarkdown.Strong:
				walk(v.Children)
			case msgmarkdown.Emphasis:
				walk(v.Children)
			case msgmarkdown.Code:
				b.WriteString(v.Value)
			case msgmarkdown.LineBreak:
				b.WriteByte('\n')
			}
		}
	}
	walk(inlines)
	return b.String()
}

// EmailHTML renders a complete code-owned HTML document. Every message text node and attribute is
// escaped before it becomes the layout's trusted fragment, and a link is an anchor only for a
// checked https URL. The layout has no remote assets.
func EmailHTML(message ports.RenderedMessage) (string, error) {
	links, err := checkLinks(message.Links)
	if err != nil {
		return "", err
	}
	return renderEmailHTML(message, EmailSubject(message.Fields["subject"]), links)
}

type emailFact struct{ Label, Value string }

func renderEmailHTML(message ports.RenderedMessage, subject string, links []link) (string, error) {
	data := struct {
		Lang, Subject, Severity, Lead string
		Tint, Ink                     string
		Body                          template.HTML
		Facts                         []emailFact
		Links                         []ports.RenderedLink
	}{
		Lang: "en", Subject: defangEmailURLs(subject),
		Severity: emailSeverity(message.Severity, message.Locale),
	}
	if message.Locale == tenancy.LocaleVietnamese {
		data.Lang = "vi"
	}
	switch message.Severity {
	case shared.SeverityCritical:
		data.Tint, data.Ink = "#fff1f3", "#c0243c"
	case shared.SeverityHigh:
		data.Tint, data.Ink = "#fff4eb", "#a94a15"
	case shared.SeverityMedium:
		data.Tint, data.Ink = "#fff8e6", "#8e5d0b"
	case shared.SeverityLow:
		data.Tint, data.Ink = "#eff6ff", "#175cd3"
	default:
		data.Tint, data.Ink = "#eef1f6", "#556377"
	}
	body := message.Fields["body"]
	if message.Builtin {
		data.Lead, data.Facts, body = emailFacts(body)
	}
	if body != "" {
		fragment, err := HTMLFragment(body, nil)
		if err != nil {
			return "", err
		}
		data.Body = template.HTML(fragment)
	}
	for _, l := range links {
		data.Links = append(data.Links, ports.RenderedLink{Label: l.label, URL: l.url})
	}
	var output bytes.Buffer
	if err := emailLayout.Execute(&output, data); err != nil {
		return "", err
	}
	return output.String(), nil
}

// A shipped message can end in a Markdown list and an omitted-items note.
// Split off only the leading facts, leaving all remaining prose in order.
func emailFacts(body string) (string, []emailFact, string) {
	var rows []emailFact
	var lead string
	rest := body
	for rest != "" {
		line, next, _ := strings.Cut(rest, "\n")
		label, value, ok := strings.Cut(line, ": ")
		if !ok || label == "" || strings.HasPrefix(line, "- ") {
			break
		}
		rest = next
		if value == "" {
			continue
		}
		text := defangEmailURLs(headerText(msgmarkdown.Parse(value)))
		if (label == "Finding" || label == "Phát hiện") && lead == "" {
			lead = text
			continue
		}
		rows = append(rows, emailFact{label, text})
	}
	if len(rows) == 0 && lead == "" {
		return "", nil, body
	}
	return lead, rows, rest
}

func emailSeverity(severity shared.Severity, locale tenancy.Locale) string {
	label := severityLabel(severity, locale)
	if label == "" {
		return ""
	}
	if locale == tenancy.LocaleVietnamese {
		return "Mức độ: " + label
	}
	return "Severity: " + label
}
