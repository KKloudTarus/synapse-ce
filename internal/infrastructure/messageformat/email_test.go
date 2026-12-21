package messageformat

import (
	"errors"
	"html"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgtemplate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestEmailGolden(t *testing.T) {
	out, err := Email{}.Format(sampleMessage())
	if err != nil {
		t.Fatal(err)
	}
	if out.ContentType != "text/plain; charset=UTF-8" || out.Subject != "[Synapse] Critical finding in payments-api" {
		t.Fatalf("content type %q subject %q", out.ContentType, out.Subject)
	}
	checkGolden(t, "email.txt", out.Body)
	fragment, err := EmailHTML(sampleMessage())
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "email.html", []byte(fragment))
	if string(out.HTMLBody) != fragment {
		t.Fatal("delivery and preview disagree")
	}
}

func TestEmailBannerAndActions(t *testing.T) {
	m := sampleMessage()
	m.Locale = tenancy.LocaleVietnamese
	m.Severity = shared.SeverityCritical
	m.Fields["subject"] = "Cần xem <script> https://external.example"
	m.Links = append(m.Links, ports.RenderedLink{Label: "Báo cáo & chi tiết", URL: "https://synapse.example.com/reports?a=1&b=2"})
	out, err := (Email{}).Format(m)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(out.HTMLBody)
	for _, want := range []string{`lang="vi"`, `role="presentation"`, "Synapse", "<h1", "Cần xem &lt;script&gt; https[:]//external[.]example", "Nghiêm trọng", "Báo cáo &amp; chi tiết", "reports?a=1&amp;b=2"} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %q in HTML", want)
		}
	}
	if strings.Count(doc, "<a ") != 2 || strings.Contains(doc, "https://external.example") || strings.Count(doc, "<img") != 1 || !strings.Contains(doc, `src="cid:synapse-logo@synapse.invalid"`) || strings.Contains(doc, "<script") {
		t.Error("only the two trusted destinations should be actionable")
	}
	m.Links = nil
	m.Fields["subject"] = ""
	m.Severity = shared.SeverityUnknown
	doc, err = EmailHTML(m)
	if err != nil || strings.Contains(doc, "<a ") || strings.Contains(doc, "<h1") || strings.Contains(doc, "Nghiêm trọng") {
		t.Fatal("empty header, action or urgency in a message without metadata")
	}
}

// In HTML every value must be escaped text: no tag, attribute or entity from a value survives. In
// text/plain the value is shown as literal text. URL-looking values are visibly defanged so email
// clients cannot turn event data into an actionable link.
func TestEmailInjectionValuesStayLiteral(t *testing.T) {
	for _, value := range injectionValues {
		clean := msgtemplate.Sanitize(value)
		want := clean
		if strings.Contains(want, "https://evil.test") {
			want = strings.ReplaceAll(want, "https://evil.test", "https[:]//evil[.]test")
		}
		message := ports.RenderedMessage{Fields: map[string]string{"subject": clean, "body": "Value: " + msgtemplate.EscapeMarkdown(clean)}}
		fragment, err := EmailHTML(message)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(fragment, "<script") || strings.Count(fragment, "<img") != 1 || !strings.Contains(fragment, `src="cid:synapse-logo@synapse.invalid"`) || !strings.Contains(fragment, "Value: "+html.EscapeString(want)) {
			t.Errorf("%q: HTML fragment %q", value, fragment)
		}
		out, err := Email{}.Format(message)
		if err != nil {
			t.Fatal(err)
		}
		if string(out.Body) != "Value: "+want {
			t.Errorf("%q: text body %q", value, out.Body)
		}
		if strings.ContainsAny(out.Subject, "\r\n") {
			t.Errorf("%q: subject %q breaks the header", value, out.Subject)
		}
	}
}

func TestEmailDefangsLiteralURLsButKeepsCheckedLinksActionable(t *testing.T) {
	message := ports.RenderedMessage{
		Fields: map[string]string{
			"subject": "Synthetic notification",
			"body": "Values: " + msgtemplate.EscapeMarkdown("https://evil.com/path?x=1, http://bad.example). www.attacker.example/next!") +
				"\n\nCode `https://code.example/a`; **https://strong.example/** and _www.emphasis.example_.",
		},
		Links: []ports.RenderedLink{{Label: "Open finding", URL: "https://synapse.example.com/engagements/e1/findings/f1"}},
	}

	out, err := Email{}.Format(message)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https[:]//evil[.]com/path?x=1, http[:]//bad[.]example). www[.]attacker[.]example/next!",
		"https[:]//code[.]example/a",
		"https[:]//strong[.]example/",
		"www[.]emphasis[.]example",
		"Open finding: https://synapse.example.com/engagements/e1/findings/f1",
	} {
		if !strings.Contains(string(out.Body), want) {
			t.Errorf("text body missing %q: %q", want, out.Body)
		}
	}
	for _, forbidden := range []string{"https://evil.com", "http://bad.example", "www.attacker.example", "https://code.example", "https://strong.example", "www.emphasis.example"} {
		if strings.Contains(string(out.Body), forbidden) {
			t.Errorf("text body left literal URL %q: %q", forbidden, out.Body)
		}
	}

	fragment, err := EmailHTML(message)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"https[:]//evil[.]com/path?x=1, http[:]//bad[.]example). www[.]attacker[.]example/next!",
		"<code>https[:]//code[.]example/a</code>",
		"<strong>https[:]//strong[.]example/</strong>",
		"<em>www[.]emphasis[.]example</em>",
		`<a href="https://synapse.example.com/engagements/e1/findings/f1" rel="noopener noreferrer"`, ">Open finding</a>",
	} {
		if !strings.Contains(fragment, want) {
			t.Errorf("HTML fragment missing %q: %q", want, fragment)
		}
	}
}

func TestEmailDefangsExplicitURLVariants(t *testing.T) {
	message := ports.RenderedMessage{Fields: map[string]string{
		"body": msgtemplate.EscapeMarkdown("https://user:secret@evil.com/redirect?next=https://nested.evil.com/x; http://[2001:db8::1]/route, https://localhost:8443/payload! https://tést.example/path. www.evil.com/nested?redirect=http://nested.example/"),
	}}

	out, err := (Email{}).Format(message)
	if err != nil {
		t.Fatal(err)
	}
	want := "https[:]//user:secret@evil[.]com/redirect?next=https[:]//nested[.]evil[.]com/x; http[:]//[2001:db8::1]/route, https[:]//localhost:8443/payload! https[:]//tést[.]example/path. www[.]evil[.]com/nested?redirect=http[:]//nested[.]example/"
	if got := string(out.Body); got != want {
		t.Errorf("text body = %q, want %q", got, want)
	}
	fragment, err := EmailHTML(message)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fragment, want) {
		t.Errorf("HTML fragment missing defanged variants: %q", fragment)
	}
}

func TestEmailSubjectAndHeadingResolveTemplateEscapesOnce(t *testing.T) {
	const value = "payments-api & QA \\*literal\\* <team>"
	m := ports.RenderedMessage{Fields: map[string]string{
		"subject": "**Review** " + msgtemplate.EscapeMarkdown(value) + "\r\n" + msgtemplate.EscapeMarkdown("https://external.example"),
	}}
	out, err := (Email{}).Format(m)
	if err != nil {
		t.Fatal(err)
	}
	if out.Subject != "Review "+value+" https://external.example" {
		t.Errorf("subject = %q", out.Subject)
	}
	want := "Review " + html.EscapeString(value) + " https[:]//external[.]example"
	if doc := string(out.HTMLBody); !strings.Contains(doc, ">"+want+"</h1>") || !strings.Contains(doc, "<title>"+want+"</title>") {
		t.Errorf("expected escaped, defanged heading and title %q in %s", want, doc)
	}
}

func TestEmailSubjectIsOneBoundedLine(t *testing.T) {
	cases := map[string]string{
		"Line one\r\nBcc: victim@example.com": "Line one Bcc: victim@example.com",
		"  spaced\t\tout  ":                   "spaced out",
		strings.Repeat("a", 300):              strings.Repeat("a", emailSubjectRunes),
		"bidi\u202eevil":                      "bidievil",
	}
	for in, want := range cases {
		if got := EmailSubject(in); got != want {
			t.Errorf("EmailSubject(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmailHTMLRefusesUncheckedLinks(t *testing.T) {
	if _, err := EmailHTML(ports.RenderedMessage{Links: []ports.RenderedLink{{Label: "x", URL: "javascript:alert(1)"}}}); !errors.Is(err, ErrInvalidLink) {
		t.Fatalf("err = %v", err)
	}
	if _, err := (Email{}).Format(ports.RenderedMessage{Links: []ports.RenderedLink{{Label: "x", URL: "http://x.test"}}}); !errors.Is(err, ErrInvalidLink) {
		t.Fatalf("err = %v", err)
	}
}

func TestEmailPresentsOnlyTypedSeverityInBothParts(t *testing.T) {
	for severity, name := range map[shared.Severity]string{shared.SeverityCritical: "Critical", shared.SeverityHigh: "High", shared.SeverityMedium: "Medium", shared.SeverityLow: "Low", shared.SeverityInfo: "Info"} {
		message := ports.RenderedMessage{Severity: severity, Fields: map[string]string{"subject": "Review", "body": "Ordinary facts"}}
		out, err := (Email{}).Format(message)
		if err != nil {
			t.Fatal(err)
		}
		label := "Severity: " + name
		if !strings.HasPrefix(string(out.Body), label+"\n\n") || !strings.Contains(string(out.HTMLBody), ">"+label+"</span>") {
			t.Fatalf("severity %s not consistently presented: %s / %s", severity, out.Body, out.HTMLBody)
		}
	}
	for _, severity := range []shared.Severity{"", shared.SeverityUnknown, "<script>"} {
		out, err := (Email{}).Format(ports.RenderedMessage{Severity: severity, Fields: map[string]string{"body": "Ordinary facts"}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out.Body), "Severity:") || strings.Contains(string(out.HTMLBody), "Severity:") {
			t.Fatalf("unrecognized severity was presented: %s", severity)
		}
	}
}

func TestBuiltinFactsPreserveLiteralValuesAndCustomFormatting(t *testing.T) {
	body := "Loại: SAST\nPhát hiện: " + msgtemplate.EscapeMarkdown("Payments <API> & QA") + "\nTrạng thái: open\nThời gian: 2026-10-10 08:00 UTC"
	message := ports.RenderedMessage{Builtin: true, Fields: map[string]string{"subject": "Phát hiện mới", "body": body}, Locale: tenancy.LocaleVietnamese}
	formatted, err := (Email{}).Format(message)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(formatted.HTMLBody)
	if strings.Count(doc, `scope="row"`) != 3 || strings.Count(doc, "Payments &lt;API&gt; &amp; QA") != 1 ||
		strings.Index(doc, "Payments") > strings.Index(doc, "SAST") || !strings.Contains(string(formatted.Body), "Phát hiện: Payments <API> & QA") {
		t.Fatal("expected escaped lead, three facts and complete plain text")
	}
	message.Builtin = false
	custom, err := EmailHTML(message)
	if err != nil || strings.Contains(custom, `scope="row"`) || !strings.Contains(custom, "Loại: SAST") {
		t.Fatal("custom text was reorganized")
	}
	message.Builtin = true
	message.Fields["body"] = "A → B\nStatus: ready\n- Some item"
	if mixed, err := EmailHTML(message); err != nil || !strings.Contains(mixed, "A → B") || !strings.Contains(mixed, "<li>Some item</li>") {
		t.Fatal("mixed content was dropped")
	}
	message.Fields = map[string]string{"body": "Cadence: Daily\nPeriod: Yesterday → Today\n- Some item\n2 more events"}
	mixed, err := EmailHTML(message)
	if err != nil || strings.Count(mixed, `scope="row"`) != 2 || !strings.Contains(mixed, "<li>Some item</li>") || !strings.Contains(mixed, "2 more events") || !strings.Contains(mixed, "<title>Synapse</title>") || strings.Contains(mixed, "<h1") {
		t.Fatal("expected labeled digest details, intact list and accessible untitled document")
	}
}
