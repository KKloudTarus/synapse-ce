package notification

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	eventschemas "github.com/KKloudTarus/synapse-ce/docs/guide/schemas/events"
	"github.com/KKloudTarus/synapse-ce/internal/adapter/notificationbuiltin"
	"github.com/KKloudTarus/synapse-ce/internal/domain/consolelink"
	domain "github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestDisplayMessageKeepsCustomTextAndHighlightsOnlyShippedFields(t *testing.T) {
	const body = "triage → confirmed\nLoại: sast\nĐợt đánh giá: draft\nPhát hiện: Cổng \\*QA\\*"
	m := ports.RenderedMessage{Fields: map[string]string{"body": body}, Locale: tenancy.LocaleVietnamese}
	if got := displayMessage(m, domain.FamilyChat); got.Fields["body"] != body {
		t.Fatal("custom text was changed")
	}
	m.Builtin = true
	chat := displayMessage(m, domain.FamilyChat).Fields["body"]
	if chat != "**Cổng \\*QA\\***\n\n**Chuyển trạng thái:** Đang phân loại → Đã xác nhận\n**Loại:** SAST\n**Đợt đánh giá:** draft" {
		t.Fatalf("chat %q", chat)
	}
	email := displayMessage(m, domain.FamilyEmail).Fields["body"]
	if !strings.HasPrefix(email, "Chuyển trạng thái: Đang phân loại → Đã xác nhận\nLoại: SAST") || m.Fields["body"] != body {
		t.Fatalf("email %q", email)
	}
	if fallback(RenderResult{Message: m}).Message.Builtin {
		t.Fatal("fallback must keep plain content")
	}
}

func TestRenderedLocaleSurvivesBuiltinPinAndPreview(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	builder, err := consolelink.NewBuilder("https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetConsoleLinkBuilder(builder)
	_, event, _ := builtinMatrixEvent(t, domain.EventFindingCreated)
	event.SourceKind = "template_fixture"
	event.Severity = shared.SeverityHigh
	channel := h.channel
	channel.Type, channel.Locale = domain.ChannelEmail, tenancy.LocaleVietnamese
	in := RenderInput{Channel: channel, Event: event}
	first, err := h.svc.RenderMessage(h.ctx, in)
	if err != nil || first.Formatted == nil || first.Resolution.Builtin == nil {
		t.Fatalf("missing built-in email: %v", err)
	}
	doc := string(first.Formatted.HTMLBody)
	if !strings.Contains(doc, `lang="vi"`) || !strings.Contains(doc, "Mức độ: Cao") || !strings.Contains(doc, "Xem thông báo") ||
		!strings.Contains(doc, "https://console.example.test/settings/alerting") {
		t.Fatal("expected Vietnamese severity and trusted notification action")
	}
	in.Event.SourceKind = "template_test"
	in.Draft = &domain.TemplateVersion{TemplateID: shared.ID(first.Resolution.Builtin.Ref), Fields: first.Resolution.Builtin.Fields}
	preview, err := h.svc.RenderMessage(h.ctx, in)
	if err != nil || preview.Formatted == nil || string(preview.Formatted.HTMLBody) != doc {
		t.Fatalf("preview changed the email: %v", err)
	}
	in.Draft, in.Pin, in.Channel.Locale = nil, first.Message.TemplateRef, tenancy.LocaleEnglish
	retry, err := h.svc.RenderMessage(h.ctx, in)
	if err != nil || retry.Formatted == nil || string(retry.Formatted.HTMLBody) != doc {
		t.Fatalf("retry lost its pinned language: %v", err)
	}
}

func TestTenantLocalePersistsThroughPreviewAndRetry(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetEventFixtures(eventschemas.Fixtures)
	template := h.template(t, "Completed")
	channel := h.channel
	channel.Locale = tenancy.LocaleVietnamese
	channel.Revision++
	if _, err := h.repo.UpdateChannel(h.ctx, channel, "", false); err != nil {
		t.Fatal(err)
	}
	_, event, _ := builtinMatrixEvent(t, domain.EventScanCompleted)
	in := RenderInput{Channel: channel, Event: event}
	first, err := h.svc.RenderMessage(h.ctx, in)
	if err != nil || first.Message.Locale != tenancy.LocaleEnglish || !strings.HasPrefix(first.Message.TemplateRef, refTenantTag) {
		t.Fatalf("expected English tenant fallback: %v, %s", err, first.Message.TemplateRef)
	}
	in.Pin = first.Message.TemplateRef
	retry, err := h.svc.RenderMessage(h.ctx, in)
	if err != nil || retry.Message.Locale != first.Message.Locale || retry.Message.TemplateRef != in.Pin {
		t.Fatalf("retry locale %s, ref %s: %v", retry.Message.Locale, retry.Message.TemplateRef, err)
	}
	for _, fields := range []map[string]string{nil, {"title": "Edited"}} {
		preview, err := h.svc.PreviewTemplate(h.ctx, PreviewInput{ChannelID: channel.ID, EventType: event.Type, TemplateID: template.ID, Fields: fields})
		if err != nil || previewTemplateSnapshot(preview).RenderLocale != tenancy.LocaleEnglish {
			t.Fatalf("preview lost template locale: %v", err)
		}
	}
}

func TestUnsavedCopyUsesSelectedLanguageOnEnglishChannel(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetEventFixtures(eventschemas.Fixtures)
	catalog := notificationbuiltin.New()
	h.svc.SetBuiltinTemplates(catalog)
	builtin, found := catalog.Builtin(domain.EventFindingCreated, domain.FamilyChat, tenancy.LocaleVietnamese)
	if !found {
		t.Fatal("Vietnamese chat template missing")
	}
	in := PreviewInput{ChannelID: h.channel.ID, EventType: domain.EventFindingCreated, Locale: tenancy.LocaleVietnamese, Fields: builtin.Fields}
	p, err := h.svc.PreviewTemplate(h.ctx, in)
	if err != nil || p.Message == nil || p.Message.Locale != tenancy.LocaleVietnamese || !strings.Contains(p.Message.Fields["body"], "**Loại:**") || p.Formatted == nil {
		t.Fatalf("unsaved copy did not use selected locale: %v, %+v", err, p.Message)
	}
	id, err := h.svc.SendTemplateTest(h.ctx, "admin", in)
	if err != nil {
		t.Fatal(err)
	}
	work, err := h.repo.LoadWork(h.ctx, h.channel.TenantID, id)
	if err != nil || work.Event.TestTemplate == nil || work.Event.TestTemplate.RenderLocale != tenancy.LocaleVietnamese {
		t.Fatalf("fixture language not retained: %v", err)
	}
	replay, err := h.svc.RenderMessage(h.ctx, RenderInput{Channel: work.Channel, Event: work.Event, Draft: work.Event.TestTemplate})
	if err != nil || replay.Formatted == nil || string(replay.Formatted.Body) != p.Formatted.Body {
		t.Fatalf("queued clone differs from preview: %v", err)
	}
	in.Locale = "invalid"
	if _, err = h.svc.PreviewTemplate(h.ctx, in); err == nil {
		t.Fatal("accepted invalid locale")
	}
}

func TestQueuedBuiltinRetainsPreviewLanguageAfterChannelChange(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetEventFixtures(eventschemas.Fixtures)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.Locale = tenancy.LocaleVietnamese
	channel.Revision++
	if _, err := h.repo.UpdateChannel(h.ctx, channel, "", false); err != nil {
		t.Fatal(err)
	}
	input := PreviewInput{ChannelID: channel.ID, EventType: domain.EventFindingCreated}
	preview, err := h.svc.PreviewTemplate(h.ctx, input)
	if err != nil || preview.Formatted == nil {
		t.Fatalf("preview: %v", err)
	}
	id, err := h.svc.SendTemplateTest(h.ctx, "admin", input)
	if err != nil {
		t.Fatal(err)
	}
	work, err := h.repo.LoadWork(h.ctx, channel.TenantID, id)
	if err != nil || work.Event.TestTemplate == nil {
		t.Fatalf("load test snapshot: %v", err)
	}
	work.Channel.Locale = tenancy.LocaleEnglish
	got, err := h.svc.RenderMessage(h.ctx, RenderInput{Channel: work.Channel, Event: work.Event, Draft: work.Event.TestTemplate})
	if err != nil || got.Message.Locale != tenancy.LocaleVietnamese || got.Formatted == nil || string(got.Formatted.Body) != preview.Formatted.Body {
		t.Fatalf("queued locale %q, expected matching Vietnamese preview: %v", got.Message.Locale, err)
	}
}

func TestPagerLinksRemainUnlocalized(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	builder, err := consolelink.NewBuilder("https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetConsoleLinkBuilder(builder)
	_, event, _ := builtinMatrixEvent(t, domain.EventFindingCreated)
	event.SourceKind, event.EngagementID, event.SubjectID = "finding", "eng", "item"
	channel := h.channel
	channel.Type, channel.Locale = domain.ChannelPagerDuty, tenancy.LocaleVietnamese
	for _, pin := range []string{"", refFallback} {
		got, err := h.svc.RenderMessage(h.ctx, RenderInput{Channel: channel, Event: event, Pin: pin})
		if err != nil || len(got.Message.Links) != 1 || got.Message.Links[0].Label != "Open finding" {
			t.Fatalf("pager pin %q, links %v: %v", pin, got.Message.Links, err)
		}
	}
}

func TestSeverityLineOnlyRemovedFromMatchingBuiltin(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	_, event, _ := builtinMatrixEvent(t, domain.EventFindingCreated)
	event.Severity, event.SourceKind = shared.SeverityCritical, "template_fixture"
	for _, typ := range []domain.ChannelType{domain.ChannelEmail, domain.ChannelSlack} {
		channel := h.channel
		channel.Type, channel.Locale = typ, tenancy.LocaleVietnamese
		in := RenderInput{Channel: channel, Event: event}
		first, err := h.svc.RenderMessage(h.ctx, in)
		if err != nil || first.Resolution.Builtin == nil || first.Formatted == nil {
			t.Fatalf("%s: %v", typ, err)
		}
		const raw = "Mức độ: critical"
		if strings.Contains(first.Message.Fields["body"], raw) || !strings.Contains(first.Message.Fields["body"], "Loại:") {
			t.Errorf("%s: %q", typ, first.Message.Fields["body"])
		}
		in.Draft = &domain.TemplateVersion{Fields: domain.CloneFields(first.Resolution.Builtin.Fields)}
		in.Draft.Fields["body"] += "\nCustom note"
		draft, err := h.svc.RenderMessage(h.ctx, in)
		if err != nil || !strings.Contains(draft.Message.Fields["body"], raw) {
			t.Errorf("%s: custom template lost its own severity line", typ)
		}
		in.Event.SourceKind = "template_test"
		in.Draft.Fields = first.Resolution.Builtin.Fields
		in.Draft.TemplateID = shared.ID(first.Resolution.Builtin.Ref)
		test, err := h.svc.RenderMessage(h.ctx, in)
		if err != nil || test.Message.Fields["body"] != first.Message.Fields["body"] {
			t.Errorf("%s: queued test differs from preview", typ)
		}
	}
}

func TestBuiltinLifecycleCopyDistinguishesActionAndSeverity(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	for _, locale := range []tenancy.Locale{tenancy.LocaleEnglish, tenancy.LocaleVietnamese} {
		for _, family := range []domain.TemplateFamily{domain.FamilyChat, domain.FamilyEmail, domain.FamilyPager} {
			seen := map[string]bool{}
			for _, event := range []domain.EventType{domain.EventRiskAcceptanceCreated, domain.EventRiskAcceptanceExpiring, domain.EventRiskAcceptanceExpired, domain.EventSLABreached} {
				out, _ := renderBuiltinMatrix(t, h, event, family, domain.DataClassSignal, locale)
				text := string(mustJSON(t, out))
				if !strings.Contains(text, "critical") || !strings.Contains(text, "low") {
					t.Fatalf("%s/%s/%s omitted distinct severity and SLA tier: %s", event, family, locale, text)
				}
				label := out.Fields["title"] + out.Fields["subject"] + out.Fields["summary"]
				if label == "" || seen[label] {
					t.Fatalf("%s/%s/%s has indistinguishable lifecycle action", event, family, locale)
				}
				seen[label] = true
			}
		}
	}
}

func TestBuiltinTemplatesCompileAgainstEveryDeclaredSchema(t *testing.T) {
	for _, template := range notificationbuiltin.New().List() {
		if err := validateTemplateContent(template.TemplateKey, template.Fields); err != nil {
			t.Fatalf("%s does not compile: %v", template.Ref, err)
		}
	}
}

func TestBuiltinSignalMessageDoesNotExposeSummarySnapshotValues(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.DataClass = domain.DataClassSignal
	event := domain.Event{
		TenantID: "tenant-r", ID: "builtin-scan", Type: domain.EventScanCompleted, SchemaVersion: 2,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"scan.completed","event_label":"Scan completed","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"sast","total_count":"3","title":"SUMMARY-SECRET","summary":"SUMMARY-SECRET","engagement_name":"SUMMARY-SECRET","target":"SUMMARY-SECRET"}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil || out.Resolution.Tier != TierBuiltin {
		t.Fatalf("render = %+v, %v", out, err)
	}
	if got := out.Message.Fields["body"] + out.Message.Fields["title"]; strings.Contains(got, "SUMMARY-SECRET") || !strings.Contains(got, "sast") {
		t.Fatalf("signal output = %q", got)
	}
}

func TestBuiltinScanKeepsOlderSnapshotsUsefulWithoutBlankCounts(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.DataClass = domain.DataClassSignal
	event := domain.Event{
		TenantID: "tenant-r", ID: "builtin-scan-v1", Type: domain.EventScanCompleted, SchemaVersion: 1,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"scan.completed","event_label":"Scan completed","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"sast"}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil || !strings.Contains(out.Message.Fields["body"], "Findings: unavailable") || strings.Contains(out.Message.Fields["body"], "critical ") {
		t.Fatalf("older scan render = %+v, %v", out, err)
	}
}

func TestBuiltinRunOmitsUnavailableCounts(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.DataClass = domain.DataClassSignal
	event := domain.Event{
		TenantID: "tenant-r", ID: "builtin-dast-no-counts", Type: domain.EventDASTRunFinished, SchemaVersion: 1,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"dast.run_finished","event_label":"DAST run finished","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"dast","outcome":"partial","provider":"dast","counts_available":"false","severity_counts_available":"false"}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil || !strings.Contains(out.Message.Fields["body"], "Findings: unavailable") || strings.Contains(out.Message.Fields["body"], "critical 0") {
		t.Fatalf("run without counts render = %+v, %v", out, err)
	}
}

func TestBuiltinScanContentFollowsTheEffectiveDataClass(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	event := domain.Event{
		TenantID: "tenant-r", ID: "class-scan", Type: domain.EventScanCompleted, SchemaVersion: 2,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"scan.completed","event_label":"Scan completed","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"sast","total_count":"12","critical_count":"1","high_count":"2","medium_count":"3","low_count":"4","info_count":"2","new_count":"2","fixed_count":"1","unchanged_count":"9","delta_available":"true","engagement_name":"Assessment Delta","target":"https://target.example"},"lists":{"findings":[{"id":"f-1","severity":"high","title":"Detail finding","status":"new"}]}}`),
	}
	for _, tc := range []struct {
		class       domain.DataClass
		mustContain []string
		mustOmit    []string
	}{
		{domain.DataClassSignal, []string{"critical 1", "Changes: 2 new, 1 fixed, 9 unchanged"}, []string{"Assessment Delta", "target.example", "Detail finding"}},
		{domain.DataClassSummary, []string{"Assessment Delta", `target\.example`}, []string{"Detail finding"}},
		{domain.DataClassDetail, []string{"Assessment Delta", `target\.example`, "Detail finding"}, nil},
	} {
		t.Run(string(tc.class), func(t *testing.T) {
			channel := h.channel
			channel.DataClass = tc.class
			out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
			if err != nil || out.Resolution.Tier != TierBuiltin {
				t.Fatalf("render = %+v, %v", out, err)
			}
			body := out.Message.Fields["body"]
			for _, want := range tc.mustContain {
				if !strings.Contains(body, want) {
					t.Errorf("%s body misses %q: %s", tc.class, want, body)
				}
			}
			for _, unwanted := range tc.mustOmit {
				if strings.Contains(body, unwanted) {
					t.Errorf("%s body leaks %q: %s", tc.class, unwanted, body)
				}
			}
		})
	}
}

func TestRenderMessagePassesOnlyDetailListsToTemplates(t *testing.T) {
	h := newRenderHarness(t)
	event := domain.Event{
		TenantID: "tenant-r", ID: "list-scan", Type: domain.EventScanCompleted, SchemaVersion: 2,
		Context: json.RawMessage(`{"vars":{"event_type":"scan.completed","event_label":"Scan completed","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"sast"},"lists":{"findings":[{"id":"f-1","severity":"high","title":"Do not leak below detail","status":"new"}]}}`),
	}
	draft := &domain.TemplateVersion{TemplateID: shared.ID("list-template"), Version: 1, Fields: map[string]string{"title": "{{.scan_kind}}", "body": "{{range .findings}}{{.id}} {{.title}}{{end}}"}}
	detail := h.channel
	detail.DataClass = domain.DataClassDetail
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: detail, Event: event, Draft: draft})
	if err != nil || !strings.Contains(out.Message.Fields["body"], "Do not leak below detail") {
		t.Fatalf("detail list render = %+v, %v", out, err)
	}
	signal := detail
	signal.DataClass = domain.DataClassSignal
	out, err = h.svc.RenderMessage(context.Background(), RenderInput{Channel: signal, Event: event, Draft: draft})
	if err != nil || strings.Contains(out.Message.Fields["body"], "Do not leak below detail") {
		t.Fatalf("signal list render = %+v, %v", out, err)
	}
}

func TestDefaultWebhookEnvelopeKeepsRFC3339AndFiltersContext(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.Type = domain.ChannelWebhook
	channel.DataClass = domain.DataClassSignal
	event := domain.Event{
		TenantID: "tenant-r", ID: "webhook-scan", Type: domain.EventScanCompleted, SchemaVersion: 2,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"scan.completed","occurred_at":"2026-10-02T09:00:00.123456789Z","scan_kind":"sast","title":"SUMMARY-SECRET"}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Version string                 `json:"version"`
		Data    domain.TemplateContext `json:"data"`
	}
	if err := json.Unmarshal(out.WebhookBody, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != domain.WebhookEnvelopeVersion || envelope.Data.Vars["occurred_at"] != "2026-10-02T09:00:00.123456789Z" || envelope.Data.Vars["title"] != "" {
		t.Fatalf("default envelope = %s", out.WebhookBody)
	}
}

func TestDefaultWebhookEnvelopeIncludesOnlyFilteredDetailLists(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	channel := h.channel
	channel.Type = domain.ChannelWebhook
	channel.DataClass = domain.DataClassDetail
	event := domain.Event{
		TenantID: "tenant-r", ID: "webhook-detail-scan", Type: domain.EventScanCompleted, SchemaVersion: 2,
		OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context:    json.RawMessage(`{"vars":{"event_type":"scan.completed","occurred_at":"2026-10-02T09:00:00Z","unexpected":"RAW-SECRET"},"lists":{"findings":[{"id":"f-1","severity":"high","title":"Allowed at detail","status":"new","extra":"RAW-SECRET"}]}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Data domain.TemplateContext `json:"data"`
	}
	if err := json.Unmarshal(out.WebhookBody, &envelope); err != nil {
		t.Fatal(err)
	}
	items := envelope.Data.Lists["findings"]
	if len(items) != 1 || items[0]["title"] != "Allowed at detail" || items[0]["extra"] != "" || envelope.Data.Vars["unexpected"] != "" {
		t.Fatalf("detail envelope context = %#v", envelope.Data)
	}
}

func TestDefaultWebhookEnvelopeIncludesOnlyTrustedTypedLinks(t *testing.T) {
	h := newRenderHarness(t)
	h.svc.SetBuiltinTemplates(notificationbuiltin.New())
	builder, err := consolelink.NewBuilder("https://console.example/app")
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetConsoleLinkBuilder(builder)
	channel := h.channel
	channel.Type = domain.ChannelWebhook
	event := domain.Event{
		TenantID: "tenant-r", ID: "webhook-scan-link", Type: domain.EventScanCompleted, SchemaVersion: 2,
		EngagementID: "engagement-1", SubjectID: "scan-1", OccurredAt: time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC),
		Context: json.RawMessage(`{"vars":{"event_type":"scan.completed","occurred_at":"2026-10-02T09:00:00Z","scan_kind":"sast","total_count":"0","critical_count":"0","high_count":"0","medium_count":"0","low_count":"0","info_count":"0","delta_available":"false"}}`),
	}
	out, err := h.svc.RenderMessage(context.Background(), RenderInput{Channel: channel, Event: event})
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Links []domain.WebhookLink `json:"links"`
	}
	if err := json.Unmarshal(out.WebhookBody, &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope.Links) != 1 || envelope.Links[0] != (domain.WebhookLink{Label: "Open scan", URL: "https://console.example/app/engagements/engagement-1/scanruns#scan-scan-1"}) {
		t.Fatalf("webhook links = %#v", envelope.Links)
	}
}
