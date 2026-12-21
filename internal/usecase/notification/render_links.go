package notification

import (
	"fmt"
	"net/url"
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/domain/consolelink"
	domain "github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// SetConsoleLinkBuilder enables typed, server-built console links in rendered chat and email
// messages. A deployment without a public console origin leaves it unset and sends no links.
func (s *Service) SetConsoleLinkBuilder(builder consolelink.Builder) {
	s.links = &builder
}

func (s *Service) renderLinks(event domain.Event) []ports.RenderedLink {
	return s.messageLinks(event, tenancy.LocaleEnglish)
}

func (s *Service) messageLinks(event domain.Event, locale tenancy.Locale) []ports.RenderedLink {
	localize := func(en, vi string) string {
		if locale == tenancy.LocaleVietnamese {
			return vi
		}
		return en
	}
	if s.links == nil {
		return nil
	}
	if event.SourceKind == "template_fixture" || event.SourceKind == "template_test" {
		if href, ok := s.links.Path("/settings/alerting"); ok {
			return []ports.RenderedLink{{Label: localize("Open notifications", "Xem thông báo"), URL: href}}
		}
		return nil
	}
	var (
		link  consolelink.Link
		label string
		err   error
	)
	switch event.Type {
	case domain.EventDigest:
		var links []ports.RenderedLink
		shown := 0
		limit := domain.MaxDigestItems
		if len(event.Context) > 0 {
			if context, err := domain.DecodeTemplateContext(event.Context); err == nil {
				limit = min(limit, len(context.Lists["items"]))
			}
		}
		ordered := append([]domain.DigestItem(nil), event.DigestItems...)
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].Event.OccurredAt.Equal(ordered[j].Event.OccurredAt) {
				return ordered[i].Event.ID < ordered[j].Event.ID
			}
			return ordered[i].Event.OccurredAt.Before(ordered[j].Event.OccurredAt)
		})
		for _, item := range ordered {
			if _, known := domain.LookupEvent(item.Event.Type); !known || item.Event.Type == domain.EventDigest {
				continue
			}
			if _, allowed := domain.EffectiveDataClass(domain.DataClassDetail, item.Override); !allowed {
				continue
			}
			shown++
			if shown > limit {
				break
			}
			for _, link := range s.messageLinks(item.Event, locale) {
				link.Label = fmt.Sprintf("%d · %s", shown, link.Label)
				links = append(links, link)
			}
		}
		if len(links) == 0 {
			if href, ok := s.links.Path("/settings/alerting"); ok {
				links = append(links, ports.RenderedLink{Label: localize("Open notifications", "Xem thông báo"), URL: href})
			}
		}
		return links

	case domain.EventApprovalRequested, domain.EventApprovalDecided, domain.EventApprovalTimedOut:
		kind := decodeEventData(event.Data).text("kind")
		path := ""
		switch kind {
		case "response":
			path = "/blueteam/response"
		case "agent":
			if _, err := s.links.Engagement(event.EngagementID); err == nil {
				path = "/engagements/" + url.PathEscape(event.EngagementID.String()) + "/agent"
			}
		}
		if href, ok := s.links.Path(path); ok {
			return []ports.RenderedLink{{Label: localize("Open approvals", "Xem yêu cầu phê duyệt"), URL: href}}
		}
		return nil
	case domain.EventResponseFinished:
		if href, ok := s.links.Path("/blueteam/response"); ok {
			return []ports.RenderedLink{{Label: localize("Open response", "Xem hoạt động ứng phó"), URL: href}}
		}
		return nil

	case domain.EventScanCompleted, domain.EventScanFailed:
		if !event.EngagementID.IsZero() && event.SubjectID != "" {
			link, err = s.links.Scan(event.EngagementID, shared.ID(event.SubjectID))
			label = localize("Open scan", "Xem lượt quét")
		}
	case domain.EventFindingCommented, domain.EventFindingMentioned, domain.EventSLAApproaching, domain.EventOwnershipChanged, domain.EventFindingCreated, domain.EventFindingStatusChanged, domain.EventFindingRetestCompleted, domain.EventSLABreached, domain.EventRiskAcceptanceCreated, domain.EventRiskAcceptanceExpiring, domain.EventRiskAcceptanceExpired:
		if !event.EngagementID.IsZero() && event.SubjectID != "" {
			link, err = s.links.Finding(event.EngagementID, shared.ID(event.SubjectID))
			label = localize("Open finding", "Xem phát hiện")
		}
	case domain.EventDASTRunFinished, domain.EventReconRunFinished, domain.EventCSPMRunFinished:
		if !event.EngagementID.IsZero() {
			link, err = s.links.Engagement(event.EngagementID)
			label = localize("Open engagement", "Xem đợt đánh giá")
		}
	case domain.EventIncidentCreated, domain.EventIncidentUpdated:
		if event.SubjectID != "" {
			link, err = s.links.Incident(shared.ID(event.SubjectID))
			label = localize("Open incident", "Xem sự cố")
		}
	case domain.EventEngagementCreated, domain.EventEngagementStatusChanged, domain.EventEngagementWindowStarting, domain.EventEngagementWindowEnding, domain.EventEvidenceChainBroken, domain.EventVulnerabilityAction:
		if !event.EngagementID.IsZero() {
			link, err = s.links.Engagement(event.EngagementID)
			label = localize("Open engagement", "Xem đợt đánh giá")
		}
	case domain.EventReportGenerated:
		data := decodeEventData(event.Data)
		switch domain.ReportGeneratedKind(data.text("report_kind")) {
		case domain.ReportKindEngagement:
			if !event.EngagementID.IsZero() {
				link, err = s.links.Engagement(event.EngagementID)
				label = localize("Open report", "Xem báo cáo")
			}
		case domain.ReportKindAssessmentCycle:
			if cycleID := shared.ID(data.text("cycle_id")); !cycleID.IsZero() {
				link, err = s.links.AssessmentCycle(cycleID)
				label = localize("Open report", "Xem báo cáo")
			}
		case domain.ReportKindProjectQuality:
			if projectKey := data.text("project_key"); projectKey != "" {
				link, err = s.links.Project(projectKey)
				label = localize("Open report", "Xem báo cáo")
			}
		}
	}
	if err != nil || link.Href() == "" {
		return nil
	}
	return []ports.RenderedLink{{Label: label, URL: link.Href()}}
}

func webhookLinks(links []ports.RenderedLink) []domain.WebhookLink {
	if len(links) == 0 {
		return nil
	}
	out := make([]domain.WebhookLink, len(links))
	for i, link := range links {
		out[i] = domain.WebhookLink{Label: link.Label, URL: link.URL}
	}
	return out
}
