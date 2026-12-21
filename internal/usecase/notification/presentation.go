package notification

import (
	"strings"

	domain "github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Format only shipped, class-filtered copy. Keep the neutral fields intact for
// callers comparing the template output, and share display text with the preview.
func displayMessage(m ports.RenderedMessage, family domain.TemplateFamily) ports.RenderedMessage {
	if !m.Builtin {
		return m
	}
	vi := m.Locale == tenancy.LocaleVietnamese
	local := func(en, viLabel string) string {
		if vi {
			return viLabel
		}
		return en
	}
	state := func(v string) string {
		switch v {
		case "open":
			return local("Open", "Đang mở")
		case "draft":
			return local("Draft", "Bản nháp")
		case "triage":
			return local("Triage", "Đang phân loại")
		case "confirmed":
			return local("Confirmed", "Đã xác nhận")
		case "remediated":
			return local("Remediated", "Đã khắc phục")
		case "false\\_positive":
			return local("False positive", "Dương tính giả")
		case "approved":
			return local("Approved", "Đã phê duyệt")
		case "rejected":
			return local("Rejected", "Đã từ chối")
		case "pending":
			return local("Pending", "Đang chờ")
		case "failed":
			return local("Failed", "Thất bại")
		case "completed":
			return local("Completed", "Đã hoàn tất")
		case "active":
			return local("Active", "Đang hoạt động")
		case "hourly":
			return local("Hourly", "Hằng giờ")
		case "daily":
			return local("Daily", "Hằng ngày")
		case "weekly":
			return local("Weekly", "Hằng tuần")
		}
		return v
	}
	chat := family == domain.FamilyChat
	lines := strings.Split(m.Fields["body"], "\n")
	var lead string
	var digest bool
	out := lines[:0]
	for _, line := range lines {
		label, value, ok := strings.Cut(line, ": ")
		if !ok && !strings.HasPrefix(line, "- ") {
			if from, to, change := strings.Cut(line, " → "); change {
				label = local("Transition", "Chuyển trạng thái")
				if digest {
					label = local("Period", "Khoảng thời gian")
				}
				value = state(from) + " → " + state(to)
				ok = true
			}
		}
		if !ok || strings.HasPrefix(line, "- ") || label == "" || value == "" {
			out = append(out, line)
			continue
		}
		switch label {
		case "Kind", "Scan type", "Loại", "Loại quét":
			switch value {
			case "sast", "dast", "sca", "cspm":
				value = strings.ToUpper(value)
			}
		case "Status", "Trạng thái", "Result", "Kết quả", "Decision", "Quyết định":
			value = state(value)
		case "Chu kỳ", "Cadence":
			digest = true
			if cadence, count, found := strings.Cut(value, " · "); found {
				value = state(cadence) + " · " + count
			}
		case "Finding", "Phát hiện":
			if chat && lead == "" {
				lead = "**" + value + "**\n\n"
				continue
			}
		}
		if chat {
			out = append(out, "**"+label+":** "+value)
		} else {
			out = append(out, label+": "+value)
		}
	}
	m.Fields = domain.CloneFields(m.Fields)
	m.Fields["body"] = lead + strings.Join(out, "\n")
	return m
}
