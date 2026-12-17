package messageformat

import (
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/msgmarkdown"
	"github.com/KKloudTarus/synapse-ce/internal/domain/msgtemplate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/tenancy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Keep the source and typed severity separate from the template's title and its length limit.
func chatContext(message ports.RenderedMessage) string {
	if severity := chatSeverity(message); severity != "" {
		return "Synapse · " + severity
	}
	return "Synapse"
}

func chatSeverity(message ports.RenderedMessage) string {
	label := severityLabel(message.Severity, message.Locale)
	if label == "" {
		return ""
	}
	if message.Locale == tenancy.LocaleVietnamese {
		if message.Severity == shared.SeverityInfo {
			return label
		}
		return "Mức độ " + strings.ToLower(label)
	}
	if message.Severity == shared.SeverityInfo {
		return "Informational"
	}
	return label + " severity"
}

func chatTitle(message ports.RenderedMessage) string {
	return headerText(msgmarkdown.Parse(msgtemplate.Sanitize(message.Fields["title"])))
}

func severityLabel(severity shared.Severity, locale tenancy.Locale) string {
	if locale == tenancy.LocaleVietnamese {
		switch severity {
		case shared.SeverityCritical:
			return "Nghiêm trọng"
		case shared.SeverityHigh:
			return "Cao"
		case shared.SeverityMedium:
			return "Trung bình"
		case shared.SeverityLow:
			return "Thấp"
		case shared.SeverityInfo:
			return "Thông tin"
		}
	}
	switch severity {
	case shared.SeverityCritical:
		return "Critical"
	case shared.SeverityHigh:
		return "High"
	case shared.SeverityMedium:
		return "Medium"
	case shared.SeverityLow:
		return "Low"
	case shared.SeverityInfo:
		return "Info"
	default:
		return ""
	}
}
