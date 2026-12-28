package advisory

import "regexp"

var (
	shortRecordID = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,63}|RHSA-[0-9]{4}:[0-9]{4,8})$`)
	cvePrefix     = regexp.MustCompile(`^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{1,19}`)
)

// InvalidRecordLabel identifies a rejected record without copying arbitrary
// provider text, URL credentials or control characters into diagnostics.
func InvalidRecordLabel(id string) string {
	if len(id) <= 64 && shortRecordID.MatchString(id) {
		return id
	}
	if prefix := cvePrefix.FindString(id); prefix != "" {
		return prefix + "..."
	}
	return "[redacted]"
}
