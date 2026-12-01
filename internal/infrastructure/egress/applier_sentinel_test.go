package egress

import "testing"

// The broker logs ErrUnavailable wrapped with the control that is missing. An AWS drill (#1559)
// found the sentinel itself said "ip/iptables not found" on a host that had both binaries and
// only lacked net.ipv4.ip_forward, so the log named two causes and one was false.
func TestErrUnavailableNamesNoMissingControl(t *testing.T) {
	if got := ErrUnavailable.Error(); got != "egress enforcement unavailable" {
		t.Fatalf("ErrUnavailable = %q, want the generic sentinel", got)
	}
}
