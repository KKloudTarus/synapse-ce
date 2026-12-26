package dastprobe

import (
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestRequireHostName(t *testing.T) {
	refused := []string{
		"http://203.0.113.50:8000/",
		"https://203.0.113.50",
		"https://203.0.113.50./",
		"https://[2001:db8::50]/",
		"http://[2001:db8::50]:8000/path",
		"https://[fe80::1%25eth0]/",
		"https://[::ffff:203.0.113.50]/",
		"https://[::1]/",
		"http://127.0.0.1/",
		"http://2130706433/",
		"http://0x7f.0.0.1/",
		"http://0177.0.0.1/",
		"http://0x7f000001/",
		"https://２０３.0.113.50/",
		"https://203。0。113。50/",
	}
	for _, raw := range refused {
		err := RequireHostName(raw)
		if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), HostNameRequiredMessage) {
			t.Errorf("RequireHostName(%q) err=%v, want the host name error", raw, err)
		}
	}
	accepted := []string{
		"https://app.example.test",
		"http://app.example.test:8000/login",
		"https://example.com./",
		"https://1password.com/",
		"https://203.0.113.50.example.test/",
		"https://0x7f.example.test/",
		"https://xn--bcher-kva.example/",
		"http://localhost:8080/",
		"https://deadbeef/",
		"https://bücher.example/",
		"https://my_app.example.test/",
	}
	for _, raw := range accepted {
		if err := RequireHostName(raw); err != nil {
			t.Errorf("RequireHostName(%q) err=%v, want accepted", raw, err)
		}
	}
	for _, raw := range []string{"", "not a url", "https://"} {
		if err := RequireHostName(raw); !errors.Is(err, shared.ErrValidation) || strings.Contains(err.Error(), HostNameRequiredMessage) {
			t.Errorf("RequireHostName(%q) err=%v, want a generic invalid URL error", raw, err)
		}
	}
}
