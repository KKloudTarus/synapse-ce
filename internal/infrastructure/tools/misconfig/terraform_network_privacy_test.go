package misconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestTerraformAzureRuleListDirection(t *testing.T) {
	for _, tc := range []struct{ dir, access, src, dst, want string }{
		{"Outbound", "Allow", "*", "10.0.0.0/8", ""},
		{"Outbound", "Allow", "0.0.0.0/0", "10.0.0.0/8", ""},
		{"Inbound", "Allow", "10.0.0.0/8", "0.0.0.0/0", ""},
		{"Outbound", "Allow", "*", "0.0.0.0/0", "open-egress"},
		{"Outbound", "Allow", "*", "*", "open-egress"},
		{"Outbound", "Deny", "*", "*", ""},
		{"Inbound", "Allow", "*", "*", "azure-nsg-open"},
	} {
		body := fmt.Sprintf(`resource "azurerm_network_security_group" "l" {
 security_rule = [{direction=%q, access=%q, protocol="Tcp", destination_port_range="22", source_address_prefix=%q, destination_address_prefix=%q}]
}`, tc.dir, tc.access, tc.src, tc.dst)
		rows := openRules(scan(t, map[string]string{"main.tf": body}))
		if tc.want == "" && len(rows) != 0 || tc.want != "" && (len(rows) != 1 || !strings.Contains(rows[0], tc.want+"|v4 tcp port 22; service: SSH.")) {
			t.Errorf("%+v got %v", tc, rows)
		}
	}
}
func TestTerraformRuleListCallerPrivacy(t *testing.T) {
	for _, tc := range []struct{ resource, attr, rule string }{
		{"aws_security_group", "ingress", `from_port=22,to_port=22,protocol="raw-text",cidr_blocks=["0.0.0.0/0"]`},
		{"aws_security_group", "ingress", `from_port="raw-text",to_port=22,protocol="tcp",cidr_blocks=["0.0.0.0/0"]`},
		{"azurerm_network_security_group", "security_rule", `direction="Inbound",access="Allow",protocol="Tcp",destination_port_range="raw-text",source_address_prefix="*"`},
	} {
		fs := scan(t, map[string]string{"main.tf": fmt.Sprintf(`module "m" {
 source = "./sg"
 r = [{%s}]
}`, tc.rule), "sg/main.tf": fmt.Sprintf(`variable "r" {}
resource %q "l" {
 %s = var.r
}`, tc.resource, tc.attr)})
		rows := openRules(fs)
		if len(rows) != 1 || !strings.Contains(rows[0], "unclassified") || strings.Contains(fmt.Sprint(fs), "raw-text") {
			t.Errorf("%s unsafe or missing finding %v", tc.rule, rows)
		}
	}
}
