package misconfig

import (
	"fmt"
	"strings"
	"testing"
)

func TestTerraformCallerPortMovesToSecondObject(t *testing.T) {
	const module = "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n ingress = var.r\n}\n"
	open := func(port int) string {
		return fmt.Sprintf(`{ from_port = %d, to_port = %d, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`, port, port)
	}
	var root strings.Builder
	for i, value := range []string{open(22), open(3389) + ", " + open(22), open(3389)} {
		fmt.Fprintf(&root, "module \"m%d\" {\n source = \"./sg\"\n r = [%s]\n}\n", i, value)
	}
	for file, body := range map[string]string{"sg/main.tf": module, "sg/main.tf.json": `{"variable":{"r":{}},"resource":{"aws_security_group":{"l":{"ingress":"${var.r}"}}}}`} {
		got := openRules(scan(t, map[string]string{"main.tf": root.String(), file: body}))
		if len(got) != 2 || !strings.Contains(got[0], "SSH.|") || !strings.Contains(got[1], "RDP.|ingress cidr_blocks tcp port 3389") {
			t.Errorf("%s open rules %q", file, got)
		}
	}
}

func TestTerraformAzureCallersKeepBothFamilies(t *testing.T) {
	const module = "variable \"r\" {}\nresource \"azurerm_network_security_group\" \"l\" {\n security_rule = var.r\n}\n"
	var root strings.Builder
	for i, prefix := range []string{"0.0.0.0/0", "::/0", "::/0"} {
		fmt.Fprintf(&root, `module "m%d" {
 source = "./sg"
 r = [{ access = "Allow", direction = "Inbound", protocol = "Tcp", destination_port_range = "22", source_address_prefixes = ["%s"] }]
}
`, i, prefix)
	}
	got := openRules(scan(t, map[string]string{"main.tf": root.String(), "sg/main.tf": module}))
	if len(got) != 2 || !strings.Contains(got[0], "v4 tcp port 22") || !strings.Contains(got[1], "v6 tcp port 22") {
		t.Fatalf("open rules %q", got)
	}
}
