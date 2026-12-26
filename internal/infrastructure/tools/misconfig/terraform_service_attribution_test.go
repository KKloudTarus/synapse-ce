package misconfig

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestTerraformServiceAttributionFixtureTable exercises a broad fixture table standing in for the
// archived 37-label evaluation table (not present in this repository). It checks IPv4, IPv6, UDP,
// all-protocol (-1/all/*), inline and separate rule resources, database/admin services, missing or
// invalid port bounds, mixed literal/unresolved port lists, GCP omitted ports, and Azure wildcard
// protocol with concrete destination ports.
func TestTerraformServiceAttributionFixtureTable(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		line     int
		ruleID   string
		resource string
		want     []string
		notWant  []string
	}{
		{
			name: "aws_security_group inline ipv4 ssh",
			src: `resource "aws_security_group" "bastion" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
			line:     6,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_security_group.bastion, ingress block at line 2",
			want:     []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 22", "service: SSH."},
		},
		{
			name: "aws_security_group inline ipv6 rdp",
			src: `resource "aws_security_group" "win" {
  ingress {
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}
`,
			line:     6,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_security_group.win, ingress block at line 2",
			want:     []string{"address family IPv6 (::/0)", "allows tcp port 3389", "service: RDP."},
		},
		{
			name: "aws_security_group_rule ipv4 postgres",
			src: `resource "aws_security_group_rule" "pg" {
  type              = "ingress"
  from_port         = 5432
  to_port           = 5432
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.db.id
}
`,
			line:     6,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_security_group_rule.pg",
			want:     []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 5432", "service: PostgreSQL."},
		},
		{
			name: "aws_vpc_security_group_ingress_rule ipv6 mysql",
			src: `resource "aws_vpc_security_group_ingress_rule" "mysql6" {
  security_group_id = aws_security_group.db.id
  from_port         = 3306
  to_port           = 3306
  ip_protocol       = "tcp"
  cidr_ipv6         = "::/0"
}
`,
			line:     6,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_vpc_security_group_ingress_rule.mysql6",
			want:     []string{"address family IPv6 (::/0)", "allows tcp port 3306", "service: MySQL."},
		},
		{
			name: "aws_vpc_security_group_ingress_rule ipv4 redis",
			src: `resource "aws_vpc_security_group_ingress_rule" "redis" {
  security_group_id = aws_security_group.cache.id
  from_port         = 6379
  to_port           = 6379
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:     6,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_vpc_security_group_ingress_rule.redis",
			want:     []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 6379", "service: Redis."},
		},
		{
			name: "aws_vpc_security_group_egress_rule ipv6 all protocols",
			src: `resource "aws_vpc_security_group_egress_rule" "out6" {
  security_group_id = aws_security_group.app.id
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
}
`,
			line:     4,
			ruleID:   "terraform-open-egress",
			resource: "Terraform aws_vpc_security_group_egress_rule.out6",
			want:     []string{"address family IPv6 (::/0)", "allows all protocols and ports", "generic network exposure"},
			notWant:  []string{"SSH", "RDP"},
		},
		{
			name: "aws_network_acl inline numeric tcp ssh",
			src: `resource "aws_network_acl" "pub" {
  vpc_id = aws_vpc.main.id
  ingress {
    protocol   = "6"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }
}
`,
			line:     7,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_network_acl.pub, ingress block at line 3",
			want:     []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 22", "service: SSH."},
		},
		{
			name: "aws_network_acl_rule ipv6 udp snmp",
			src: `resource "aws_network_acl_rule" "snmp6" {
  network_acl_id  = aws_network_acl.pub.id
  rule_number     = 110
  egress          = false
  protocol        = "17"
  rule_action     = "allow"
  ipv6_cidr_block = "::/0"
  from_port       = 161
  to_port         = 161
}
`,
			line:     7,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform aws_network_acl_rule.snmp6",
			want:     []string{"address family IPv6 (::/0)", "allows udp port 161", "service: SNMP."},
		},
		{
			name: "udp 22 stays unclassified and not ssh",
			src: `resource "aws_vpc_security_group_ingress_rule" "udp22" {
  security_group_id = aws_security_group.app.id
  from_port         = 22
  to_port           = 22
  ip_protocol       = "udp"
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"allows udp port 22", "unclassified: udp port 22 has no service label."},
			notWant: []string{"SSH"},
		},
		{
			name: "port range excluding ssh stays unclassified",
			src: `resource "aws_security_group_rule" "web_range" {
  type        = "ingress"
  from_port   = 80
  to_port     = 90
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"allows tcp port 80-90", "unclassified: the port range 80-90 covers more than one port."},
			notWant: []string{"SSH"},
		},
		{
			name: "missing to_port stays unclassified and names to_port",
			src: `resource "aws_vpc_security_group_ingress_rule" "missing_to" {
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = 22
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:    5,
			ruleID:  "terraform-open-cidr",
			want:    []string{"address family IPv4 (0.0.0.0/0)", "unclassified:", "to_port"},
			notWant: []string{"SSH", "tcp port 22"},
		},
		{
			name: "missing from_port stays unclassified and names from_port",
			src: `resource "aws_security_group_rule" "missing_from" {
  type        = "ingress"
  protocol    = "tcp"
  to_port     = 3389
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    5,
			ruleID:  "terraform-open-cidr",
			want:    []string{"address family IPv4 (0.0.0.0/0)", "unclassified:", "from_port"},
			notWant: []string{"RDP", "tcp port 3389"},
		},
		{
			name: "null to_port stays unclassified and names to_port",
			src: `resource "aws_vpc_security_group_ingress_rule" "null_to" {
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = null
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "to_port"},
			notWant: []string{"SSH", "tcp port 22"},
		},
		{
			name: "null ports report missing port",
			src: `resource "aws_vpc_security_group_ingress_rule" "null_ports" {
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = null
  to_port           = null
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"tcp, the rule sets no port", "unclassified: the rule sets no port."},
			notWant: []string{"not a literal value"},
		},
		{
			name: "null protocol reports missing protocol",
			src: `resource "aws_vpc_security_group_ingress_rule" "null_proto" {
  security_group_id = aws_security_group.web.id
  ip_protocol       = null
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"protocol not set", "unclassified: the rule sets no protocol."},
			notWant: []string{"SSH", "not a literal value"},
		},
		{
			name: "inverted port range stays unclassified without port 0",
			src: `resource "aws_security_group_rule" "inverted" {
  type        = "ingress"
  from_port   = 25
  to_port     = 20
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "25-20"},
			notWant: []string{"tcp port 0", "SSH"},
		},
		{
			name: "negative port on tcp stays unclassified without port 0",
			src: `resource "aws_security_group_rule" "neg" {
  type        = "ingress"
  from_port   = -1
  to_port     = -1
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "-1"},
			notWant: []string{"tcp port 0"},
		},
		{
			name: "out-of-range port above 65535 stays unclassified",
			src: `resource "aws_security_group_rule" "huge" {
  type        = "ingress"
  from_port   = 70000
  to_port     = 70000
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "70000"},
			notWant: []string{"tcp port 70000 has no service label", "tcp port 0"},
		},
		{
			name: "non-numeric quoted port stays unclassified without port 0",
			src: `resource "aws_security_group_rule" "nonnum" {
  type        = "ingress"
  from_port   = "abc"
  to_port     = "abc"
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "abc"},
			notWant: []string{"tcp port 0"},
		},
		{
			name: "gcp allow tcp without ports allows all tcp ports",
			src: `resource "google_compute_firewall" "all_tcp" {
  name    = "allow-all-tcp"
  network = "default"
  allow {
    protocol = "tcp"
  }
  source_ranges = ["0.0.0.0/0"]
}
`,
			line:     7,
			ruleID:   "terraform-open-cidr",
			resource: "Terraform google_compute_firewall.all_tcp",
			want:     []string{"allows tcp port 0-65535", "the port range 0-65535 covers more than one port"},
			notWant:  []string{"sets no port", "SSH"},
		},
		{
			name: "gcp one-line allow tcp without ports allows all tcp ports",
			src: `resource "google_compute_firewall" "all_tcp_one" {
  name    = "allow-all-tcp"
  network = "default"
  allow { protocol = "tcp" }
  source_ranges = ["::/0"]
}
`,
			line:    5,
			ruleID:  "terraform-open-cidr",
			want:    []string{"address family IPv6 (::/0)", "allows tcp port 0-65535", "the port range 0-65535 covers more than one port"},
			notWant: []string{"sets no port"},
		},
		{
			name: "gcp mixed literal and unresolved ports stays unclassified",
			src: `variable "extra" {}
resource "google_compute_firewall" "mixed" {
  name    = "mixed"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22", var.extra]
  }
  source_ranges = ["0.0.0.0/0"]
}
`,
			line:    9,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified: the port is not a literal value."},
			notWant: []string{"SSH"},
		},
		{
			name: "gcp integer literal in ports list",
			src: `resource "google_compute_firewall" "num" {
  name    = "num"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = [22]
  }
  source_ranges = ["0.0.0.0/0"]
}
`,
			line:   8,
			ruleID: "terraform-open-cidr",
			want:   []string{"allows tcp port 22", "service: SSH."},
		},
		{
			name: "azure mixed literal and unresolved destination_port_ranges stays unclassified",
			src: `variable "extra" {}
resource "azurerm_network_security_rule" "mixed" {
  name                    = "mixed"
  direction               = "Inbound"
  access                  = "Allow"
  protocol                = "Tcp"
  destination_port_ranges = ["22", var.extra]
  source_address_prefix   = "*"
}
`,
			line:    8,
			ruleID:  "terraform-azure-nsg-open",
			want:    []string{"unclassified: the port is not a literal value."},
			notWant: []string{"SSH"},
		},
		{
			name: "azure destination_port_range preserved beside null destination_port_ranges",
			src: `resource "azurerm_network_security_rule" "ssh_null" {
  name                    = "ssh"
  direction               = "Inbound"
  access                  = "Allow"
  protocol                = "Tcp"
  destination_port_range  = "22"
  destination_port_ranges = null
  source_address_prefix   = "*"
}
`,
			line:   8,
			ruleID: "terraform-azure-nsg-open",
			want:   []string{"address family any address (*)", "allows tcp port 22", "service: SSH."},
		},
		{
			name: "azure destination_port_ranges preserved beside empty destination_port_range",
			src: `resource "azurerm_network_security_rule" "ssh_empty" {
  name                    = "ssh"
  direction               = "Inbound"
  access                  = "Allow"
  protocol                = "Tcp"
  destination_port_range  = ""
  destination_port_ranges = ["22"]
  source_address_prefix   = "*"
}
`,
			line:   8,
			ruleID: "terraform-azure-nsg-open",
			want:   []string{"allows tcp port 22", "service: SSH."},
		},
		{
			name: "azure wildcard protocol on port 22 names port 22 without claiming all ports or ssh",
			src: `resource "azurerm_network_security_rule" "any_proto_22" {
  name                   = "port22"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "*"
  destination_port_range = "22"
  source_address_prefix  = "*"
}
`,
			line:    7,
			ruleID:  "terraform-azure-nsg-open",
			want:    []string{"all protocols on port 22", "unclassified:"},
			notWant: []string{"all protocols and ports", "SSH"},
		},
		{
			name: "azure wildcard protocol with wildcard port stays generic all protocols and ports",
			src: `resource "azurerm_network_security_rule" "any_all" {
  name                   = "all"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "*"
  destination_port_range = "*"
  source_address_prefix  = "*"
}
`,
			line:    7,
			ruleID:  "terraform-azure-nsg-open",
			want:    []string{"allows all protocols and ports", "generic network exposure"},
			notWant: []string{"SSH"},
		},
		{
			name: "multiline ports list in an unparsed file still reads ssh",
			src: `resource "google_compute_firewall" "ssh" {
  name    = "ssh"
  network = "default"
  allow {
    protocol = "tcp"
    ports = [
      "22",
    ]
  }
  source_ranges = ["0.0.0.0/0"]
}
resource "aws_s3_bucket" "broken" {
  bucket =
}
`,
			line:   10,
			ruleID: "terraform-open-cidr",
			want:   []string{"allows tcp port 22", "service: SSH."},
		},
		{
			name: "multiline azure destination_port_ranges in an unparsed file still reads rdp",
			src: `resource "azurerm_network_security_rule" "rdp" {
  name      = "rdp"
  direction = "Inbound"
  access    = "Allow"
  protocol  = "Tcp"
  destination_port_ranges = [
    "3389",
  ]
  source_address_prefix = "*"
}
resource "aws_s3_bucket" "broken" {
  bucket =
}
`,
			line:   9,
			ruleID: "terraform-azure-nsg-open",
			want:   []string{"allows tcp port 3389", "service: RDP."},
		},
		{
			name: "openstack missing port_range_max names port_range_max",
			src: `resource "openstack_networking_secgroup_rule_v2" "ssh" {
  direction        = "ingress"
  protocol         = "tcp"
  port_range_min   = 22
  remote_ip_prefix = "0.0.0.0/0"
}
`,
			line:    5,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "port_range_max"},
			notWant: []string{"SSH"},
		},
		{
			name: "openstack missing port_range_min names port_range_min",
			src: `resource "openstack_networking_secgroup_rule_v2" "ssh" {
  direction        = "ingress"
  protocol         = "tcp"
  port_range_max   = 22
  remote_ip_prefix = "0.0.0.0/0"
}
`,
			line:    5,
			ruleID:  "terraform-open-cidr",
			want:    []string{"unclassified:", "port_range_min"},
			notWant: []string{"SSH"},
		},
		{
			name: "azure destination_port_range preserved beside empty destination_port_ranges",
			src: `resource "azurerm_network_security_rule" "ssh_empty_list" {
  name                    = "ssh"
  direction               = "Inbound"
  access                  = "Allow"
  protocol                = "Tcp"
  destination_port_range  = "22"
  destination_port_ranges = []
  source_address_prefix   = "*"
}
`,
			line:   8,
			ruleID: "terraform-azure-nsg-open",
			want:   []string{"allows tcp port 22", "service: SSH."},
		},
		{
			name: "azure empty destination_port_range alone reports missing destination port",
			src: `resource "azurerm_network_security_rule" "no_dst" {
  name                   = "empty"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "Tcp"
  destination_port_range = ""
  source_address_prefix  = "*"
}
`,
			line:    7,
			ruleID:  "terraform-azure-nsg-open",
			want:    []string{"unclassified: the rule sets no destination port."},
			notWant: []string{"SSH"},
		},
		{
			name: "azure single-port hyphenated range 22-22 resolves to ssh",
			src: `resource "azurerm_network_security_rule" "ssh_dash" {
  name                   = "ssh"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "Tcp"
  destination_port_range = "22-22"
  source_address_prefix  = "0.0.0.0/0"
}
`,
			line:   7,
			ruleID: "terraform-open-cidr",
			want:   []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 22-22", "service: SSH."},
		},
		{
			name: "azure out-of-range port 70000 stays unclassified",
			src: `resource "azurerm_network_security_rule" "bad_port" {
  name                   = "bad"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "Tcp"
  destination_port_range = "70000"
  source_address_prefix  = "*"
}
`,
			line:    7,
			ruleID:  "terraform-azure-nsg-open",
			want:    []string{"unclassified: the port 70000 is not a literal port or range."},
			notWant: []string{"tcp port 70000 has no service label"},
		},
		{
			name: "gcp database ports mongodb and mssql across ipv4 and ipv6",
			src: `resource "google_compute_firewall" "dbs" {
  name    = "dbs"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["1433"]
  }
  allow {
    protocol = "tcp"
    ports    = ["27017"]
  }
  source_ranges = ["0.0.0.0/0", "::/0"]
}
`,
			line:   12,
			ruleID: "terraform-open-cidr",
			want:   []string{"address family IPv4 (0.0.0.0/0) and IPv6 (::/0)", "allows tcp port 1433; tcp port 27017", "service: Microsoft SQL Server; MongoDB."},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := scan(t, map[string]string{"net.tf": tc.src})
			f := openNetworkFindingAt(t, fs, "net.tf", tc.line)
			if tc.ruleID != "" && f.RuleID != tc.ruleID {
				t.Errorf("RuleID = %q, want %q (desc: %s)", f.RuleID, tc.ruleID, f.Description)
			}
			if tc.resource != "" && f.Resource != tc.resource {
				t.Errorf("Resource = %q, want %q", f.Resource, tc.resource)
			}
			for _, w := range tc.want {
				if !strings.Contains(f.Description, w) {
					t.Errorf("description lacks %q:\n%s", w, f.Description)
				}
			}
			for _, nw := range tc.notWant {
				if strings.Contains(f.Description, nw) {
					t.Errorf("description must not contain %q:\n%s", nw, f.Description)
				}
			}
		})
	}
}

// TestTerraformServiceAttributionIsolationAndStructure checks that nested maps, quoted braces,
// inline /* */ comments, dynamic blocks, and one-line blocks never leak direction, action, port,
// protocol, or CIDR across scopes.
func TestTerraformServiceAttributionIsolationAndStructure(t *testing.T) {
	t.Run("nested tags with action=deny do not suppress open ingress", func(t *testing.T) {
		fs := scan(t, map[string]string{"net.tf": `variable "env" {}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
  tags = {
    Name   = var.env
    action = "deny"
  }
}
`})
		f := openNetworkFindingAt(t, fs, "net.tf", 7)
		if f.RuleID != "terraform-open-cidr" {
			t.Fatalf("RuleID = %q, want terraform-open-cidr", f.RuleID)
		}
		if !strings.Contains(f.Description, "service: SSH.") {
			t.Fatalf("expected SSH attribution:\n%s", f.Description)
		}
	})

	t.Run("nested tags with type=egress do not reclassify ingress as egress", func(t *testing.T) {
		fs := scan(t, map[string]string{"net.tf": `variable "env" {}
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
  tags = {
    Name = var.env
    type = "egress"
  }
}
`})
		f := openNetworkFindingAt(t, fs, "net.tf", 7)
		if f.RuleID != "terraform-open-cidr" {
			t.Fatalf("RuleID = %q, want terraform-open-cidr", f.RuleID)
		}
	})

	t.Run("quoted closing brace in description preserves egress block and resource stack", func(t *testing.T) {
		fs := scan(t, map[string]string{"net.tf": `resource "aws_security_group" "web" {
  egress {
    description = "allow } all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    description = "close }} ssh"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`})
		eg := openNetworkFindingAt(t, fs, "net.tf", 7)
		if eg.RuleID != "terraform-open-egress" {
			t.Errorf("egress RuleID = %q, want terraform-open-egress", eg.RuleID)
		}
		if want := "Terraform aws_security_group.web, egress block at line 2"; eg.Resource != want {
			t.Errorf("egress Resource = %q, want %q", eg.Resource, want)
		}
		in := openNetworkFindingAt(t, fs, "net.tf", 14)
		if in.RuleID != "terraform-open-cidr" {
			t.Errorf("ingress RuleID = %q, want terraform-open-cidr", in.RuleID)
		}
		if want := "Terraform aws_security_group.web, ingress block at line 9"; in.Resource != want {
			t.Errorf("ingress Resource = %q, want %q", in.Resource, want)
		}
		if !strings.Contains(in.Description, "service: SSH.") {
			t.Errorf("ingress description missing SSH:\n%s", in.Description)
		}
	})

	t.Run("inline block comments do not break literals, family, or deny action", func(t *testing.T) {
		fs := scan(t, map[string]string{
			"allow.tf": `resource "aws_security_group_rule" "ssh" {
  type        = "ingress" /* inbound */
  from_port   = 22 /* ssh */
  to_port     = 22 /* ssh */
  protocol    = "tcp" /* protocol = "udp" */
  cidr_blocks = ["0.0.0.0/0"] /* not "::/0" */
}
`,
			"deny.tf": `resource "azurerm_network_security_rule" "deny" {
  direction             = "Inbound"
  /* blocked */ access  = "Deny"
  protocol              = "Tcp"
  destination_port_range = "22"
  source_address_prefix = "*"
}
`,
		})
		f := openNetworkFindingAt(t, fs, "allow.tf", 6)
		if !strings.Contains(f.Description, "address family IPv4 (0.0.0.0/0); allows tcp port 22; service: SSH.") {
			t.Errorf("inline comment broke attribution:\n%s", f.Description)
		}
		if strings.Contains(f.Description, "IPv6") {
			t.Errorf("commented ::/0 poisoned address family:\n%s", f.Description)
		}
		for _, fi := range fs {
			if fi.File == "deny.tf" && (fi.RuleID == "terraform-azure-nsg-open" || fi.RuleID == "terraform-open-cidr") {
				t.Errorf("deny rule with leading inline block comment must not be reported: %+v", fi)
			}
		}
	})

	t.Run("dynamic egress and ingress blocks preserve direction and block identity", func(t *testing.T) {
		fs := scan(t, map[string]string{"dyn.tf": `variable "ports" {
  default = [1]
}
resource "aws_security_group" "app" {
  description = "app"
  dynamic "egress" {
    for_each = var.ports
    content {
      from_port   = 0
      to_port     = 0
      protocol    = "-1"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
`})
		eg := openNetworkFindingAt(t, fs, "dyn.tf", 12)
		if eg.RuleID != "terraform-open-egress" {
			t.Errorf("dynamic egress RuleID = %q, want terraform-open-egress", eg.RuleID)
		}
		if !strings.Contains(eg.Resource, "aws_security_group.app, egress block at line") {
			t.Errorf("dynamic egress Resource = %q, want egress block identity", eg.Resource)
		}
		in := openNetworkFindingAt(t, fs, "dyn.tf", 21)
		if in.RuleID != "terraform-open-cidr" {
			t.Errorf("dynamic ingress RuleID = %q, want terraform-open-cidr", in.RuleID)
		}
		if !strings.Contains(in.Resource, "aws_security_group.app, ingress block at line") {
			t.Errorf("dynamic ingress Resource = %q, want ingress block identity", in.Resource)
		}
		if !strings.Contains(in.Description, "service: SSH.") {
			t.Errorf("dynamic ingress description missing SSH:\n%s", in.Description)
		}
	})

	t.Run("one-line security_rule carries self-contained attribution and ignores sibling deny", func(t *testing.T) {
		fs := scan(t, map[string]string{"one.tf": `resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                   = "deny-all"
    access                 = "Deny"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }
  security_rule { source_address_prefix = "*" }
}
`})
		f := openNetworkFindingAt(t, fs, "one.tf", 9)
		if f.RuleID != "terraform-azure-nsg-open" {
			t.Errorf("RuleID = %q, want terraform-azure-nsg-open", f.RuleID)
		}
		if want := "Terraform azurerm_network_security_group.nsg, security_rule block at line 9"; f.Resource != want {
			t.Errorf("Resource = %q, want %q", f.Resource, want)
		}
		if !strings.Contains(f.Description, "Attribution: address family any address (*); allows protocol not set; service: unclassified: the rule sets no protocol.") {
			t.Errorf("one-line security_rule missing self-contained attribution:\n%s", f.Description)
		}
		if strings.Contains(f.Description, "SSH") {
			t.Errorf("one-line security_rule borrowed SSH from sibling:\n%s", f.Description)
		}
	})
}

// TestTerraformServiceAttributionForEachInstances verifies that for_each rule resources keep every
// open instance with its own service attribution and never let an unexpanded merged finding hide
// resolved per-instance services.
func TestTerraformServiceAttributionForEachInstances(t *testing.T) {
	t.Run("multiple open for_each instances are all kept with distinct ListItem", func(t *testing.T) {
		fs := scan(t, map[string]string{"fe.tf": `resource "aws_security_group_rule" "rules" {
  for_each = {
    ssh = { from = 22, to = 22, proto = "tcp", cidr = "0.0.0.0/0" }
    rdp = { from = 3389, to = 3389, proto = "tcp", cidr = "0.0.0.0/0" }
  }
  type              = "ingress"
  from_port         = each.value.from
  to_port           = each.value.to
  protocol          = each.value.proto
  cidr_blocks       = [each.value.cidr]
  security_group_id = aws_security_group.web.id
  description       = each.key
}
`})
		open := countRule(fs, "terraform-open-cidr")
		if len(open) != 2 {
			t.Fatalf("got %d open-cidr findings, want 2 (rdp and ssh): %+v", len(open), open)
		}
		var descs []string
		items := map[string]bool{}
		for _, f := range open {
			descs = append(descs, f.Description)
			if items[f.ListItem] {
				t.Errorf("duplicate ListItem %q across for_each findings: %+v", f.ListItem, open)
			}
			items[f.ListItem] = true
		}
		joined := strings.Join(descs, "\n")
		for _, want := range []string{"allows tcp port 22; service: SSH.", `(for_each instance "ssh")`, "allows tcp port 3389; service: RDP.", `(for_each instance "rdp")`} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q in findings:\n%s", want, joined)
			}
		}
	})

	t.Run("literal open cidr with per-instance port/protocol resolves instances instead of merged unclassified", func(t *testing.T) {
		fs := scan(t, map[string]string{"fe_lit.tf": `resource "aws_vpc_security_group_ingress_rule" "public" {
  for_each = {
    ssh = { port = 22, proto = "tcp" }
    udp = { port = 22, proto = "udp" }
  }
  security_group_id = aws_security_group.web.id
  from_port         = each.value.port
  to_port           = each.value.port
  ip_protocol       = each.value.proto
  cidr_ipv4         = "0.0.0.0/0"
  description       = each.key
}
`})
		open := countRule(fs, "terraform-open-cidr")
		if len(open) != 2 {
			t.Fatalf("got %d open-cidr findings, want 2 resolved instances: %+v", len(open), open)
		}
		var sawSSH, sawUDP bool
		for _, f := range open {
			if strings.Contains(f.Description, "each.value") {
				t.Errorf("unexpanded merged finding leaked into output: %s", f.Description)
			}
			if strings.Contains(f.Description, "allows tcp port 22; service: SSH.") && strings.Contains(f.Description, `(for_each instance "ssh")`) {
				sawSSH = true
			}
			if strings.Contains(f.Description, "allows udp port 22; service: unclassified: udp port 22 has no service label.") && strings.Contains(f.Description, `(for_each instance "udp")`) {
				sawUDP = true
			}
		}
		if !sawSSH || !sawUDP {
			t.Fatalf("expected both SSH and UDP-22 resolved instances, got %+v", open)
		}
	})

	t.Run("single open for_each instance keeps empty ListItem", func(t *testing.T) {
		fs := scan(t, map[string]string{"fe_one.tf": `resource "aws_security_group_rule" "rules" {
  for_each = {
    ssh     = { cidr = "0.0.0.0/0" }
    private = { cidr = "10.0.0.0/8" }
  }
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = [each.value.cidr]
  security_group_id = aws_security_group.web.id
  description       = each.key
}
`})
		open := countRule(fs, "terraform-open-cidr")
		if len(open) != 1 {
			t.Fatalf("got %d open-cidr findings, want 1: %+v", len(open), open)
		}
		if open[0].ListItem != "" {
			t.Errorf("single open for_each instance ListItem = %q, want empty", open[0].ListItem)
		}
		if !strings.Contains(open[0].Description, "service: SSH.") || !strings.Contains(open[0].Description, `(for_each instance "ssh")`) {
			t.Errorf("unexpected description: %s", open[0].Description)
		}
	})

	t.Run("conflicting callers opening different for_each instances keep both services", func(t *testing.T) {
		fs := scan(t, map[string]string{
			"modules/sg/main.tf": `variable "open_key" {}
resource "aws_vpc_security_group_ingress_rule" "rules" {
  for_each = {
    ssh = { port = 22 }
    rdp = { port = 3389 }
  }
  security_group_id = "sg-1"
  from_port         = each.value.port
  to_port           = each.value.port
  ip_protocol       = "tcp"
  cidr_ipv4         = each.key == var.open_key ? "0.0.0.0/0" : "10.0.0.0/8"
  description       = each.key
}
`,
			"envs/a/main.tf": `module "sg" {
  source   = "../../modules/sg"
  open_key = "rdp"
}
`,
			"envs/b/main.tf": `module "sg" {
  source   = "../../modules/sg"
  open_key = "ssh"
}
`,
		})
		open := countRule(fs, "terraform-open-cidr")
		if len(open) != 2 {
			t.Fatalf("got %d open-cidr findings across callers, want 2: %+v", len(open), open)
		}
		joined := open[0].Description + "\n" + open[1].Description
		for _, want := range []string{"service: RDP.", `(for_each instance "rdp")`, "service: SSH.", `(for_each instance "ssh")`} {
			if !strings.Contains(joined, want) {
				t.Errorf("missing %q in cross-caller findings:\n%s", want, joined)
			}
		}
	})
}

// TestTerraformServiceAttributionPreservesUnrelatedRules checks before/after parity for unrelated
// Terraform findings so attribution fixes do not alter other rules' output.
func TestTerraformServiceAttributionPreservesUnrelatedRules(t *testing.T) {
	tf := `resource "aws_s3_bucket" "pub" {
  bucket = "demo-pub"
  acl    = "public-read"
}

resource "aws_db_instance" "db" {
  identifier          = "db"
  publicly_accessible = true
  storage_encrypted   = false
  password            = "hunter2super"
}

resource "aws_ebs_volume" "vol" {
  availability_zone = "us-east-1a"
  size              = 20
}

resource "aws_iam_policy" "wide" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
`
	fs := scan(t, map[string]string{"unrelated.tf": tf})
	want := []ports.MisconfigRawFinding{
		{
			File:        "unrelated.tf",
			Line:        3,
			RuleID:      "terraform-public-bucket-acl",
			Title:       "Object storage granted a public ACL",
			Severity:    shared.SeverityHigh,
			Resource:    "Terraform aws_s3_bucket",
			Description: "A storage-bucket ACL is set to a public value (public-read / public-read-write / authenticated-read), exposing the bucket contents. Use a private ACL and grant access via IAM or a bucket policy.",
		},
		{
			File:        "unrelated.tf",
			Line:        1,
			RuleID:      "terraform-s3-no-logging",
			Title:       "S3 bucket access logging disabled",
			Severity:    shared.SeverityLow,
			Resource:    "Terraform aws_s3_bucket",
			Description: "The bucket configures no access logging, so object access is not audited. Enable server access logging (a logging block or an aws_s3_bucket_logging resource).",
		},
		{
			File:        "unrelated.tf",
			Line:        1,
			RuleID:      "terraform-s3-no-versioning",
			Title:       "S3 bucket versioning not enabled",
			Severity:    shared.SeverityLow,
			Resource:    "Terraform aws_s3_bucket",
			Description: "The bucket enables no versioning, so an overwritten or deleted object cannot be recovered, weakening resilience against accidental loss and ransomware. Add a versioning block (or an aws_s3_bucket_versioning resource) with status = \"Enabled\".",
		},
		{
			File:        "unrelated.tf",
			Line:        8,
			RuleID:      "terraform-db-publicly-accessible",
			Title:       "Database is publicly accessible",
			Severity:    shared.SeverityHigh,
			Resource:    "Terraform aws_db_instance",
			Description: "publicly_accessible = true puts the database on a public endpoint reachable from the internet. Set it to false and reach the database through a private subnet / VPC.",
		},
		{
			File:        "unrelated.tf",
			Line:        9,
			RuleID:      "terraform-encryption-disabled",
			Title:       "Encryption explicitly disabled",
			Severity:    shared.SeverityHigh,
			Resource:    "Terraform aws_db_instance",
			Description: "An encryption attribute is set to false, so data is stored unencrypted at rest. Enable encryption (and, where supported, a customer-managed key).",
		},
		{
			File:        "unrelated.tf",
			Line:        10,
			RuleID:      "terraform-plaintext-secret",
			Title:       "Secret hardcoded in Terraform",
			Severity:    shared.SeverityHigh,
			Resource:    "Terraform aws_db_instance",
			Description: "A secret-named attribute is assigned a literal value in the Terraform source, so the credential is committed to version control. Reference a variable, a secret manager, or a data source instead.",
		},
		{
			File:        "unrelated.tf",
			Line:        6,
			RuleID:      "terraform-rds-deletion-protection-disabled",
			Title:       "RDS deletion protection is not enabled",
			Severity:    shared.SeverityLow,
			Resource:    "Terraform aws_db_instance",
			Description: "The RDS DB instance does not enable deletion protection, so it can be deleted without first removing an explicit protection control. Set deletion_protection = true to reduce the risk of accidental or unauthorized deletion.",
		},
		{
			File:        "unrelated.tf",
			Line:        6,
			RuleID:      "terraform-rds-iam-auth-disabled",
			Title:       "RDS IAM database authentication disabled",
			Severity:    shared.SeverityLow,
			Resource:    "Terraform aws_db_instance",
			Description: "The RDS DB instance does not enable IAM database authentication, so access relies solely on static database passwords. Set iam_database_authentication_enabled = true to use short-lived IAM credentials.",
		},
		{
			File:        "unrelated.tf",
			Line:        13,
			RuleID:      "terraform-ebs-unencrypted",
			Title:       "EBS volume not encrypted at rest",
			Severity:    shared.SeverityMedium,
			Resource:    "Terraform aws_ebs_volume",
			Description: "The aws_ebs_volume sets no encrypted = true, so the volume is unencrypted at rest. Set encrypted = true (and kms_key_id for a customer-managed key).",
		},
	}
	byKey := map[string]ports.MisconfigRawFinding{}
	for _, f := range fs {
		byKey[fmt.Sprintf("%s|%d", f.RuleID, f.Line)] = f
	}
	for _, w := range want {
		k := fmt.Sprintf("%s|%d", w.RuleID, w.Line)
		got, ok := byKey[k]
		if !ok {
			t.Errorf("missing expected unrelated finding %s", k)
			continue
		}
		if got != w {
			t.Errorf("unrelated finding %s changed:\ngot:  %+v\nwant: %+v", k, got, w)
		}
	}
	for _, f := range fs {
		if strings.Contains(f.Description, "Attribution:") {
			t.Errorf("unrelated finding must not gain network attribution: %+v", f)
		}
	}
}

// TestTerraformServiceAttributionFolderOrderAndScale verifies deterministic output regardless of
// folder naming order and fast linear-scale execution on large Terraform security-group inputs.
func TestTerraformServiceAttributionFolderOrderAndScale(t *testing.T) {
	ssh := `resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`
	rdp := `resource "aws_vpc_security_group_ingress_rule" "rdp" {
  security_group_id = "sg-1"
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
  cidr_ipv6         = "::/0"
}
`
	summary := func(files map[string]string) []string {
		root := t.TempDir()
		writeTree(t, root, files)
		rep, err := New().ScanConfigsReport(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range rep.Findings {
			if f.RuleID == "terraform-open-cidr" {
				out = append(out, f.Resource+"|"+f.Description)
			}
		}
		slices.Sort(out)
		return out
	}
	a := summary(map[string]string{"a_dir/ssh.tf": ssh, "z_dir/rdp.tf": rdp})
	b := summary(map[string]string{"z_dir/ssh.tf": ssh, "a_dir/rdp.tf": rdp})
	if !slices.Equal(a, b) {
		t.Fatalf("folder order changed attribution:\nA: %v\nB: %v", a, b)
	}

	var big strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&big, `resource "aws_security_group_rule" "r_%d" {
  description = "rule %d"
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`, i, i)
	}
	start := time.Now()
	fs := scan(t, map[string]string{"many.tf": big.String()})
	elapsed := time.Since(start)
	open := countRule(fs, "terraform-open-cidr")
	if len(open) != 300 {
		t.Fatalf("got %d open-cidr findings on 300 rules, want 300", len(open))
	}
	if elapsed > 10*time.Second {
		t.Fatalf("300 rules took %v, expected well under 10s", elapsed)
	}
}
