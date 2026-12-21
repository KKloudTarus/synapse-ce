package misconfig

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// openNetworkFindingAt returns the open-network finding raised on line of file, failing the test when there is none.
func openNetworkFindingAt(t *testing.T, fs []ports.MisconfigRawFinding, file string, line int) ports.MisconfigRawFinding {
	t.Helper()
	for _, f := range fs {
		if f.File != file || f.Line != line {
			continue
		}
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			return f
		}
	}
	t.Fatalf("no open-network finding at %s:%d; got %+v", file, line, fs)
	return ports.MisconfigRawFinding{}
}

// An open-network finding names the rule's own resource, protocol, ports and address family, and gives a
// service label only when that block states a literal TCP/UDP protocol and a single well-known port.
func TestTerraformOpenNetworkAttribution(t *testing.T) {
	for _, tc := range []struct {
		name     string
		src      string
		line     int
		resource string
		want     []string // substrings the description must contain
		notWant  []string
	}{
		{
			name: "inline ssh ingress",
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
			resource: "Terraform aws_security_group.bastion, ingress block at line 2",
			want:     []string{"address family IPv4 (0.0.0.0/0)", "allows tcp port 22", "service: SSH."},
		},
		{
			name: "ipv6 rdp on a rule resource",
			src: `resource "aws_security_group_rule" "rdp" {
  type             = "ingress"
  from_port        = 3389
  to_port          = 3389
  protocol         = "tcp"
  ipv6_cidr_blocks = ["::/0"]
  security_group_id = aws_security_group.win.id
}
`,
			line:     6,
			resource: "Terraform aws_security_group_rule.rdp",
			want:     []string{"address family IPv6 (::/0)", "allows tcp port 3389", "service: RDP."},
		},
		{
			name: "udp 22 is not ssh",
			src: `resource "aws_security_group_rule" "odd" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "udp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			want:    []string{"allows udp port 22", "service: unclassified: udp port 22 has no service label."},
			notWant: []string{"SSH"},
		},
		{
			name: "udp snmp",
			src: `resource "aws_security_group_rule" "snmp" {
  type        = "ingress"
  from_port   = 161
  to_port     = 161
  protocol    = "17"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line: 6,
			want: []string{"allows udp port 161", "service: SNMP."},
		},
		{
			name: "all protocols is generic exposure",
			src: `resource "aws_security_group" "wide" {
  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
			line:    6,
			want:    []string{"allows all protocols and ports", "generic network exposure"},
			notWant: []string{"SSH", "port 0"},
		},
		{
			name: "vpc ingress rule with ip_protocol -1 and ipv6",
			src: `resource "aws_vpc_security_group_ingress_rule" "any6" {
  security_group_id = aws_security_group.app.id
  ip_protocol       = "-1"
  cidr_ipv6         = "::/0"
}
`,
			line:     4,
			resource: "Terraform aws_vpc_security_group_ingress_rule.any6",
			want:     []string{"address family IPv6 (::/0)", "allows all protocols and ports"},
		},
		{
			name: "port range covering ssh stays unclassified",
			src: `resource "aws_security_group_rule" "range" {
  type        = "ingress"
  from_port   = 20
  to_port     = 25
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    6,
			want:    []string{"allows tcp port 20-25", "the port range 20-25 covers more than one port"},
			notWant: []string{"SSH"},
		},
		{
			name: "missing ports are explained",
			src: `resource "aws_security_group_rule" "noports" {
  type        = "ingress"
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line: 4,
			want: []string{"tcp, the rule sets no port", "service: unclassified: the rule sets no port."},
		},
		{
			name: "missing protocol is explained",
			src: `resource "aws_security_group_rule" "noproto" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line:    5,
			want:    []string{"protocol not set", "unclassified: the rule sets no protocol"},
			notWant: []string{"SSH"},
		},
		{
			name: "unresolved port reference stays unclassified",
			src: `resource "aws_security_group_rule" "ref" {
  type        = "ingress"
  from_port   = aws_db_instance.main.port
  to_port     = aws_db_instance.main.port
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line: 6,
			want: []string{"unclassified: the port is not a literal value"},
		},
		{
			name: "icmp has no port service",
			src: `resource "aws_security_group_rule" "ping" {
  type        = "ingress"
  from_port   = 8
  to_port     = 0
  protocol    = "icmp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
			line: 6,
			want: []string{"allows icmp", "icmp has no ports"},
		},
		{
			name: "gcp firewall reads its own allow blocks",
			src: `resource "google_compute_firewall" "ssh" {
  name    = "allow-ssh"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["0.0.0.0/0"]
}
`,
			line:     8,
			resource: "Terraform google_compute_firewall.ssh",
			want:     []string{"allows tcp port 22", "service: SSH."},
		},
		{
			name: "gcp firewall with two allow blocks",
			src: `resource "google_compute_firewall" "mixed" {
  name    = "mixed"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
  allow {
    protocol = "udp"
    ports    = ["5000-5010"]
  }
  source_ranges = ["0.0.0.0/0"]
}
`,
			line: 12,
			want: []string{"allows tcp port 5432; udp port 5000-5010", "service: PostgreSQL; unclassified: the port range 5000-5010 covers more than one port."},
		},
		{
			name: "azure nsg rule",
			src: `resource "azurerm_network_security_rule" "rdp" {
  name                        = "rdp"
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "3389"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}
`,
			line:     8,
			resource: "Terraform azurerm_network_security_rule.rdp",
			want:     []string{"address family any address (*)", "allows tcp port 3389", "service: RDP."},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := scan(t, map[string]string{"net.tf": tc.src})
			f := openNetworkFindingAt(t, fs, "net.tf", tc.line)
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

// One security group with an SSH rule and a separate open HTTPS rule: each finding carries only its own
// block's facts, so the HTTPS exposure cannot borrow the SSH label from its sibling.
func TestTerraformOpenNetworkAttributionDoesNotBorrowFromSiblings(t *testing.T) {
	fs := scan(t, map[string]string{"net.tf": `resource "aws_security_group" "edge" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["192.168.0.0/16"]
}

resource "aws_security_group_rule" "web" {
  type        = "ingress"
  from_port   = 8080
  to_port     = 8080
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`})
	https := openNetworkFindingAt(t, fs, "net.tf", 12)
	if strings.Contains(https.Description, "SSH") || !strings.Contains(https.Description, "tcp port 443") {
		t.Errorf("the open HTTPS rule must describe its own port and no SSH label:\n%s", https.Description)
	}
	if https.Resource != "Terraform aws_security_group.edge, ingress block at line 8" {
		t.Errorf("HTTPS Resource = %q", https.Resource)
	}
	web := openNetworkFindingAt(t, fs, "net.tf", 29)
	if web.Resource != "Terraform aws_security_group_rule.web" {
		t.Errorf("web Resource = %q, want the rule's own resource", web.Resource)
	}
	if strings.Contains(web.Description, "SSH") || !strings.Contains(web.Description, "tcp port 8080 has no service label") {
		t.Errorf("the 8080 rule must stay unclassified without borrowing SSH:\n%s", web.Description)
	}
	for _, f := range fs {
		if (f.RuleID == "terraform-open-cidr") && (f.Line == 6 || f.Line == 21) {
			t.Errorf("a private-range rule must not be reported: %+v", f)
		}
	}
}

// The direct attribution counts and the reviewer view use the same denominator: every open-network
// finding carries an attribution, and exactly those with a supported literal single port carry a service.
// Each finding is checked against its own expected rule, resource, address family and service, so two
// findings that swap labels fail even though the totals stay the same.
func TestTerraformOpenNetworkAttributionEveryFindingAttributed(t *testing.T) {
	fs := scan(t, map[string]string{"net.tf": `resource "aws_security_group" "a" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`})
	type label struct {
		rule        string
		resource    string
		attribution string
		ssh         bool
	}
	want := map[int]label{
		6: {
			rule:        "terraform-open-cidr",
			resource:    "Terraform aws_security_group.a, ingress block at line 2",
			attribution: " Attribution: address family IPv4 (0.0.0.0/0); allows tcp port 22; service: SSH.",
			ssh:         true,
		},
		7: {
			rule:        "terraform-open-cidr",
			resource:    "Terraform aws_security_group.a, ingress block at line 2",
			attribution: " Attribution: address family IPv6 (::/0); allows tcp port 22; service: SSH.",
			ssh:         true,
		},
		13: {
			rule:        "terraform-open-egress",
			resource:    "Terraform aws_security_group.a, egress block at line 9",
			attribution: " Attribution: address family IPv4 (0.0.0.0/0); allows all protocols and ports; service: unclassified: every protocol and port is allowed, which is generic network exposure rather than one service.",
		},
	}

	seen := map[int]bool{}
	var open, attributed, labeled int
	for _, f := range fs {
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress":
		default:
			continue
		}
		open++
		w, ok := want[f.Line]
		if !ok {
			t.Errorf("unexpected open-network finding at line %d: %+v", f.Line, f)
			continue
		}
		if seen[f.Line] {
			t.Errorf("line %d reported twice", f.Line)
		}
		seen[f.Line] = true
		if f.RuleID != w.rule {
			t.Errorf("line %d: RuleID = %q, want %q", f.Line, f.RuleID, w.rule)
		}
		if f.Resource != w.resource {
			t.Errorf("line %d: Resource = %q, want %q", f.Line, f.Resource, w.resource)
		}
		if strings.HasSuffix(f.Description, w.attribution) {
			attributed++
		} else {
			t.Errorf("line %d: description does not end with %q:\n%s", f.Line, w.attribution, f.Description)
		}
		if got := strings.Contains(f.Description, "service: SSH."); got != w.ssh {
			t.Errorf("line %d: SSH label = %v, want %v:\n%s", f.Line, got, w.ssh, f.Description)
		}
		if strings.Contains(f.Description, "service: SSH.") {
			labeled++
		}
	}
	for line := range want {
		if !seen[line] {
			t.Errorf("no open-network finding at line %d", line)
		}
	}
	if open != 3 || attributed != open || labeled != 2 {
		t.Fatalf("open=%d attributed=%d ssh=%d, want 3/3/2 (IPv4 and IPv6 SSH ingress, one generic egress)", open, attributed, labeled)
	}
}

// Inline Azure security_rule blocks are separate rules inside one network security group: each finding
// names its own block, so two open rules of the same group are told apart by Resource, not only by line.
func TestTerraformOpenNetworkAttributionNamesInlineAzureRule(t *testing.T) {
	fs := scan(t, map[string]string{"nsg.tf": `resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                   = "ssh"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
    access                 = "Allow"
  }
  security_rule {
    name                   = "web"
    protocol               = "Tcp"
    destination_port_range = "443"
    source_address_prefix  = "*"
    access                 = "Allow"
  }
}
`})
	for _, tc := range []struct {
		line        int
		resource    string
		attribution string
	}{
		{6, "Terraform azurerm_network_security_group.nsg, security_rule block at line 2",
			" Attribution: address family any address (*); allows tcp port 22; service: SSH."},
		{13, "Terraform azurerm_network_security_group.nsg, security_rule block at line 9",
			" Attribution: address family any address (*); allows tcp port 443; service: unclassified: tcp port 443 has no service label."},
	} {
		f := openNetworkFindingAt(t, fs, "nsg.tf", tc.line)
		if f.Resource != tc.resource {
			t.Errorf("line %d Resource = %q, want %q", tc.line, f.Resource, tc.resource)
		}
		if !strings.HasSuffix(f.Description, tc.attribution) {
			t.Errorf("line %d description does not end with %q:\n%s", tc.line, tc.attribution, f.Description)
		}
	}
}

// A rule list of objects can close one object and open the next on the same "}, {" line. Each finding
// reads only its own object, whichever of the two is the open one, so the private SSH object never lends
// its port, protocol or service, and the Resource names the line the open object starts on.
func TestTerraformOpenNetworkAttributionListObjectsStayApart(t *testing.T) {
	for _, tc := range []struct {
		name, src, resource, attribution string
		line                             int
	}{
		{
			name: "open object first",
			src: `resource "aws_security_group" "l" {
  ingress = [{
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    cidr_blocks     = ["0.0.0.0/0"]
    security_groups = [aws_security_group.o.id]
  }, {
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    cidr_blocks     = ["10.0.0.0/8"]
    security_groups = [aws_security_group.o.id]
  }]
}
`,
			line:        6,
			resource:    "Terraform aws_security_group.l, ingress block at line 2",
			attribution: " Attribution: address family IPv4 (0.0.0.0/0); allows tcp port 443; service: unclassified: tcp port 443 has no service label.",
		},
		{
			name: "open object second, without a protocol",
			src: `resource "aws_security_group" "l" {
  ingress = [{
    from_port       = 22
    to_port         = 22
    protocol        = "tcp"
    cidr_blocks     = ["10.0.0.0/8"]
    security_groups = [aws_security_group.o.id]
  }, {
    from_port       = 443
    to_port         = 443
    cidr_blocks     = ["0.0.0.0/0"]
    security_groups = [aws_security_group.o.id]
  }]
}
`,
			line:        11,
			resource:    "Terraform aws_security_group.l, ingress block at line 8",
			attribution: " Attribution: address family IPv4 (0.0.0.0/0); allows protocol not set; service: unclassified: the rule sets no protocol.",
		},
		{
			name: "azure security_rule list, open object first",
			src: `resource "azurerm_network_security_group" "nsg" {
  security_rule = [{
    protocol                                   = "Tcp"
    destination_port_range                     = "443"
    source_address_prefix                      = "*"
    destination_application_security_group_ids = [azurerm_application_security_group.a.id]
  }, {
    protocol                                   = "Tcp"
    destination_port_range                     = "22"
    source_address_prefix                      = "10.0.0.0/8"
    destination_application_security_group_ids = [azurerm_application_security_group.a.id]
  }]
}
`,
			line:        5,
			resource:    "Terraform azurerm_network_security_group.nsg, security_rule block at line 2",
			attribution: " Attribution: address family any address (*); allows tcp port 443; service: unclassified: tcp port 443 has no service label.",
		},
		{
			name: "azure security_rule list, open object second after a denying sibling",
			src: `resource "azurerm_network_security_group" "nsg" {
  security_rule = [{
    access                                     = "Deny"
    protocol                                   = "Tcp"
    destination_port_range                     = "22"
    source_address_prefix                      = "10.0.0.0/8"
    destination_application_security_group_ids = [azurerm_application_security_group.a.id]
  }, {
    access                                     = "Allow"
    protocol                                   = "Tcp"
    destination_port_range                     = "3389"
    source_address_prefix                      = "*"
    destination_application_security_group_ids = [azurerm_application_security_group.a.id]
  }]
}
`,
			line:        12,
			resource:    "Terraform azurerm_network_security_group.nsg, security_rule block at line 8",
			attribution: " Attribution: address family any address (*); allows tcp port 3389; service: RDP.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := openNetworkFindingAt(t, scan(t, map[string]string{"list.tf": tc.src}), "list.tf", tc.line)
			if f.Resource != tc.resource {
				t.Errorf("Resource = %q, want %q", f.Resource, tc.resource)
			}
			if !strings.HasSuffix(f.Description, tc.attribution) {
				t.Errorf("description does not end with %q:\n%s", tc.attribution, f.Description)
			}
		})
	}
}

// A "}, {" inside a quoted value or a /* */ comment is text, not structure: it must not end the rule
// block early, so direction, decision, attribution and the named block stay those of the real block.
func TestTerraformOpenNetworkAttributionIgnoresBracesInTextAndComments(t *testing.T) {
	fs := scan(t, map[string]string{
		"str_dir.tf": `resource "aws_security_group_rule" "out" {
  type        = "egress"
  description = "replaces the old }, { rule"
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
		"str_action.tf": `resource "azurerm_network_security_rule" "deny" {
  direction                  = "Inbound"
  access                     = "Deny"
  description                = "block all }, { inbound"
  protocol                   = "*"
  destination_port_range     = "*"
  source_address_prefix      = "*"
  destination_address_prefix = "*"
}
`,
		"comment_dir.tf": `resource "aws_security_group_rule" "c" {
  type        = "egress"
  /* legacy: }, { */
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}
`,
		"str_attr.tf": `resource "aws_security_group" "s" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    description = "ssh }, { admins"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
	})
	rules := map[string][]string{}
	for _, f := range fs {
		rules[f.File] = append(rules[f.File], f.RuleID)
	}
	if f := openNetworkFindingAt(t, fs, "str_dir.tf", 7); f.RuleID != "terraform-open-egress" {
		t.Errorf("a quoted brace pair turned an egress rule into %s", f.RuleID)
	}
	if f := openNetworkFindingAt(t, fs, "comment_dir.tf", 7); f.RuleID != "terraform-open-egress" {
		t.Errorf("a commented brace pair turned an egress rule into %s", f.RuleID)
	}
	for _, r := range rules["str_action.tf"] {
		if r == "terraform-azure-nsg-open" {
			t.Errorf("a Deny rule was reported open after a quoted brace pair: %v", rules["str_action.tf"])
		}
	}
	f := openNetworkFindingAt(t, fs, "str_attr.tf", 7)
	if want := "Terraform aws_security_group.s, ingress block at line 2"; f.Resource != want {
		t.Errorf("Resource = %q, want %q", f.Resource, want)
	}
	if want := " Attribution: address family IPv4 (0.0.0.0/0); allows tcp port 22; service: SSH."; !strings.HasSuffix(f.Description, want) {
		t.Errorf("description does not end with %q:\n%s", want, f.Description)
	}
}

// A walk line is cut at the brace that closes the block, so the next object on a "}, {" line is never
// read as this one; braces inside quotes or a /* */ comment do not move the depth.
func TestTfBlockStep(t *testing.T) {
	for _, tc := range []struct {
		line      string
		depth     int
		wantText  string
		wantDepth int
	}{
		{`    protocol = "tcp" }, {`, 1, `    protocol = "tcp" `, 0},
		{`  }, { access = "Deny"`, 1, `  `, 0},
		{`  description = "a }, { b"`, 1, `  description = "a }, { b"`, 1},
		{`  /* }, { */ protocol = "tcp"`, 1, `  /* }, { */ protocol = "tcp"`, 1},
		{`  name = "say \"}\" twice"`, 1, `  name = "say \"}\" twice"`, 1},
		{`  allow { protocol = "all" }`, 1, `  allow { protocol = "all" }`, 1},
		{`  tags = { a = "${var.x}" }`, 2, `  tags = { a = "${var.x}" }`, 2},
	} {
		text, depth := tfBlockStep(tc.line, tc.depth)
		if text != tc.wantText || depth != tc.wantDepth {
			t.Errorf("tfBlockStep(%q, %d) = (%q, %d), want (%q, %d)", tc.line, tc.depth, text, depth, tc.wantText, tc.wantDepth)
		}
	}
}

// Value substitution can fold a literal-only security_rule list onto the line that opens it. The walk
// cannot read a rule opened on the matched line, so the finding carries no attribution and no block
// label from that line, rather than "protocol not set" for a rule that sets Tcp/22.
func TestTerraformOpenNetworkAttributionSkipsRuleOpenedOnMatchedLine(t *testing.T) {
	fs := scan(t, map[string]string{"fold.tf": `resource "azurerm_network_security_group" "nsg" {
  security_rule = [{
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }, {
    access                 = "Allow"
    protocol               = "Tcp"
    destination_port_range = "443"
    source_address_prefix  = "10.0.0.0/8"
  }]
}
`})
	for _, f := range fs {
		if f.RuleID != "terraform-azure-nsg-open" {
			continue
		}
		if strings.Contains(f.Resource, "block at line") || strings.Contains(f.Description, "protocol not set") {
			t.Errorf("finding at line %d borrowed a block or missed its fields: %q\n%s", f.Line, f.Resource, f.Description)
		}
		if strings.Contains(f.Description, " Attribution:") && !strings.HasSuffix(f.Description, "allows tcp port 22; service: SSH.") {
			t.Errorf("finding at line %d attributes something other than its own Tcp/22 rule:\n%s", f.Line, f.Description)
		}
	}
}

// HCL allows one argument in a one-line block, so a GCP allow written on one line is still read.
func TestTerraformOpenNetworkAttributionReadsOneLineAllow(t *testing.T) {
	fs := scan(t, map[string]string{"gcp.tf": `resource "google_compute_firewall" "all" {
  name          = "all"
  network       = "default"
  allow { protocol = "all" }
  source_ranges = ["0.0.0.0/0"]
}
`})
	f := openNetworkFindingAt(t, fs, "gcp.tf", 5)
	if want := "allows all protocols and ports; service: unclassified: every protocol and port is allowed, which is generic network exposure rather than one service."; !strings.HasSuffix(f.Description, want) {
		t.Errorf("description does not end with %q:\n%s", want, f.Description)
	}
}
