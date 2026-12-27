package misconfig

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// openRules lists the open-network findings as "line rule|service part of the description|list item".
func openRules(fs []ports.MisconfigRawFinding) []string {
	var out []string
	for _, f := range fs {
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			_, facts, _ := strings.Cut(f.Description, "; allows ")
			facts, _, _ = strings.Cut(facts, ": every") // the rest explains "all protocols"
			family := "v4"
			if strings.Contains(f.Description, "IPv6 (::/0)") {
				family = "v6"
			}
			out = append(out, fmt.Sprintf("%d %s|%s %s|%s", f.Line, strings.TrimPrefix(f.RuleID, "terraform-"), family, facts, f.ListItem))
		}
	}
	slices.Sort(out)
	return out
}

func reportOf(t *testing.T, name, body string) ports.MisconfigScanReport {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, map[string]string{name: body})
	report, err := New().ScanConfigsReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// A rule list written as an attribute gives the findings the block form gives, each with the facts of its own
// object, whether the list is written on one line, over several lines, or comes from a variable.
func TestTerraformRuleListsAreRead(t *testing.T) {
	const ssh = `{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`
	const web = `{ from_port = 443, to_port = 443, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`
	const private = `{ from_port = 3389, to_port = 3389, protocol = "tcp", cidr_blocks = ["10.0.0.0/8"] }`
	const sshFacts = "v4 tcp port 22; service: SSH.|"
	const webFacts = "v4 tcp port 443; service: unclassified: tcp port 443 has no service label.|"
	group := func(body string) string { return "resource \"aws_security_group\" \"l\" {\n" + body + "}\n" }
	const sg = "aws_security_group"
	line := func(kind, attribute string) string { return "resource \"" + kind + "\" \"l\" { " + attribute + " }\n" }
	first := func(object, text string) string {
		return strings.Replace(object, "{ ", "{ description = "+text+", ", 1)
	}
	last := func(object, text string) string {
		return strings.Replace(object, " }", ", description = "+text+" }", 1)
	}
	many := strings.TrimSuffix(strings.Repeat(`{ from_port = 3389, to_port = 3389, protocol = "tcp", cidr_blocks = ["10.0.0.0/8"], description = "office network" }, `, 20), ", ")

	for _, tc := range []struct {
		name, src  string
		want       []string
		unresolved []string
	}{
		{name: "one object on one line", src: group("  ingress = [" + ssh + "]\n"), want: []string{"2 open-cidr|" + sshFacts}},
		{name: "one object over several lines", src: group(`  ingress = [{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }]
`), want: []string{"6 open-cidr|" + sshFacts}},
		{name: "several objects on one line", src: group("  ingress = [" + private + ", " + ssh + ", " + web + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts, "2 open-cidr|" + webFacts + "ingress #3 cidr_blocks"}},
		{name: "one object on each line", src: group("  ingress = [\n    " + ssh + ",\n    " + private + ",\n    " + web + ",\n  ]\n"),
			want: []string{"3 open-cidr|" + sshFacts, "5 open-cidr|" + webFacts}},
		{name: "fields split over the lines of an object", src: group("  ingress = [\n    { from_port = 22, to_port = 22, protocol = \"tcp\",\n      cidr_blocks = [\"0.0.0.0/0\"] },\n  ]\n"),
			want: []string{"4 open-cidr|" + sshFacts}},
		{name: "literal range over several lines", src: group("  ingress = [{\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\n      \"10.0.0.0/8\",\n      \"0.0.0.0/0\",\n    ]\n  }]\n"),
			want: []string{"8 open-cidr|" + sshFacts}},
		{name: "quoted keys and colons", src: group(`  ingress = [{ "from_port" : 22, "to_port" : 22, "protocol" : "tcp", "cidr_blocks" : ["0.0.0.0/0"] }]` + "\n"),
			want: []string{"2 open-cidr|" + sshFacts}},
		{name: "egress objects that open on their own line", src: group("  egress = [\n    {\n      from_port = 22\n      to_port = 22\n      protocol = \"tcp\"\n      cidr_blocks = [\"0.0.0.0/0\"]\n    },\n    {\n      from_port = 443\n      to_port = 443\n      protocol = \"tcp\"\n      cidr_blocks = [\"0.0.0.0/0\"]\n    },\n  ]\n"),
			want: []string{"13 open-egress|" + webFacts, "7 open-egress|" + sshFacts}},
		{name: "ipv6", src: group(`  ingress = [{ from_port = 3389, to_port = 3389, protocol = "tcp", ipv6_cidr_blocks = ["::/0"] }]` + "\n"),
			want: []string{"2 open-cidr|v6 tcp port 3389; service: RDP.|"}},
		{name: "ipv4 and ipv6 in one object", src: group(`  ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"], ipv6_cidr_blocks = ["::/0"] }]` + "\n"),
			want: []string{"2 open-cidr|" + sshFacts, "2 open-cidr|v6 tcp port 22; service: SSH.|ingress #1 ipv6_cidr_blocks"}},
		{name: "udp", src: group(`  ingress = [{ from_port = 161, to_port = 161, protocol = "udp", cidr_blocks = ["0.0.0.0/0"] }, { from_port = 22, to_port = 22, protocol = "udp", cidr_blocks = ["10.0.0.0/8"] }]` + "\n"),
			want: []string{"2 open-cidr|v4 udp port 161; service: SNMP.|"}},
		{name: "all protocols", src: group(`  ingress = [{ from_port = 0, to_port = 0, protocol = "-1", cidr_blocks = ["0.0.0.0/0"] }]` + "\n"),
			want: []string{"2 open-cidr|v4 all protocols and ports; service: unclassified|"}},
		{name: "literal and unresolvable values", src: group(`  ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"], security_groups = [aws_security_group.o.id] }, { from_port = aws_db_instance.d.port, to_port = aws_db_instance.d.port, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }]` + "\n"),
			want: []string{"2 open-cidr|" + sshFacts, "2 open-cidr|v4 tcp, the port is not a literal value; service: unclassified: the port is not a literal value.|ingress #2 cidr_blocks"}, unresolved: []string{"net.tf:2: ingress"}},
		{name: "known variable beside an unresolvable value", src: "variable \"open\" {\n  default = [\"0.0.0.0/0\"]\n}\n" + group("  ingress = [{\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = var.open\n    security_groups = [aws_security_group.o.id]\n  }]\n"),
			want: []string{"9 open-cidr|" + sshFacts}, unresolved: []string{"net.tf:5: ingress"}},
		{name: "unresolvable range", src: group(`  ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = var.missing }]` + "\n"),
			unresolved: []string{"net.tf:2: ingress"}},
		{name: "long list from a variable", src: "variable \"r\" {\n  default = [" + many + ", " + strings.Replace(ssh, " }", `, description = "admins" }`, 1) + "]\n}\n" + group("  ingress = var.r\n"),
			want: []string{"5 open-cidr|" + sshFacts}},
		{name: "text that cannot be shown", src: "variable \"r\" {\n  default = [" + strings.Replace(ssh, " }", `, description = "a { b" }`, 1) + "]\n}\n" + group("  ingress = var.r\n"),
			unresolved: []string{"net.tf:5: ingress"}},
		{name: "range over several lines that holds a variable", src: "variable \"office\" {\n  default = \"10.0.0.0/8\"\n}\n" + group("  ingress = [{\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\n      var.office,\n      \"0.0.0.0/0\",\n    ]\n  }]\n"),
			want: []string{"11 open-cidr|" + sshFacts}},
		{name: "rule in a comment over several lines", src: group("  ingress = [\n    " + ssh + ",\n    /* { was\n    " + web + ",\n    */\n  ]\n"),
			want: []string{"3 open-cidr|" + sshFacts}},
		{name: "comment between the fields", src: group(`  ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", /* } */ cidr_blocks = ["0.0.0.0/0"] }]` + "\n"),
			want: []string{"2 open-cidr|" + sshFacts}},
		{name: "literal text with braces", src: group("  ingress = [" + strings.Replace(ssh, " }", `, description = "a {b}" }`, 1) + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts}},
		{name: "list in locals is reported where it is used", src: "locals {\n  ingress = [" + ssh + "]\n}\n" + group("  ingress = local.ingress\n"),
			want: []string{"5 open-cidr|" + sshFacts}},
		{name: "resource on one line", src: line(sg, "ingress = ["+ssh+"]"), want: []string{"1 open-cidr|" + sshFacts}},
		{name: "resource on one line with several objects", src: line(sg, "ingress = ["+private+", "+ssh+", "+web+"]"),
			want: []string{"1 open-cidr|" + sshFacts, "1 open-cidr|" + webFacts + "ingress #3 cidr_blocks"}},
		{name: "resource on one line with a list from a variable", src: "variable \"r\" {\n  default = [" + ssh + "]\n}\n" + line(sg, "ingress = var.r"),
			want: []string{"4 open-cidr|" + sshFacts}},
		{name: "resource on one line keeps the direction of a list over several lines", src: line(sg, "egress = [{\n  from_port = 22\n  to_port = 22\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}]"),
			want: []string{"5 open-egress|" + sshFacts}},
		{name: "resources on one line lend each other nothing", src: line(sg, "ingress = ["+private+"]") + line(sg, "egress = ["+web+"]") + line(sg, "ingress = ["+ssh+"]") + "resource \"aws_security_group_rule\" \"r\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
			want: []string{"2 open-egress|" + webFacts, "3 open-cidr|" + sshFacts, "5 open-cidr|v4 protocol not set; service: unclassified: the rule sets no protocol.|"}},
		{name: "resource on one line with braces in text and in a comment", src: line(sg, "ingress = ["+strings.Replace(ssh, " }", `, description = "} a {b}" /* }] { */ }`, 1)+", "+web+"]"),
			want: []string{"1 open-cidr|" + sshFacts, "1 open-cidr|" + webFacts + "ingress #2 cidr_blocks"}},
		{name: "azure resource on one line", src: line("azurerm_network_security_group", `security_rule = [{ access = "Deny", protocol = "Tcp", destination_port_range = "3389", source_address_prefix = "*" }, { protocol = "Tcp", destination_port_range = "22", source_address_prefix = "*" }]`),
			want: []string{"1 azure-nsg-open|" + sshFacts}},
		{name: "text that ends in a backslash before the range", src: group("  ingress = [" + first(ssh, `"C:\\"`) + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts}},
		{name: "text that ends in a backslash before the next object", src: group("  ingress = [" + last(ssh, `"C:\\"`) + ", " + private + ", " + web + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts, "2 open-cidr|" + webFacts + "ingress #3 cidr_blocks"}},
		{name: "text that ends in a backslash before the next line", src: group("  ingress = [\n    " + last(ssh, `"C:\\"`) + ",\n    " + web + ",\n  ]\n"),
			want: []string{"3 open-cidr|" + sshFacts, "4 open-cidr|" + webFacts}},
		{name: "text that ends in a backslash in a variable", src: "variable \"r\" {\n  default = [" + last(ssh, `"C:\\"`) + "]\n}\n" + group("  ingress = var.r\n"),
			want: []string{"5 open-cidr|" + sshFacts}},
		{name: "escaped quote after a backslash", src: group("  ingress = [" + first(private, `"C:\\\" }, { "`) + ", " + first(ssh, `"\\\\"`) + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts}},
		{name: "text that ends in a backslash before a comment", src: group("  ingress = [" + first(ssh, `"C:\\"`) + "] # }\n  egress = [" + web + "]\n"),
			want: []string{"2 open-cidr|" + sshFacts, "3 open-egress|" + webFacts}},
		{name: "azure list keeps its line", src: `resource "azurerm_network_security_group" "l" {
  security_rule = [{
    protocol               = "Tcp"
    destination_port_range = "22"
    source_address_prefix  = "*"
  }, {
    protocol               = "Udp"
    destination_port_range = "161"
    source_address_prefix  = "*"
  }, {
    access                 = "Deny"
    protocol               = "Tcp"
    destination_port_range = "3389"
    source_address_prefix  = "*"
  }]
}
`, want: []string{"2 azure-nsg-open|" + sshFacts, "2 azure-nsg-open|v4 udp port 161; service: SNMP.|security_rule #2 source_address_prefix"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := reportOf(t, "net.tf", tc.src)
			if got := openRules(report.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("open rules:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(tc.want, "\n     "))
			}
			if !slices.Equal(report.UnresolvedInputs, tc.unresolved) {
				t.Errorf("unresolved = %q, want %q", report.UnresolvedInputs, tc.unresolved)
			}
		})
	}
}

// A list left open in a file that does not parse does not label the rules of the next resource.
func TestTerraformUnclosedRuleListEndsAtTheNextResource(t *testing.T) {
	fs := scan(t, map[string]string{"net.tf": "resource \"aws_security_group\" \"a\" {\n  egress = [\n}\nresource \"aws_security_group_rule\" \"b\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n"})
	if f := openNetworkFindingAt(t, fs, "net.tf", 5); f.RuleID != "terraform-open-cidr" {
		t.Errorf("rule = %s, want terraform-open-cidr", f.RuleID)
	}
}

// A comment inside a list does not end the resource, so the rules for the whole resource still run.
func TestTerraformRuleListCommentKeepsTheResource(t *testing.T) {
	fs := scan(t, map[string]string{"net.tf": "resource \"aws_security_group\" \"l\" {\n  ingress = [\n    /* {\n    old */\n  ]\n}\n"})
	if n := len(countRule(fs, "terraform-sg-no-description")); n != 1 {
		t.Errorf("terraform-sg-no-description reported %d times, want 1", n)
	}
}

// A security_rule list that is too long to fold keeps the line of each finding.
func TestTerraformLongAzureListKeepsItsLines(t *testing.T) {
	rule := func(port string) string {
		return "    protocol = \"Tcp\"\n    destination_port_range = \"" + port + "\"\n    source_address_prefix = \"*\"\n    description = \"" + strings.Repeat("x", 300) + "\"\n"
	}
	report := reportOf(t, "net.tf", "resource \"azurerm_network_security_group\" \"l\" {\n  security_rule = [{\n"+rule("22")+"  }, {\n"+rule("3389")+"  }]\n}\n")
	want := []string{"10 azure-nsg-open|v4 tcp port 3389; service: RDP.|", "5 azure-nsg-open|v4 tcp port 22; service: SSH.|"}
	if got := openRules(report.Findings); !slices.Equal(got, want) || len(report.UnresolvedInputs) != 0 {
		t.Errorf("open rules = %q, unresolved = %q, want %q and none", got, report.UnresolvedInputs, want)
	}
}

// The work to resolve a list grows with its length, not with its square. The bytes allocated show each copy of
// the file and do not depend on the speed of the machine.
func TestTerraformRuleListIsResolvedInLinearWork(t *testing.T) {
	allocated := func(objects int) uint64 {
		body := "resource \"aws_security_group\" \"l\" {\n  ingress = [" + strings.Repeat(`{ from_port = 0022, to_port = 0022, protocol = "tcp", cidr_blocks = ["10.0.0.0/8"] }, `, objects) + "]\n}\n"
		ws, err := buildTFWorkspace(t.Context(), []tfInputFile{{rel: "net.tf", data: []byte(body)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for _, m := range ws.modules {
			for _, src := range m.sources {
				lowerTFSource(src, m.ctx)
			}
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	small, large := allocated(500), allocated(4000)
	t.Logf("500 objects: %d bytes, 4000 objects: %d bytes", small, large)
	if large > 16*small { // eight times the objects
		t.Errorf("4000 objects allocate %d bytes and 500 allocate %d, more than twice the share of each object", large, small)
	}
}

// A comment mark in a heredoc or in a string inside a template is text. It hides neither the rest of the list nor
// the resources after it.
func TestTerraformRuleListKeepsCommentMarksInText(t *testing.T) {
	for name, description := range map[string]string{
		"heredoc":  "<<EOT\nsee arn/*\nEOT",
		"template": `"${format("%s/*", aws_x.y.u)}"`,
		"both":     "<<EOT\nsee ${format(\"%s/*\", aws_x.y.u)} # and // this [\nEOT",
	} {
		body := "resource \"aws_security_group\" \"l\" {\n  ingress = [{\n    description = " + description + "\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }]\n}\n" +
			"resource \"aws_security_group_rule\" \"r\" {\n  from_port = 3389\n  to_port = 3389\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\nresource \"aws_db_instance\" \"d\" {\n  publicly_accessible = true\n}\n"
		fs := reportOf(t, "net.tf", body).Findings
		at := strings.Count(description, "\n")
		want := []string{fmt.Sprintf("%d open-cidr|v4 tcp port 3389; service: RDP.|", 14+at), fmt.Sprintf("%d open-cidr|v4 tcp port 22; service: SSH.|", 7+at)}
		slices.Sort(want)
		if got := openRules(fs); !slices.Equal(got, want) {
			t.Errorf("%s: open rules = %q, want %q", name, got, want)
		}
		for _, rule := range []string{"terraform-rds-no-encryption", "terraform-db-publicly-accessible"} {
			if n := len(countRule(fs, rule)); n != 1 {
				t.Errorf("%s: %s reported %d times, want 1", name, rule, n)
			}
		}
	}
}

// A resource inside a comment of a list is not a resource.
func TestTerraformRuleListWithACommentedResource(t *testing.T) {
	report := reportOf(t, "net.tf", "resource \"aws_security_group\" \"l\" {\n  ingress = [\n    /*\nresource \"aws_db_instance\" \"old\" {\n    */\n    { from_port = 22, to_port = 22, protocol = \"tcp\", cidr_blocks = [\"0.0.0.0/0\"] },\n  ]\n}\n")
	if got, want := openRules(report.Findings), []string{"6 open-cidr|v4 tcp port 22; service: SSH.|"}; !slices.Equal(got, want) {
		t.Errorf("open rules = %q, want %q", got, want)
	}
	if fs := countRule(report.Findings, "terraform-rds-no-encryption"); len(fs) != 0 {
		t.Errorf("the commented resource is reported: %+v", fs)
	}
}

// The lists of a file that does not parse have no certain end, so its text is read as it is written.
func TestTerraformRuleListInAFileThatDoesNotParse(t *testing.T) {
	report := reportOf(t, "net.tf", "resource \"aws_security_group\" \"l\" {\n  ingress = [ /* open\n    {\n      cidr_blocks = [\"0.0.0.0/0\"]\n    }\n}\nresource \"aws_db_instance\" \"d\" {\n  publicly_accessible = true\n  storage_encrypted = false\n}\n")
	var got []string
	for _, f := range report.Findings {
		if f.Line == 4 || f.Line >= 8 {
			got = append(got, fmt.Sprintf("%d %s", f.Line, f.RuleID))
		}
	}
	slices.Sort(got)
	want := []string{"4 terraform-open-cidr", "8 terraform-db-publicly-accessible", "9 terraform-encryption-disabled"}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %q, want %q", got, want)
	}
}

// An unbalanced bracket in a text does not change which block the next rule belongs to.
func TestTerraformRuleListKeepsBracketsInText(t *testing.T) {
	for name, description := range map[string]string{
		"heredoc":  "<<EOT\nsee [ here\nEOT",
		"template": `"${format("[%s", aws_x.y.u)}"`,
	} {
		body := "resource \"aws_security_group\" \"l\" {\n  ingress = [{\n    description = " + description + "\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }]\n  egress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"
		fs := reportOf(t, "net.tf", body).Findings
		if in, out := len(countRule(fs, "terraform-open-cidr")), len(countRule(fs, "terraform-open-egress")); in != 0 || out != 1 {
			t.Errorf("%s: open ingress reported %d times and open egress %d times, want 0 and 1", name, in, out)
		}
	}
}

// Callers that open different ports through one rule list each get a finding, and the first one keeps the plain
// identity of the line. The same ports, a block and the instances of a resource still share one.
func TestTerraformCallersOpenDifferentPorts(t *testing.T) {
	rule := func(port, protocol, cidrs string) string {
		return `{ from_port = ` + port + `, to_port = ` + port + `, protocol = "` + protocol + `", cidr_blocks = ["` + cidrs + `"], description = "raw-text" }`
	}
	open := func(port string) string { return rule(port, "tcp", "0.0.0.0/0") }
	const group = "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress = var.r\n}\n"
	const ssh = "3 open-cidr|v4 tcp port 22; service: SSH.|"
	const rdp = "3 open-cidr|v4 tcp port 3389; service: RDP.|"
	// overLines has the range of the first object on line 9 and that of the second on line 15.
	overLines := func(ports ...string) string {
		text := "variable \"r\" {}\nvariable \"a\" {}\nvariable \"b\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress = ["
		for _, p := range ports {
			text += "{\n    from_port = var." + p + "\n    to_port = var." + p + "\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  },\n  "
		}
		return text + "]\n}\n"
	}
	unknown := func(line string) string {
		return line + " open-cidr|v4 tcp, the port is not a literal value; service: unclassified: the port is not a literal value.|"
	}
	const postgres = "3 open-cidr|v4 tcp port 5432; service: PostgreSQL.|"
	for _, tc := range []struct {
		name, module string
		calls        []string // the value of r in each call
		want         []string
	}{
		{name: "different ports", module: group, calls: []string{"[" + open("22") + "]", "[" + open("3389") + "]"},
			want: []string{ssh, rdp + "ingress IPv4 tcp port 3389"}},
		{name: "same ports", module: group, calls: []string{"[" + open("22") + "]", "[" + rule("443", "tcp", "10.0.0.0/8") + ", " + open("22") + "]", "[" + open("22") + "]"},
			want: []string{ssh}},
		{name: "same ports in another order", module: group, calls: []string{"[" + open("22") + ", " + open("3389") + "]", "[" + open("3389") + ", " + open("22") + "]"},
			want: []string{ssh, rdp + "ingress #2 cidr_blocks"}},
		{name: "two callers add the same port", module: group, calls: []string{"[" + open("22") + "]", "[" + open("3389") + "]", "[" + rule("443", "tcp", "10.0.0.0/8") + ", " + open("3389") + "]"},
			want: []string{ssh, rdp + "ingress IPv4 tcp port 3389"}},
		{name: "later callers add ports at any place in the list", module: group, calls: []string{"[" + open("22") + "]", "[" + open("3389") + "]", "[" + open("22") + ", " + open("3389") + ", " + open("5432") + "]"},
			want: []string{ssh, rdp + "ingress IPv4 tcp port 3389", postgres + "ingress IPv4 tcp port 5432"}},
		{name: "a known port after a new one", module: group, calls: []string{"[" + open("22") + "]", "[" + open("3389") + ", " + open("22") + "]"},
			want: []string{ssh, rdp + "ingress IPv4 tcp port 3389"}},
		{name: "one caller repeats a port", module: group, calls: []string{"[" + open("22") + ", " + open("22") + "]"},
			want: []string{ssh}},
		{name: "ports on lines of their own that change places", module: "variable \"a\" {}\nvariable \"b\" {}\n" + strings.Replace(group, "var.r", "[\n    "+rule("var.a", "tcp", "0.0.0.0/0")+",\n    "+rule("var.b", "tcp", "0.0.0.0/0")+",\n  ]", 1),
			calls: []string{"0\n  a = 22\n  b = 3389", "0\n  a = 3389\n  b = 22"},
			want:  []string{unknown("6"), unknown("7"), strings.Replace(ssh, "3", "6", 1) + "ingress IPv4 tcp port 22", strings.Replace(rdp, "3", "7", 1) + "ingress IPv4 tcp port 3389"}},
		{name: "range on a line of its own", module: overLines("a"), calls: []string{"0\n  a = 22", "0\n  a = 3389", "0\n  a = 22"},
			want: []string{unknown("9"), strings.Replace(ssh, "3", "9", 1) + "ingress IPv4 tcp port 22", strings.Replace(rdp, "3", "9", 1) + "ingress IPv4 tcp port 3389"}},
		{name: "ranges on lines of their own that change places", module: overLines("a", "b"), calls: []string{"0\n  a = 22\n  b = 3389", "0\n  a = 3389\n  b = 22"},
			want: []string{unknown("9"), unknown("15"), strings.Replace(ssh, "3", "9", 1) + "ingress IPv4 tcp port 22", strings.Replace(rdp, "3", "15", 1) + "ingress IPv4 tcp port 3389"}},
		{name: "literal rules on lines of their own keep their findings", module: strings.NewReplacer("var.a", "22", "var.b", "22").Replace(overLines("a", "b")), calls: []string{"0", "1"},
			want: []string{strings.Replace(ssh, "3", "9", 1), strings.Replace(ssh, "3", "15", 1)}},
		{name: "both families cover one of them", module: group, calls: []string{"[" + rule("22", "tcp", `0.0.0.0/0", "::/0`) + "]", "[" + open("22") + "]"},
			want: []string{"3 open-cidr|v6 tcp port 22; service: SSH.|"}},
		{name: "private ports", module: group, calls: []string{"[" + open("22") + "]", "[" + rule("3389", "tcp", "10.0.0.0/8") + "]"},
			want: []string{ssh}},
		{name: "protocol and family", module: group, calls: []string{"[" + open("22") + "]", "[" + rule("161", "udp", "0.0.0.0/0") + "]", "[" + strings.Replace(rule("22", "tcp", "::/0"), "cidr_blocks", "ipv6_cidr_blocks", 1) + "]", "[" + rule("0", "-1", "0.0.0.0/0") + "]"},
			want: []string{ssh, "3 open-cidr|v4 udp port 161; service: SNMP.|ingress IPv4 udp port 161", "3 open-cidr|v6 tcp port 22; service: SSH.|ingress IPv6 tcp port 22", "3 open-cidr|v4 all protocols and ports; service: unclassified|ingress IPv4 all protocols and ports"}},
		{name: "values that are no ports", module: group, calls: []string{"[" + open("22") + "]", "[" + rule("22", "raw-text", "0.0.0.0/0") + "]", "[" + rule("99999", "tcp", "0.0.0.0/0") + "]"},
			want: []string{ssh}},
		{name: "rule written in the list with the port of the caller", module: "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress = [{ from_port = var.r, to_port = var.r, protocol = \"tcp\", cidr_blocks = [\"0.0.0.0/0\"] }]\n}\n", calls: []string{"22", "3389"},
			want: []string{"3 open-cidr|v4 tcp, the port is not a literal value; service: unclassified: the port is not a literal value.|", ssh + "ingress IPv4 tcp port 22", rdp + "ingress IPv4 tcp port 3389"}},
		{name: "block", module: "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress {\n    from_port = var.r\n    to_port = var.r\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n", calls: []string{"22", "3389"},
			want: []string{"7 open-cidr|v4 tcp, the port is not a literal value; service: unclassified: the port is not a literal value.|"}},
		{name: "instances", module: "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  for_each = var.r\n  ingress = each.value\n}\n", calls: []string{"{ a = [" + open("22") + "], b = [" + open("3389") + "] }"},
			want: []string{"4 open-cidr|v4 tcp port 22; service: SSH. (evaluated for_each instance)|"}},
		{name: "resource that the caller does not create", module: "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress = var.r\n  count = length(var.r) > 1 ? 0 : 1\n}\n", calls: []string{"[" + open("22") + "]", "[" + open("3389") + ", " + open("5432") + "]"},
			want: []string{ssh}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root strings.Builder
			for i, value := range tc.calls {
				fmt.Fprintf(&root, "module \"m%d\" {\n  source = \"./sg\"\n  r = %s\n}\n", i, value)
			}
			fs := scan(t, map[string]string{"main.tf": root.String(), "sg/main.tf": tc.module})
			slices.Sort(tc.want)
			if got := openRules(fs); !slices.Equal(got, tc.want) {
				t.Errorf("open rules:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(tc.want, "\n     "))
			}
			for _, f := range fs {
				if strings.Contains(fmt.Sprint(f), "raw-text") {
					t.Errorf("a value of the caller is in the finding: %+v", f)
				}
			}
		})
	}
}

// The same Azure ports in another order or form add no finding, and the rule is reported where it is used, not on the
// input of the call.
func TestTerraformCallersOpenTheSamePortsInAnotherOrder(t *testing.T) {
	call := func(name, ports string) string {
		return "module \"" + name + "\" {\n  source = \"./sg\"\n  r = [{ access = \"Allow\", direction = \"Inbound\", protocol = \"Tcp\", destination_port_ranges = [" + ports + "], source_address_prefix = \"*\" }]\n}\n"
	}
	got := openPlaces(scan(t, map[string]string{
		"main.tf":    call("a", `"443"`) + call("b", `"22", "3389"`) + call("c", `"3389", "22"`) + call("d", `"3389-3389", "22", "22-22"`) + call("e", `"20-25", "26-30"`) + call("f", `"22-30", "20-24"`),
		"sg/main.tf": "variable \"r\" {}\nresource \"azurerm_network_security_group\" \"l\" {\n  security_rule = var.r\n}\n",
	}))
	want := []string{"sg/main.tf:3 ", "sg/main.tf:3 security_rule any address tcp port 20-30", "sg/main.tf:3 security_rule any address tcp port 22, 3389"}
	if !slices.Equal(got, want) {
		t.Errorf("open rules = %q, want %q", got, want)
	}
}

// openPlaces lists the open-network findings as "file:line list item".
func openPlaces(fs []ports.MisconfigRawFinding) []string {
	var out []string
	for _, f := range fs {
		switch f.RuleID {
		case "terraform-open-cidr", "terraform-open-egress", "terraform-azure-nsg-open":
			out = append(out, fmt.Sprintf("%s:%d %s", f.File, f.Line, f.ListItem))
		}
	}
	slices.Sort(out)
	return out
}

// The input of a module call keeps its finding unless a rule list of the called module reports the rule or the module
// provably never reads the input.
func TestTerraformCallInputIsReportedOnce(t *testing.T) {
	const rule = `[{ access = "Allow", direction = "Inbound", protocol = "Tcp", destination_port_range = "22", source_address_prefix = "*" }]`
	call := func(source, input string) string {
		return "module \"m\" {\n  source = \"" + source + "\"\n  r = " + input + "\n}\n"
	}
	const group = "resource \"azurerm_network_security_group\" \"l\" {\n"
	const list = "variable \"r\" {}\n" + group + "  security_rule = var.r\n}\n"
	const unused = "variable \"r\" {}\n" + group + "}\n"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{name: "rule list", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": list}, want: []string{"sg/main.tf:3 "}},
		{name: "through another module", files: map[string]string{"main.tf": call("./mid", rule), "mid/main.tf": "variable \"r\" {}\n" + call("../sg", "var.r"), "sg/main.tf": list}, want: []string{"sg/main.tf:3 "}},
		{name: "module outside the workspace", files: map[string]string{"main.tf": call("example/nsg/azurerm", rule)}, want: []string{"main.tf:3 "}},
		{name: "input that is not used", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused}, want: nil},
		{name: "input that is not used by two callers", files: map[string]string{"main.tf": call("./sg", rule) + strings.Replace(call("./sg", rule), "\"m\"", "\"n\"", 1), "sg/main.tf": unused}, want: nil},
		{name: "input that is not used through another module", files: map[string]string{"main.tf": call("./mid", rule), "mid/main.tf": "variable \"r\" {}\n" + call("../sg", "var.r"), "sg/main.tf": unused}, want: nil},
		{name: "input over several lines that is not used", files: map[string]string{"main.tf": call("./sg", strings.NewReplacer("[{", "[{\n   ", ", ", "\n    ", "}]", "\n  }]").Replace(rule)), "sg/main.tf": unused}, want: nil},
		{name: "input that is not used in JSON", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf.json": `{ "variable": { "r": {} }, "output": { "o": { "value": "var.r" } } }`}, want: nil},
		{name: "input read in JSON", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf.json": `{ "variable": { "r": {} }, "output": { "o": { "value": ["${length(var.r)}"] } } }`}, want: []string{"main.tf:3 "}},
		{name: "input that is not declared", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": group + "}\n"}, want: []string{"main.tf:3 "}},
		{name: "input read in another file", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused, "sg/out.tf": "output \"o\" {\n  value = \"${jsonencode(var.r)}\"\n}\n"}, want: []string{"main.tf:3 "}},
		{name: "input passed to a module outside the workspace", files: map[string]string{"main.tf": call("./mid", rule), "mid/main.tf": "variable \"r\" {}\n" + call("example/nsg/azurerm", "var.r")}, want: []string{"main.tf:3 ", "mid/main.tf:4 "}},
		{name: "module with a file that does not parse", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused, "sg/bad.tf": "resource {{\n"}, want: []string{"main.tf:3 "}},
		{name: "module with a file that is too large", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused, "sg/large.tf": strings.Repeat("# padding\n", maxFileBytes/10+1)}, want: []string{"main.tf:3 "}},
		{name: "module with an OpenTofu file", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused, "sg/more.tofu": "output \"o\" {\n  value = var.r\n}\n"}, want: []string{"main.tf:3 "}},
		{name: "module with an empty file", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": unused, "sg/empty.tf": ""}, want: nil},
		{name: "another list is open", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": "variable \"r\" {}\n" + group + "  security_rule = " + rule + "\n}\noutput \"o\" {\n  value = length(var.r)\n}\n"}, want: []string{"main.tf:3 ", "sg/main.tf:3 "}},
		{name: "input that is not used beside an open list", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": "variable \"r\" {}\n" + group + "  security_rule = " + rule + "\n}\n"}, want: []string{"sg/main.tf:3 "}},
		{name: "dynamic block", files: map[string]string{"main.tf": call("./sg", rule), "sg/main.tf": "variable \"r\" {}\n" + group + "  dynamic \"security_rule\" {\n    for_each = var.r\n    content {\n      access = \"Allow\"\n      source_address_prefix = security_rule.value.source_address_prefix\n    }\n  }\n}\n"}, want: []string{"main.tf:3 ", "sg/main.tf:4 "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := openPlaces(scan(t, tc.files)); !slices.Equal(got, tc.want) {
				t.Errorf("open rules = %q, want %q", got, tc.want)
			}
		})
	}
}

// A rule on the input of a call is dropped only if the module reports what it opens, not if another rule of the same
// list is open.
func TestTerraformCallInputStaysWithoutItsOpening(t *testing.T) {
	aws := func(port, cidr string) string {
		return "[{\n    from_port = " + port + "\n    to_port = " + port + "\n    protocol = \"tcp\"\n    cidr_blocks = [\"" + cidr + "\"]\n  }]"
	}
	azure := func(direction, port string) string {
		return `{ access = "Allow", direction = "` + direction + `", protocol = "Tcp", destination_port_range = "` + port + `", source_address_prefix = "*", destination_address_prefix = "*" }`
	}
	call := func(name, inputs string) string {
		return "module \"" + name + "\" {\n  source = \"./sg\"\n  " + inputs + "\n}\n"
	}
	module := func(input, list string) string {
		return "variable \"" + input + "\" {}\nresource \"aws_vpc\" \"main\" {}\nresource \"aws_security_group\" \"l\" {\n  " + list + "\n}\n"
	}
	const https = `{ from_port = 443, to_port = 443, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`
	merged := func(input, list, description string) string {
		return module(input, list+" = [merge(var."+input+"[0], { description = "+description+" }), "+https+"]")
	}
	const unresolved, literal = "aws_vpc.main.id", `"admins"`
	nsg := func(list string) string {
		return "variable \"r\" {}\nresource \"azurerm_network_security_group\" \"l\" {\n  security_rule = " + list + "\n}\n"
	}
	ranged := func(value string) string {
		return module("cidr_blocks", "ingress = [{ from_port = 22, to_port = 22, protocol = \"tcp\", cidr_blocks = "+value+" }, "+https+"]")
	}
	for _, tc := range []struct {
		name, root, module string
		want               []string // file and what the finding opens
	}{
		{"entry that is not evaluated", call("m", "ingress = "+aws("22", "0.0.0.0/0")), merged("ingress", "ingress", unresolved), []string{"main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"entry that is evaluated", call("m", "ingress = "+aws("22", "0.0.0.0/0")), merged("ingress", "ingress", literal), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"input with another name", call("m", "r = "+aws("22", "0.0.0.0/0")), merged("r", "ingress", literal), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"egress list", call("m", "r = "+aws("22", "0.0.0.0/0")), merged("r", "egress", literal), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"another family", call("m", "ingress = "+aws("443", "::/0")), merged("ingress", "ingress", unresolved), []string{"main.tf tcp port 443", "sg/main.tf tcp port 443"}},
		{"two callers", call("m", "r = "+aws("22", "0.0.0.0/0")) + call("n", "r = "+aws("3389", "0.0.0.0/0")), module("r", "ingress = var.r"), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 3389"}},
		{"instances", call("m", "r = "+aws("22", "0.0.0.0/0")), module("r", "for_each = { a = var.r }\n  ingress = each.value"), []string{"sg/main.tf tcp port 22"}},
		{"azure rules on one line", call("m", "r = ["+azure("Inbound", "22")+", "+azure("Inbound", "3389")+"]"), nsg("var.r"), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 3389"}},
		{"one azure rule of two is not evaluated", call("m", "r = ["+azure("Inbound", "22")+", "+azure("Inbound", "3389")+"]"), nsg("[var.r[0], merge(var.r[1], { name = azurerm_x.y.id })]"), []string{"main.tf "}},
		{"another resource takes the rest in a dynamic block", call("m", "r = ["+azure("Inbound", "22")+", "+azure("Inbound", "3389")+"]"),
			nsg("[var.r[0]]") + "resource \"azurerm_network_security_group\" \"d\" {\n  dynamic \"security_rule\" {\n    for_each = { for i, rule in var.r : i => rule }\n    content {\n      source_address_prefix = security_rule.value.source_address_prefix\n    }\n  }\n}\n",
			[]string{"main.tf ", "sg/main.tf tcp port 22"}},
		{"azure rule beside an open one", call("m", "r = "+azure("Inbound", "22")), nsg("[merge(var.r, { name = \"a\" }), " + azure("Inbound", "443") + "]"), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"azure rule that the module closes", call("m", "r = "+azure("Inbound", "22")), nsg("[merge(var.r, { access = \"Deny\" }), " + azure("Outbound", "22") + "]"), []string{"main.tf ", "sg/main.tf tcp port 22"}},
		{"range of a rule", call("m", "cidr_blocks = [\"0.0.0.0/0\"]"), ranged("var.cidr_blocks"), []string{"sg/main.tf tcp port 22", "sg/main.tf tcp port 443"}},
		{"range that is not evaluated", call("m", "cidr_blocks = [\"0.0.0.0/0\"]"), ranged("concat(var.cidr_blocks, [aws_vpc.main.cidr_block])"), []string{"main.tf protocol not set", "sg/main.tf tcp port 443"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, f := range scan(t, map[string]string{"main.tf": tc.root, "sg/main.tf": tc.module}) {
				if strings.HasPrefix(f.RuleID, "terraform-open-") || f.RuleID == "terraform-azure-nsg-open" {
					_, facts, _ := strings.Cut(f.Description, "; allows ")
					facts, _, _ = strings.Cut(facts, ";")
					got = append(got, f.File+" "+facts)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("open rules = %q, want %q", got, tc.want)
			}
		})
	}
}

// A rule list in a .tf.json resource reports the ports of every caller too, in both directions.
func TestTerraformJSONCallersOpenDifferentPorts(t *testing.T) {
	rules := func(ports ...string) string {
		var out []string
		for _, p := range ports {
			out = append(out, `{ from_port = `+p+`, to_port = `+p+`, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`)
		}
		return "[" + strings.Join(out, ", ") + "]"
	}
	for list, rule := range map[string]string{"ingress": "open-cidr", "egress": "open-egress"} {
		for _, tc := range []struct {
			name  string
			calls []string
			want  []string // port and list item
		}{
			{name: "different ports", calls: []string{rules("22"), rules("3389")}, want: []string{"tcp port 22|", "tcp port 3389|" + list + " IPv4 tcp port 3389"}},
			{name: "same ports", calls: []string{rules("22"), rules("22")}, want: []string{"tcp port 22|"}},
			{name: "same ports in another order", calls: []string{rules("22", "3389"), rules("3389", "22")}, want: []string{"tcp port 22|", "tcp port 3389|"}},
			{name: "a known port after a new one", calls: []string{rules("22"), rules("3389", "22")}, want: []string{"tcp port 22|", "tcp port 3389|" + list + " IPv4 tcp port 3389"}},
		} {
			t.Run(list+" "+tc.name, func(t *testing.T) {
				var root strings.Builder
				for i, value := range tc.calls {
					fmt.Fprintf(&root, "module \"m%d\" {\n  source = \"./sg\"\n  r = %s\n}\n", i, value)
				}
				var got []string
				for _, row := range openRules(scan(t, map[string]string{
					"main.tf":         root.String(),
					"sg/main.tf.json": "{\n  \"variable\": { \"r\": {} },\n  \"resource\": { \"aws_security_group\": { \"l\": {\n    \"" + list + "\": \"${var.r}\"\n  } } }\n}\n",
				})) {
					if !strings.Contains(row, " "+rule+"|") {
						t.Errorf("rule of %q, want %s", row, rule)
					}
					_, fact, _ := strings.Cut(row, "|v4 ")
					port, _, _ := strings.Cut(fact, ";")
					got = append(got, port+row[strings.LastIndex(row, "|"):])
				}
				slices.Sort(got)
				if !slices.Equal(got, tc.want) {
					t.Errorf("open rules = %q, want %q", got, tc.want)
				}
			})
		}
	}
}

// A variable file that opens another port through a rule list is a configuration like another caller.
func TestTerraformVariableFilesOpenDifferentPorts(t *testing.T) {
	value := func(port string) string {
		return `[{ from_port = ` + port + `, to_port = ` + port + `, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }]`
	}
	fs := scan(t, map[string]string{
		"main.tf":     "variable \"r\" {\n  default = " + value("22") + "\n}\nresource \"aws_security_group\" \"l\" {\n  ingress = var.r\n}\n",
		"prod.tfvars": "r = " + value("3389") + "\n",
		"test.tfvars": "r = " + value("22") + "\n",
	})
	want := []string{"5 open-cidr|v4 tcp port 22; service: SSH.|", "5 open-cidr|v4 tcp port 3389; service: RDP.|ingress IPv4 tcp port 3389"}
	if got := openRules(fs); !slices.Equal(got, want) {
		t.Errorf("open rules = %q, want %q", got, want)
	}
}

// Azure takes an IPv4 and an IPv6 range in the same attribute, so callers that open one port for each keep both.
func TestTerraformAzureCallersOpenBothFamilies(t *testing.T) {
	call := func(name, source string) string {
		return "module \"" + name + "\" {\n  source = \"./sg\"\n  r = [{ access = \"Allow\", direction = \"Inbound\", protocol = \"Tcp\", destination_port_range = \"22\", source_address_prefix = \"" + source + "\" }]\n}\n"
	}
	root := call("a", "0.0.0.0/0") + call("b", "::/0") + call("c", "::/0")
	for name, module := range map[string]string{
		"sg/main.tf":      "variable \"r\" {}\nresource \"azurerm_network_security_group\" \"l\" {\n  security_rule = var.r\n}\n",
		"sg/main.tf.json": "{\n  \"variable\": { \"r\": {} },\n  \"resource\": { \"azurerm_network_security_group\": { \"l\": {\n    \"security_rule\": \"${var.r}\"\n  } } }\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, row := range openRules(scan(t, map[string]string{"main.tf": root, name: module})) {
				_, row, _ = strings.Cut(row, " ")
				got = append(got, row)
			}
			slices.Sort(got)
			want := []string{
				"azure-nsg-open|v4 tcp port 22; service: SSH.|",
				"open-cidr|v4 tcp port 22; service: SSH.|",
				"open-cidr|v6 tcp port 22; service: SSH.|security_rule IPv6 tcp port 22",
			}
			if !slices.Equal(got, want) {
				t.Errorf("open rules = %q, want %q", got, want)
			}
		})
	}
}

// A value of the caller that is no protocol or port is explained and never shown.
func TestTerraformMalformedCallerValuesAreNotShown(t *testing.T) {
	const aws = "variable \"r\" {}\nresource \"aws_security_group\" \"l\" {\n  ingress = var.r\n}\n"
	const azure = "variable \"r\" {}\nresource \"azurerm_network_security_group\" \"l\" {\n  security_rule = var.r\n}\n"
	const protocol = "allows protocol not recognized; service: unclassified: the protocol is not a known name or number."
	const port = "allows tcp, the port is not a valid port or range; service: unclassified: the port is not a valid port or range."
	for _, tc := range []struct{ name, module, rule, want string }{
		{"aws protocol", aws, `{ from_port = 22, to_port = 22, protocol = "raw-text", cidr_blocks = ["0.0.0.0/0"] }`, protocol},
		{"aws port", aws, `{ from_port = "raw-text", to_port = "raw-text", protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }`, port},
		{"azure protocol", azure, `{ access = "Allow", direction = "Inbound", protocol = "raw-text", destination_port_range = "22", source_address_prefix = "*" }`, protocol},
		{"azure port", azure, `{ access = "Allow", direction = "Inbound", protocol = "Tcp", destination_port_range = "raw-text", source_address_prefix = "*" }`, port},
		{"azure ports", azure, `{ access = "Allow", direction = "Inbound", protocol = "Tcp", destination_port_ranges = ["22", "raw-text"], source_address_prefix = "*" }`, port},
		{"protocol without ports", azure, `{ access = "Allow", direction = "Inbound", protocol = "Esp", destination_port_range = "*", source_address_prefix = "*" }`,
			"allows protocol esp; service: unclassified: protocol esp has no port-based service."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := scan(t, map[string]string{"main.tf": "module \"m\" {\n  source = \"./sg\"\n  r = [" + tc.rule + "]\n}\n", "sg/main.tf": tc.module})
			if got := openPlaces(fs); !slices.Equal(got, []string{"sg/main.tf:3 "}) {
				t.Fatalf("open rules = %q", got)
			}
			for _, f := range fs {
				if strings.Contains(fmt.Sprint(f), "raw-text") {
					t.Errorf("a value of the caller is in the finding: %+v", f)
				}
				if f.File == "sg/main.tf" && strings.Contains(f.Description, "Attribution") && !strings.HasSuffix(f.Description, tc.want) {
					t.Errorf("Description = %q, want the end %q", f.Description, tc.want)
				}
			}
		})
	}
}
