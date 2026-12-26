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
