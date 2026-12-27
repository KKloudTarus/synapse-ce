package misconfig

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// An open-network finding used to say only that "the port" was exposed. A reviewer then had to reopen the
// file to learn which resource, protocol, ports and address family the statement rested on, and a service
// name such as SSH appeared nowhere in the output. tfNetAttribution carries those facts with the finding.
//
// Every fact is read from the one rule block that holds the open range: the ingress/egress sub-block, the
// rule resource itself, or (for google_compute_firewall) that resource's own allow blocks. Nothing is read
// from a sibling block, so one rule cannot lend its service to another. A service label is given only when
// the block states a literal TCP or UDP protocol and exactly one port that has a well-known service;
// everything else stays unclassified, with the reason.
type tfNetAttribution struct {
	resource string // "aws_security_group.web", plus the sub-block line when the range sits in one
	family   string // "IPv4 (0.0.0.0/0)", "IPv6 (::/0)", ...
	specs    []tfPortSpec
}

// tfPortSpec is one protocol/port statement of a rule. A GCP firewall can carry several allow blocks; every
// other supported shape carries one.
type tfPortSpec struct {
	protocol    string // raw literal value, "" when absent
	protoLit    bool   // the protocol is a literal, not an unresolved expression
	fromPort    string // raw value, "" when absent
	toPort      string
	fromAttr    string // attribute name when set ("from_port" or "port_range_min")
	toAttr      string // attribute name when set ("to_port" or "port_range_max")
	fromLit     bool
	toLit       bool
	portsLit    bool     // the port list values are literals
	portList    []string // GCP ports / Azure destination_port_ranges entries
	portListSet bool     // the list attribute was present
	azurePort   bool     // ports came from Azure destination_port_range(s)
	gcpAllow    bool     // spec came from a GCP google_compute_firewall allow block
}

var (
	tfNetAttrLine    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*,?$`)
	tfNetAllowOpen   = regexp.MustCompile(`^allow\s*\{`)
	tfNetQuoted      = regexp.MustCompile(`^"([^"$]*)"$`)
	tfNetInteger     = regexp.MustCompile(`^-?[0-9]+$`)
	tfNetLiteralList = regexp.MustCompile(`^\[\s*(?:(?:"[^"$]*"|[0-9]+)\s*(?:,\s*(?:"[^"$]*"|[0-9]+)\s*)*,?\s*)?\]$`)
	tfNetListItem    = regexp.MustCompile(`"([^"]*)"|([0-9]+)`)
)

// tfStripLineComments removes inline /* ... */ block comments and trailing # / // comments from one line.
func tfStripLineComments(raw string) string {
	return stripHCLComment(stripHCLBlockComments(raw))
}

// tfServiceByPort names the service a single literal port conventionally carries. Only ports whose
// exposure to the internet is a recognised posture issue are listed; any other port stays unclassified.
var tfServiceByPort = map[string]map[int]string{
	"tcp": {
		22:    "SSH",
		23:    "Telnet",
		445:   "SMB",
		1433:  "Microsoft SQL Server",
		3306:  "MySQL",
		3389:  "RDP",
		5432:  "PostgreSQL",
		5900:  "VNC",
		6379:  "Redis",
		27017: "MongoDB",
	},
	"udp": {
		161: "SNMP",
	},
}

// tfNetOneLineAttribution builds attribution for a rule opened and matched on the same line (a
// one-line HCL block holds at most one argument, so no other attribute exists in that block).
func tfNetOneLineAttribution(openLine int, cidrLine, resType, resName, subBlock string) *tfNetAttribution {
	a := &tfNetAttribution{resource: "unnamed rule", family: tfNetFamily(cidrLine), specs: []tfPortSpec{{}}}
	if resType != "" {
		a.resource = resType
		if resName != "" {
			a.resource += "." + resName
		}
	}
	if subBlock != "" {
		a.resource += fmt.Sprintf(", %s block at line %d", subBlock, openLine)
	}
	return a
}

// tfNetworkAttribution reads the rule block opened on line start for the facts behind an open-network
// finding raised on cidrLine. openLine is the line of the file that start stands for. resType/resName identify the enclosing resource; subBlock is the
// ingress/egress sub-block the line sits in, if any.
func tfNetworkAttribution(lines []string, start, openLine int, cidrLine, resType, resName, subBlock string) *tfNetAttribution {
	a := &tfNetAttribution{resource: "unnamed rule", family: tfNetFamily(cidrLine)}
	if resType != "" {
		a.resource = resType
		if resName != "" {
			a.resource += "." + resName
		}
	}
	if subBlock != "" {
		a.resource += fmt.Sprintf(", %s block at line %d", subBlock, openLine)
	}

	direct := tfPortSpec{}
	var allows []tfPortSpec
	inAllow := -1 // index into allows while inside a GCP allow block
	depth := 1
	for i := start + 1; i < len(lines) && depth > 0; i++ {
		line, next := tfBlockStep(tfStripLineComments(lines[i]), depth)
		trimmed := strings.TrimSpace(line)
		switch {
		case depth == 1 && tfNetAllowOpen.MatchString(trimmed):
			allows = append(allows, tfPortSpec{gcpAllow: true})
			inAllow = len(allows) - 1
			if strings.HasSuffix(trimmed, "}") { // HCL's one-line block holds one argument: allow { protocol = "all" }
				tfNetReadAttr(&allows[inAllow], strings.TrimSpace(trimmed[strings.Index(trimmed, "{")+1:len(trimmed)-1]))
			}
		case depth == 1:
			if next == depth {
				trimmed, i, next = tfNetJoinList(lines, i, next, trimmed)
			}
			tfNetReadAttr(&direct, trimmed)
		case depth == 2 && inAllow >= 0:
			if next == depth {
				trimmed, i, next = tfNetJoinList(lines, i, next, trimmed)
			}
			tfNetReadAttr(&allows[inAllow], trimmed)
		}
		if depth = next; inAllow >= 0 && depth <= 1 {
			inAllow = -1
		}
	}
	if len(allows) > 0 {
		a.specs = allows
	} else {
		a.specs = []tfPortSpec{direct}
	}
	return a
}

// tfNetJoinList joins continuation lines of an attribute whose square-bracket list is still open,
// staying strictly inside the current brace depth so a sibling block can never be read.
func tfNetJoinList(lines []string, i, depth int, trimmed string) (string, int, int) {
	open := tfOpenSquareBrackets(trimmed)
	if open <= 0 {
		return trimmed, i, depth
	}
	var joined strings.Builder
	joined.WriteString(trimmed)
	minDepth := depth
	for open > 0 && depth >= minDepth && i+1 < len(lines) {
		i++
		var nextLine string
		nextLine, depth = tfBlockStep(tfStripLineComments(lines[i]), depth)
		part := strings.TrimSpace(nextLine)
		if part != "" {
			joined.WriteByte(' ')
			joined.WriteString(part)
			open += tfOpenSquareBrackets(part)
		}
	}
	return joined.String(), i, depth
}

func tfOpenSquareBrackets(s string) int {
	n, inQ := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if tfQuoteAt(s, i) {
			inQ = !inQ
			continue
		}
		if inQ {
			continue
		}
		switch c {
		case '[':
			n++
		case ']':
			n--
		}
	}
	return n
}

func tfNetFamily(line string) string {
	if fams := tfNetFamilies(line); len(fams) > 0 {
		return strings.Join(fams, " and ")
	}
	return "not stated on the matched line"
}

// tfNetFamilies names each open address family on the line.
func tfNetFamilies(line string) []string {
	line = tfStripLineComments(line)
	var fams []string
	if strings.Contains(line, `"0.0.0.0/0"`) {
		fams = append(fams, "IPv4 (0.0.0.0/0)")
	}
	if strings.Contains(line, `"::/0"`) {
		fams = append(fams, "IPv6 (::/0)")
	}
	if (tfAzureNsgOpen.MatchString(line) || tfAzureNsgOpenTo.MatchString(line)) && strings.Contains(line, `"*"`) {
		fams = append(fams, "any address (*)")
	}
	return fams
}

// tfNetReadAttr records one attribute line of a rule block into spec.
func tfNetReadAttr(spec *tfPortSpec, trimmed string) {
	m := tfNetAttrLine.FindStringSubmatch(trimmed)
	if m == nil {
		return
	}
	name, raw := strings.ToLower(m[1]), strings.TrimSpace(m[2])
	if raw == "null" {
		return
	}
	scalar := func() (string, bool) {
		if q := tfNetQuoted.FindStringSubmatch(raw); q != nil {
			return q[1], true
		}
		if tfNetInteger.MatchString(raw) {
			return raw, true
		}
		return raw, false
	}
	switch name {
	case "protocol", "ip_protocol":
		spec.protocol, spec.protoLit = scalar()
	case "from_port", "port_range_min":
		spec.fromPort, spec.fromLit = scalar()
		spec.fromAttr = name
	case "to_port", "port_range_max":
		spec.toPort, spec.toLit = scalar()
		spec.toAttr = name
	case "destination_port_range":
		v, lit := scalar()
		if lit && v == "" {
			if !spec.portListSet {
				spec.azurePort = true
			}
			return
		}
		spec.portList, spec.portListSet, spec.portsLit, spec.azurePort = []string{v}, true, lit, true
	case "ports", "destination_port_ranges":
		isAzure := name == "destination_port_ranges"
		lit := tfNetLiteralList.MatchString(raw)
		var list []string
		if lit {
			for _, item := range tfNetListItem.FindAllStringSubmatch(raw, -1) {
				if item[2] != "" {
					list = append(list, item[2])
				} else {
					list = append(list, item[1])
				}
			}
		}
		if isAzure && lit && len(list) == 0 && spec.portListSet && len(spec.portList) > 0 {
			return
		}
		spec.portList = list
		spec.portListSet = true
		spec.portsLit = lit
		spec.azurePort = isAzure
	}
}

// tfNetProtocol normalises a literal protocol value. "all" covers AWS -1, Azure * and Any, and GCP "all".
func tfNetProtocol(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	case "icmp", "1":
		return "icmp"
	case "icmpv6", "58":
		return "icmpv6"
	case "-1", "all", "*", "any":
		return "all"
	}
	return ""
}

// tfNetPortless names a literal protocol without a port-based service, or returns "" for a value that is not a
// protocol. Only a name from this list or a protocol number is shown, because any other text can be anything.
func tfNetPortless(raw string) string {
	name := strings.ToLower(strings.TrimSpace(raw))
	switch name {
	case "ah", "esp", "gre", "ipip", "sctp":
		return name
	}
	if n, err := strconv.Atoi(name); err == nil && n >= 0 && n <= 255 {
		return strconv.Itoa(n)
	}
	return ""
}

// describe renders the spec and the service it supports, or why it supports none. It never repeats a value that is
// not a known protocol or a valid port: a module call can pass any text there.
func (s tfPortSpec) describe() (statement, service string) {
	if s.protocol == "" {
		return "protocol not set", "unclassified: the rule sets no protocol"
	}
	if !s.protoLit {
		return "protocol not a literal value", "unclassified: the protocol is not a literal value"
	}
	proto := tfNetProtocol(s.protocol)
	switch proto {
	case "":
		if name := tfNetPortless(s.protocol); name != "" {
			return "protocol " + name, "unclassified: protocol " + name + " has no port-based service"
		}
		return "protocol not recognized", "unclassified: the protocol is not a known name or number"
	case "all":
		if s.azurePort && s.portListSet {
			ports, ok, why := s.portRanges()
			if !ok {
				return "all protocols, " + why, "unclassified: protocol allows every protocol, and " + why
			}
			if !(len(ports) == 1 && ports[0] == "0-65535") {
				joined := strings.Join(ports, ", ")
				return "all protocols on port " + joined, "unclassified: every protocol is allowed on port " + joined + ", which is generic protocol exposure rather than one service"
			}
		}
		return "all protocols and ports", "unclassified: every protocol and port is allowed, which is generic network exposure rather than one service"
	case "icmp", "icmpv6":
		return proto, "unclassified: " + proto + " has no ports, so no port-based service applies"
	}

	ports, ok, why := s.portRanges()
	if !ok {
		return proto + ", " + why, "unclassified: " + why
	}
	statement = proto + " port " + strings.Join(ports, ", ")
	if len(ports) != 1 {
		return statement, "unclassified: the rule allows more than one port range"
	}
	lo, hi, ok := tfNetRange(ports[0])
	if !ok {
		return statement, "unclassified: the port is not a valid port or range"
	}
	if lo != hi {
		return statement, "unclassified: the port range " + ports[0] + " covers more than one port"
	}
	if name, known := tfServiceByPort[proto][lo]; known {
		return statement, name
	}
	return statement, fmt.Sprintf("unclassified: %s port %d has no service label", proto, lo)
}

// opened names the protocol and ports the spec opens, or returns "" when a part of them is not a known protocol or
// a valid port. The text becomes part of a finding's identity, so it never holds a value that is neither, and the
// same ports give the same text in any order.
func (s tfPortSpec) opened() string {
	proto := tfNetProtocol(s.protocol)
	ports, ok, _ := s.portRanges()
	if proto == "" || !ok && (proto == "tcp" || proto == "udp" || s.azurePort) {
		return ""
	}
	if ok {
		s.portList, s.portListSet, s.portsLit = tfNetMergeRanges(ports), true, true
	}
	statement, _ := s.describe()
	return statement
}

// effect is opened, or for a spec without a known protocol or a valid port the reason why it has none. Neither holds
// a value of the source.
func (s tfPortSpec) effect() string {
	if opened := s.opened(); opened != "" {
		return opened
	}
	statement, _ := s.describe()
	return statement
}

// tfNetMergeRanges sorts valid port ranges and joins those that overlap or touch.
func tfNetMergeRanges(ports []string) []string {
	var ranges [][2]int
	for _, p := range ports {
		if lo, hi, ok := tfNetRange(p); ok {
			ranges = append(ranges, [2]int{lo, hi})
		}
	}
	slices.SortFunc(ranges, func(a, b [2]int) int { return a[0] - b[0] })
	var out []string
	for i := 0; i < len(ranges); {
		lo, hi := ranges[i][0], ranges[i][1]
		for i++; i < len(ranges) && ranges[i][0] <= hi+1; i++ {
			hi = max(hi, ranges[i][1])
		}
		if lo == hi {
			out = append(out, strconv.Itoa(lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", lo, hi))
		}
	}
	return out
}

// portRanges returns the literal port ranges the spec allows, or why they cannot be read.
func (s tfPortSpec) portRanges() ([]string, bool, string) {
	if s.portListSet {
		if !s.portsLit {
			return nil, false, "the port is not a literal value"
		}
		if len(s.portList) == 0 {
			if s.azurePort {
				return nil, false, "the rule sets no destination port"
			}
			return []string{"0-65535"}, true, "" // GCP: an allow block without ports allows every port
		}
		var out []string
		for _, p := range s.portList {
			if p == "*" {
				out = append(out, "0-65535")
				continue
			}
			if _, _, ok := tfNetRange(p); !ok {
				return nil, false, "the port is not a valid port or range"
			}
			out = append(out, p)
		}
		return out, true, ""
	}
	if s.gcpAllow {
		return []string{"0-65535"}, true, "" // GCP: an allow block without ports allows every port
	}
	if s.fromPort == "" && s.toPort == "" {
		if s.azurePort {
			return nil, false, "the rule sets no destination port"
		}
		return nil, false, "the rule sets no port"
	}
	if (s.fromPort != "" && !s.fromLit) || (s.toPort != "" && !s.toLit) {
		return nil, false, "the port is not a literal value"
	}
	if s.fromPort == "" {
		missing := "from_port"
		if s.toAttr == "port_range_max" {
			missing = "port_range_min"
		}
		return nil, false, "the rule sets no " + missing
	}
	if s.toPort == "" {
		missing := "to_port"
		if s.fromAttr == "port_range_min" {
			missing = "port_range_max"
		}
		return nil, false, "the rule sets no " + missing
	}
	lo, errLo := strconv.Atoi(strings.TrimSpace(s.fromPort))
	hi, errHi := strconv.Atoi(strings.TrimSpace(s.toPort))
	if errLo != nil || errHi != nil || lo < 0 || lo > 65535 || hi < 0 || hi > 65535 || hi < lo {
		return nil, false, "the port is not a valid port or range"
	}
	if lo == hi {
		return []string{strconv.Itoa(lo)}, true, ""
	}
	return []string{fmt.Sprintf("%d-%d", lo, hi)}, true, ""
}

// tfNetRange parses "22" or "20-25" and validates TCP/UDP port bounds (0..65535, lo <= hi).
func tfNetRange(p string) (int, int, bool) {
	lo, hi, found := strings.Cut(strings.TrimSpace(p), "-")
	l, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil || l < 0 || l > 65535 {
		return 0, 0, false
	}
	if !found {
		return l, l, true
	}
	h, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil || h < l || h > 65535 {
		return 0, 0, false
	}
	return l, h, true
}

// summary is the sentence appended to the finding's description. The resource identity goes in the
// finding's Resource field, which the published description already leads with.
func (a *tfNetAttribution) summary() string {
	var statements, services []string
	for _, s := range a.specs {
		st, svc := s.describe()
		statements = append(statements, st)
		services = append(services, svc)
	}
	return fmt.Sprintf(" Attribution: address family %s; allows %s; service: %s.",
		a.family, strings.Join(statements, "; "), strings.Join(services, "; "))
}
