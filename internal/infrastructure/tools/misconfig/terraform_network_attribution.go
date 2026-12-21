package misconfig

import (
	"fmt"
	"regexp"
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
	fromLit     bool
	toLit       bool
	portsLit    bool     // the port list values are literals
	portList    []string // GCP ports / Azure destination_port_ranges entries
	portListSet bool     // the list attribute was present
	azurePort   bool     // ports came from Azure destination_port_range(s)
}

var (
	tfNetAttrLine   = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*,?$`)
	tfNetAllowOpen  = regexp.MustCompile(`^allow\s*\{`)
	tfNetRuleBlock  = regexp.MustCompile(`^(security_rule)\s*\{`) // inline Azure NSG rule
	tfNetQuoted     = regexp.MustCompile(`^"([^"$]*)"$`)
	tfNetInteger    = regexp.MustCompile(`^-?[0-9]+$`)
	tfNetListValues = regexp.MustCompile(`"([^"]*)"`)
)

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

// tfNetworkAttribution reads the rule block opened on line start for the facts behind an open-network
// finding raised on cidrLine. resType/resName identify the enclosing resource; subBlock is the
// ingress/egress sub-block the line sits in, if any.
func tfNetworkAttribution(lines []string, start int, cidrLine, resType, resName, subBlock string) *tfNetAttribution {
	a := &tfNetAttribution{resource: "unnamed rule", family: tfNetFamily(cidrLine)}
	if resType != "" {
		a.resource = resType
		if resName != "" {
			a.resource += "." + resName
		}
	}
	if m := tfNetRuleBlock.FindStringSubmatch(strings.TrimSpace(stripHCLComment(lines[start]))); subBlock == "" && m != nil {
		subBlock = m[1]
	}
	if subBlock != "" {
		a.resource += fmt.Sprintf(", %s block at line %d", subBlock, start+1)
	}

	direct := tfPortSpec{}
	var allows []tfPortSpec
	inAllow := -1 // index into allows while inside a GCP allow block
	depth := 0
	for i := start; i < len(lines); i++ {
		line := stripHCLComment(lines[i])
		trimmed := strings.TrimSpace(line)
		if i > start {
			switch {
			case depth == 1 && tfNetAllowOpen.MatchString(trimmed):
				allows = append(allows, tfPortSpec{})
				inAllow = len(allows) - 1
			case depth == 1:
				tfNetReadAttr(&direct, trimmed)
			case depth == 2 && inAllow >= 0:
				tfNetReadAttr(&allows[inAllow], trimmed)
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if inAllow >= 0 && depth <= 1 {
			inAllow = -1
		}
		if i > start && depth <= 0 {
			break
		}
	}
	if len(allows) > 0 {
		a.specs = allows
	} else {
		a.specs = []tfPortSpec{direct}
	}
	return a
}

func tfNetFamily(line string) string {
	var fams []string
	if strings.Contains(line, `"0.0.0.0/0"`) {
		fams = append(fams, "IPv4 (0.0.0.0/0)")
	}
	if strings.Contains(line, `"::/0"`) {
		fams = append(fams, "IPv6 (::/0)")
	}
	if tfAzureNsgOpen.MatchString(line) && strings.Contains(line, `"*"`) {
		fams = append(fams, "any address (*)")
	}
	if len(fams) == 0 {
		return "not stated on the matched line"
	}
	return strings.Join(fams, " and ")
}

// tfNetReadAttr records one attribute line of a rule block into spec.
func tfNetReadAttr(spec *tfPortSpec, trimmed string) {
	m := tfNetAttrLine.FindStringSubmatch(trimmed)
	if m == nil {
		return
	}
	name, raw := strings.ToLower(m[1]), strings.TrimSpace(m[2])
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
	case "to_port", "port_range_max":
		spec.toPort, spec.toLit = scalar()
	case "destination_port_range":
		v, lit := scalar()
		spec.portList, spec.portListSet, spec.portsLit, spec.azurePort = []string{v}, true, lit, true
	case "ports", "destination_port_ranges":
		spec.portListSet = true
		spec.azurePort = name == "destination_port_ranges"
		lit := strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") && !strings.Contains(raw, "${")
		for _, v := range tfNetListValues.FindAllStringSubmatch(raw, -1) {
			spec.portList = append(spec.portList, v[1])
		}
		inner := strings.TrimSpace(strings.Trim(raw, "[]"))
		if inner != "" && len(spec.portList) == 0 {
			lit = false // a list of references, not literals
		}
		spec.portsLit = lit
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

// describe renders the spec and the service it supports, or why it supports none.
func (s tfPortSpec) describe() (statement, service string) {
	if s.protocol == "" {
		return "protocol not set", "unclassified: the rule sets no protocol"
	}
	if !s.protoLit {
		return "protocol " + clip(s.protocol), "unclassified: the protocol is not a literal value"
	}
	proto := tfNetProtocol(s.protocol)
	switch proto {
	case "":
		return "protocol " + clip(s.protocol), "unclassified: protocol " + clip(s.protocol) + " has no port-based service"
	case "all":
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
	lo, hi, _ := tfNetRange(ports[0])
	if lo != hi {
		return statement, "unclassified: the port range " + ports[0] + " covers more than one port"
	}
	if name, known := tfServiceByPort[proto][lo]; known {
		return statement, name
	}
	return statement, fmt.Sprintf("unclassified: %s port %d has no service label", proto, lo)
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
				return nil, false, "the port " + clip(p) + " is not a literal port or range"
			}
			out = append(out, p)
		}
		return out, true, ""
	}
	if s.fromPort == "" && s.toPort == "" {
		return nil, false, "the rule sets no port"
	}
	if (s.fromPort != "" && !s.fromLit) || (s.toPort != "" && !s.toLit) {
		return nil, false, "the port is not a literal value"
	}
	from, to := s.fromPort, s.toPort
	if from == "" {
		from = to
	}
	if to == "" {
		to = from
	}
	if from == to {
		return []string{from}, true, ""
	}
	return []string{from + "-" + to}, true, ""
}

// tfNetRange parses "22" or "20-25".
func tfNetRange(p string) (int, int, bool) {
	lo, hi, found := strings.Cut(strings.TrimSpace(p), "-")
	l, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return 0, 0, false
	}
	if !found {
		return l, l, true
	}
	h, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil || h < l {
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
