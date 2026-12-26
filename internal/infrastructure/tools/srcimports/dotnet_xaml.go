package srcimports

import (
	"html"
	"regexp"
	"strings"
)

var (
	// xmlNamespaceRE matches an XML namespace declaration of a XAML file.
	xmlNamespaceRE     = regexp.MustCompile(`\bxmlns(?::[^\s=:"'<>]+)?\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	defaultNamespaceRE = regexp.MustCompile(`\bxmlns\s*=`)
	// xamlResourceRE matches the assembly in the address of a resource: /Acme.Controls;component/Themes/Generic.xaml.
	xamlResourceRE = regexp.MustCompile(`(?i)/([^/;"'<>\s]+)(?:;[\w.]+)*;component/|(?:avares://|ms-appx:///)([^/"'<>\s]+)`)
	// xmlnsDefinitionRE matches the attribute with which a project gives an XML namespace a CLR namespace, and perhaps an assembly.
	xmlnsDefinitionRE = regexp.MustCompile(`\bXmlnsDefinition(?:Attribute)?\s*\(\s*[^,()]*,\s*@?"([^"]+)"(?:\s*,\s*AssemblyName\s*=\s*@?"([^"]+)")?`)
)

func isXAML(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".xaml") || strings.HasSuffix(lower, ".axaml")
}

// emitXAMLReferences records the CLR namespaces, XML namespaces and assemblies that a XAML file names.
func emitXAMLReferences(out *scanAccumulator, body string) {
	if strings.Contains(body, "\x00") { // UTF-16
		out.anyPackage = true
		return
	}
	body = xmlCommentRe.ReplaceAllString(body, "")
	for _, m := range xmlNamespaceRE.FindAllStringSubmatch(body, -1) {
		uri := strings.TrimSpace(html.UnescapeString(m[1] + m[2]))
		if scheme, rest, ok := strings.Cut(uri, ":"); ok && (scheme == "clr-namespace" || scheme == "using") {
			namespace, assembly, _ := strings.Cut(rest, ";")
			emitDotNetName(out, strings.TrimSpace(namespace))
			if _, name, ok := strings.Cut(assembly, "="); ok {
				out.addAssembly(name)
			}
			continue
		}
		before, _, _ := strings.Cut(uri, "?") // WinUI puts a condition behind it
		for _, name := range []string{uri, before} {
			if name != "" {
				out.xmlNamespaces[strings.TrimSuffix(name, "/")] = true
			}
		}
	}
	if !defaultNamespaceRE.MatchString(body) {
		out.xmlNamespaces["http://schemas.microsoft.com/dotnet/maui/global"] = true // MAUI implies it
	}
	emitXAMLResources(out, html.UnescapeString(body))
	for _, m := range csharpDottedRe.FindAllStringSubmatch(body, -1) {
		emitDotNetName(out, m[1])
	}
}

// emitXAMLResources records the assemblies in the addresses of XAML resources, which source can have too.
func emitXAMLResources(out *scanAccumulator, body string) {
	for _, m := range xamlResourceRE.FindAllStringSubmatch(body, -1) {
		out.addAssembly(m[1] + m[2])
	}
}

// emitXMLNamespaceDefinitions records what the XML namespaces of a project stand for.
func emitXMLNamespaceDefinitions(out *scanAccumulator, body string) {
	for _, m := range xmlnsDefinitionRE.FindAllStringSubmatch(body, -1) {
		emitDotNetName(out, m[1])
		out.addAssembly(m[2])
	}
}
