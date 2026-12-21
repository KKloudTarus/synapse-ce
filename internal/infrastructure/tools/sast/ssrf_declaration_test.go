package sast

import (
	"os"
	"path/filepath"
	"testing"
)

// A function declared with a sink's name declares it and fetches nothing, but its parameter list
// matched the sink shape, so every `func fetch(url string)` was a high-severity SSRF finding.
// Each case is one file run through the real analyzer; want is the number of findings for rule.
func TestSSRFRulesSkipSinkDeclarations(t *testing.T) {
	const fetchRule, genericRule = "ssrf-fetch-user-url", "generic-ssrf-request-url"
	cases := []struct {
		name, file, src, rule string
		want                  int
	}{
		// Declarations: no finding.
		{"go function", "server/fetcher.go", "package fetcher\n\nfunc fetch(url string) error {\n\treturn nil\n}\n", fetchRule, 0},
		{"go method", "server/client.go", "package fetcher\n\ntype Client struct{}\n\nfunc (c *Client) fetch(url string) error {\n\treturn nil\n}\n", fetchRule, 0},
		{"python function", "server/fetcher.py", "def fetch(url):\n    return None\n", fetchRule, 0},
		{"python async function", "server/fetcher.py", "async def fetch(url: str) -> bytes:\n    return b''\n", fetchRule, 0},
		{"javascript function", "server/fetcher.js", "function fetch(url) {\n  return null;\n}\nmodule.exports = { fetch };\n", fetchRule, 0},
		{"javascript exported async function", "server/fetcher.js", "export async function fetch(url) {\n  return null;\n}\n", fetchRule, 0},
		{"javascript generator", "server/fetcher.js", "function* fetch(url) {\n  yield url;\n}\n", fetchRule, 0},
		{"typescript class method", "server/client.ts", "export class Client {\n  async fetch(url: string): Promise<void> {\n    return;\n  }\n}\n", fetchRule, 0},
		{"kotlin function", "server/Fetcher.kt", "fun fetch(url: String) {\n}\n", fetchRule, 0},
		{"kotlin suspend override", "server/Fetcher.kt", "override suspend fun fetch(url: String): String {\n  return url\n}\n", fetchRule, 0},
		{"swift function", "server/Fetcher.swift", "func fetch(url: String) {\n}\n", fetchRule, 0},
		{"rust function", "server/fetcher.rs", "fn fetch(url: &str) -> String {\n    String::new()\n}\n", fetchRule, 0},
		{"php namespaced wrapper", "server/net.php", "<?php\nnamespace App;\nfunction file_get_contents($url) {\n  return '';\n}\n", genericRule, 0},
		{"ruby singleton method", "server/net.rb", "def URI.open(url)\n  nil\nend\n", genericRule, 0},

		// Calls: still reported.
		{"javascript call with variable", "server/proxy.js", "module.exports = async function handler(req, res) {\n  await fetch(target);\n  res.end();\n};\n", fetchRule, 1},
		{"javascript call with url", "server/proxy.js", "module.exports = async function handler(req, res) {\n  await fetch(url);\n  res.end();\n};\n", fetchRule, 1},
		{"javascript call with request field", "server/proxy.js", "module.exports = async function handler(req, res) {\n  await fetch(req.query.u);\n  res.end();\n};\n", fetchRule, 1},
		{"axios call", "server/proxy.js", "const axios = require('axios');\nmodule.exports = async function handler(req, res) {\n  await axios.get(target);\n  res.end();\n};\n", fetchRule, 1},
		{"one-line declaration that calls fetch", "server/proxy.js", "function load(u) { return fetch(u); }\nmodule.exports = { load };\n", fetchRule, 1},
		{"declared fetch whose body calls global fetch", "server/proxy.js", "function fetch(u) { return fetch(u); }\nmodule.exports = { fetch };\n", fetchRule, 1},
		{"php call with url variable", "server/net.php", "<?php\n$body = file_get_contents($url);\n", genericRule, 1},
		{"ruby call with params", "server/net.rb", "body = URI.open(params[:u]).read\n", genericRule, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, filepath.FromSlash(tc.file))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.src), 0o644); err != nil {
				t.Fatal(err)
			}
			got := findingsByRule(t, root)[tc.rule]
			if len(got) != tc.want {
				t.Fatalf("%s findings = %d, want %d: %+v", tc.rule, len(got), tc.want, got)
			}
		})
	}
}

// The skip functions are the unit under the analyzer test above; these pin the line-level contract
// so a rewrite of either regex keeps declarations out and calls in.
func TestSkipSSRFDeclarationLines(t *testing.T) {
	cases := []struct {
		skip func(string) bool
		line string
		want bool
	}{
		{skipFetchDeclaration, "func fetch(url string) error {", true},
		{skipFetchDeclaration, "func (c *Client) fetch(url string) error {", true},
		{skipFetchDeclaration, "def fetch(url):", true},
		{skipFetchDeclaration, "function fetch(url) {", true},
		{skipFetchDeclaration, "  static async fetch(url) {", true},
		{skipFetchDeclaration, "fun fetch(url: String) {", true},
		{skipFetchDeclaration, "// fetch(url)", true},
		{skipFetchDeclaration, "  await fetch(url);", false},
		{skipFetchDeclaration, "const r = await fetch(target)", false},
		{skipFetchDeclaration, "function load(u) { return fetch(u); }", false},
		{skipFetchDeclaration, "function fetch(u) { return fetch(u); }", false},
		{skipFetchDeclaration, "const fetcher = fetch(url)", false},
		{skipFetchDeclaration, "export default fetch(target);", false},
		{skipSSRFSinkDeclaration, "function file_get_contents($url) {", true},
		{skipSSRFSinkDeclaration, "def URI.open(url)", true},
		{skipSSRFSinkDeclaration, "$b = file_get_contents($_GET['u']);", false},
		{skipSSRFSinkDeclaration, "body = URI.open(params[:u]).read", false},
	}
	for _, tc := range cases {
		if got := tc.skip(tc.line); got != tc.want {
			t.Errorf("skip(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}
