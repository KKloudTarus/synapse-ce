package pkgmentions

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"
)

// declarations are the files that only declare dependencies, or that lock them. Files with the extension .lock are left
// out by it.
var declarations = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "pnpm-lock.yaml": true, "gemfile": true, "gems.rb": true,
	"gems.locked": true, "cargo.toml": true, "setup.py": true, "environment.yml": true, "environment.yaml": true, "pnpm-workspace.yaml": true,
}

func declaresDependencies(p, base string) bool {
	if declarations[base] || strings.HasSuffix(base, ".gemspec") {
		return true
	}
	if ext := path.Ext(base); ext != ".txt" && ext != ".in" {
		return false
	}
	return strings.Contains(base, "requirement") || strings.Contains(base, "constraint") || strings.Contains("/"+p, "/requirements/")
}

// manifests give the text of a manifest without its dependencies.
var manifests = map[string]func([]byte) string{
	"package.json": withoutJSONDependencies, "composer.json": withoutJSONDependencies,
	"pyproject.toml": withoutTOMLDependencies, "pipfile": withoutTOMLDependencies, "setup.cfg": withoutTOMLDependencies,
}

var jsonDependencies = map[string]bool{
	"name": true, "dependencies": true, "devDependencies": true, "peerDependencies": true, "optionalDependencies": true,
	"peerDependenciesMeta": true, "bundledDependencies": true, "bundleDependencies": true, "overrides": true, "resolutions": true,
	"pnpm": true, "workspaces": true, "keywords": true, "description": true, "repository": true, "homepage": true, "bugs": true,
	"require": true, "require-dev": true, "suggest": true, "replace": true, "provide": true, "conflict": true, "repositories": true,
}

func withoutJSONDependencies(content []byte) string {
	var manifest map[string]json.RawMessage
	if json.Unmarshal(content, &manifest) != nil {
		return string(content)
	}
	var out strings.Builder
	for key, value := range manifest {
		if !jsonDependencies[key] {
			out.WriteString(key + " ")
			if !bytes.ContainsRune(value, '\\') {
				out.Write(value)
				out.WriteByte('\n')
				continue
			}
			// Commands can spell program names with JSON escapes.
			dec := json.NewDecoder(bytes.NewReader(value))
			dec.UseNumber()
			for {
				token, err := dec.Token()
				if err != nil {
					break
				}
				if text, ok := token.(string); ok {
					out.WriteString(text)
					out.WriteByte('\n')
				}
			}
		}
	}
	return out.String()
}

// withoutTOMLDependencies drops the tables that declare dependencies. The others hold settings and commands.
func withoutTOMLDependencies(content []byte) string {
	var out strings.Builder
	declares := false
	for line := range strings.Lines(string(content)) {
		if text := strings.TrimSpace(line); strings.HasPrefix(text, "[") && strings.Contains(text, "]") && !strings.HasPrefix(text, "[{") {
			table := strings.TrimSpace(strings.Trim(text[:strings.LastIndexByte(text, ']')+1], "[]"))
			switch table {
			case "project", "packages", "dev-packages", "dependency-groups", "tool.poetry", "tool.poetry.extras", "tool.uv", "tool.uv.sources", "build-system", "requires", "source",
				"metadata", "options", "options.extras_require": // the last three in setup.cfg
				declares = true
			default:
				last := table[strings.LastIndexByte(table, '.')+1:]
				declares = last == "dependencies" || last == "dev-dependencies" || last == "optional-dependencies"
			}
		}
		if !declares || strings.HasPrefix(line, "build-backend") {
			out.WriteString(line)
		}
	}
	return out.String()
}
