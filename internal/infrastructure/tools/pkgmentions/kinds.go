package pkgmentions

import (
	"bytes"
	"path"
	"strings"
)

// kind says which words of a file can name a package that runs.
type kind int

const (
	config  kind = iota // all
	source              // those in strings
	python              // those in strings and in imports
	style               // those in strings, in parentheses and in rules that start with @
	record              // all when the file holds a script, and none otherwise
	skipped             // none
)

func kindOf(p string) kind {
	isRecord := isRecord(path.Base(p))
	p = strings.ToLower(p)
	base := path.Base(p)
	if isRecord && path.Ext(base) == ".md" {
		return record
	}
	if isRecord || declaresDependencies(p, base) || strings.HasPrefix(base, ".") && strings.HasSuffix(base, "ignore") {
		return skipped
	}
	ext := path.Ext(base)
	if stem := strings.TrimSuffix(base, ext); extensions[ext] == source && (strings.HasSuffix(stem, ".config") || strings.HasSuffix(stem, "rc")) {
		return config // plugins: { autoprefixer: {} }
	}
	return extensions[ext] // config for an unknown one
}

// isRecord reports whether a file tells about changes or licenses. It can name every package that was ever used.
func isRecord(base string) bool {
	stem := strings.TrimSuffix(base, path.Ext(base))
	switch strings.ToLower(path.Ext(base)) {
	case ".md", ".txt", ".rst", ".adoc":
	case "":
		if stem != strings.ToUpper(stem) {
			return false // a program can be called news
		}
	default:
		return false
	}
	switch strings.ToLower(stem) {
	case "changelog", "changes", "history", "news", "license", "licence", "copying", "notice", "authors", "third_party_notices", "third-party-notices":
		return true
	}
	return false
}

var extensions = extensionKinds(map[kind]string{
	source: ".js .mjs .cjs .jsx .ts .mts .cts .tsx .rs .go .java .kt .scala .cs .vb .fs .c .h .cc .cpp .hpp .swift .ex .exs " +
		".lua .pl .pm .r .dart",
	python: ".py .pyi .pyw",
	style:  ".css .scss .sass .less .styl .stylus .pcss .postcss .vue .svelte .astro",
	skipped: ".png .jpg .jpeg .gif .webp .avif .ico .bmp .tif .tiff .psd .woff .woff2 .ttf .otf .eot .mp3 .mp4 .webm .wav " +
		".ogg .mov .avi .pdf .zip .gz .tgz .bz2 .xz .zst .7z .tar .jar .war .whl .gem .crate .so .dylib .dll .exe .o .a " +
		".pyc .class .wasm .map .lock .lockb .sum .csv .tsv .po .pot .mo .log",
})

// hasScript reports whether a site generator can find an import in a Markdown file. An import in a code sample is none.
func hasScript(content []byte) bool {
	fence := ""
	for line := range bytes.Lines(content) {
		text := strings.TrimSpace(string(line))
		switch {
		case fence != "":
			if strings.HasPrefix(text, fence) {
				fence = ""
			}
		case strings.HasPrefix(text, "```"), strings.HasPrefix(text, "~~~"):
			fence = text[:3]
		case strings.Contains(strings.ToLower(text), "<script"), strings.HasPrefix(text, "import "), strings.HasPrefix(text, "export "):
			return true
		}
	}
	return fence != ""
}

// isText reports whether the name of a file promises text that can load a package.
func isText(p string) bool {
	switch kindOf(p) {
	case source, python, style:
		return true
	case config:
		switch strings.ToLower(path.Ext(p)) {
		case ".md", ".html", ".htm", ".svg", ".xml", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".service", ".txt", ".sh":
			return true
		}
	}
	return false
}

func extensionKinds(lists map[kind]string) map[string]kind {
	out := map[string]kind{}
	for kind, list := range lists {
		for ext := range strings.FieldsSeq(list) {
			out[ext] = kind
		}
	}
	return out
}
