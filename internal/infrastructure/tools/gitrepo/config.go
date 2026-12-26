package gitrepo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
)

type setting struct{ key, value string }

// inertSettings change how git compares the work tree with the index. None of them can name a program, a file to
// write or a host.
var inertSettings = []string{
	"core.autocrlf", "core.eol", "core.filemode", "core.symlinks", "core.ignorecase", "core.precomposeunicode",
	"core.trustctime", "core.checkstat", "core.quotepath", "core.longpaths",
	"core.sparsecheckout", "core.sparsecheckoutcone", "index.sparse",
}

// inert reports whether a setting may reach git. Upstream names let a person write a base revision such as @{upstream}.
func inert(key string, upstream bool) bool {
	if slices.Contains(inertSettings, key) {
		return true
	}
	section, _, _ := strings.Cut(key, ".")
	name := key[strings.LastIndexByte(key, '.')+1:]
	return upstream && (section == "branch" && (name == "remote" || name == "merge") || section == "remote" && name == "fetch")
}

// last returns the value git would use for a key.
func last(settings []setting, key string) string {
	for _, s := range slices.Backward(settings) {
		if s.key == key {
			return s.value
		}
	}
	return ""
}

// operatorConfig reads the system and global configuration. dir is a git folder without settings of its own.
func operatorConfig(ctx context.Context, dir string) ([]setting, error) {
	cmd := exec.CommandContext(ctx, "git", "config", "--null", "--list", "--includes")
	cmd.Dir = dir
	// The home folder can be the scanned folder itself, and trace settings there would make git write to a file.
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "GIT_") && !strings.HasPrefix(entry, "GIT_CONFIG")
	}), "GIT_DIR="+dir, "GIT_TRACE2=0", "GIT_TRACE2_EVENT=0", "GIT_TRACE2_PERF=0")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("read git configuration: %w", err)
	}
	var settings []setting
	for entry := range strings.SplitSeq(string(out), "\x00") {
		key, value, ok := strings.Cut(entry, "\n")
		if !ok {
			value = "true" // a key without a value
		}
		if strings.HasPrefix(key, "core.") {
			settings = append(settings, setting{key, value})
		}
	}
	return settings, nil
}

// readConfig reads a git configuration file without following includes.
// Reading it here keeps git itself, and so every feature of its configuration, away from the file.
func readConfig(path string) ([]setting, error) {
	data, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	settings, ok := parseConfig(strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n"))
	if !ok {
		return nil, fmt.Errorf("read git folder: bad line in %s", path)
	}
	return settings, nil
}

func parseConfig(text string) (settings []setting, ok bool) {
	section := ""
	for text != "" {
		text = strings.TrimLeft(text, " \t\n")
		switch {
		case text == "":
		case text[0] == '#' || text[0] == ';':
			_, text, _ = strings.Cut(text, "\n")
		case text[0] == '[':
			if section, text, ok = parseSection(text[1:]); !ok {
				return nil, false
			}
		default:
			end := strings.IndexFunc(text, func(r rune) bool {
				return r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			})
			if end < 0 {
				end = len(text)
			}
			if end == 0 || section == "" {
				return nil, false
			}
			key := section + "." + strings.ToLower(text[:end])
			value := "true"
			text = strings.TrimLeft(text[end:], " \t")
			if strings.HasPrefix(text, "=") {
				if value, text, ok = parseValue(text[1:]); !ok {
					return nil, false
				}
			}
			settings = append(settings, setting{key, value})
		}
	}
	return settings, true
}

// parseSection reads `name]`, `name.sub]` or `name "sub"]`. Only the quoted form keeps the case of the subsection.
func parseSection(text string) (section, rest string, ok bool) {
	name, quoted, hasQuote := strings.Cut(text, `"`)
	if end := strings.IndexByte(text, ']'); end >= 0 && (!hasQuote || end < len(name)) {
		return strings.ToLower(strings.TrimSpace(text[:end])), text[end+1:], true
	}
	var sub strings.Builder
	for i := 0; i < len(quoted); i++ {
		switch quoted[i] {
		case '\n':
			return "", "", false
		case '\\':
			if i++; i == len(quoted) {
				return "", "", false
			}
			sub.WriteByte(quoted[i])
		case '"':
			rest, ok := strings.CutPrefix(strings.TrimLeft(quoted[i+1:], " \t"), "]")
			return strings.ToLower(strings.TrimSpace(name)) + "." + sub.String(), rest, ok
		default:
			sub.WriteByte(quoted[i])
		}
	}
	return "", "", false
}

// parseValue reads a value with its quotes, escapes, continued lines and trailing comment.
func parseValue(text string) (value, rest string, ok bool) {
	var b strings.Builder
	keep := 0 // the length without unquoted trailing space
	quoted := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\n':
			return b.String()[:keep], text[i+1:], !quoted
		case !quoted && (c == ' ' || c == '\t'):
			if b.Len() > 0 {
				b.WriteByte(c)
			}
			continue
		case !quoted && (c == '#' || c == ';'):
			_, rest, _ = strings.Cut(text[i:], "\n")
			return b.String()[:keep], rest, true
		case c == '"':
			quoted = !quoted
		case c == '\\':
			if i++; i == len(text) {
				return "", "", false
			}
			switch text[i] {
			case '\n':
				continue
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case '\\', '"':
				b.WriteByte(text[i])
			default:
				return "", "", false
			}
		default:
			b.WriteByte(c)
		}
		keep = b.Len()
	}
	return b.String()[:keep], "", !quoted
}
