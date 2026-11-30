package ownsbom

import (
	"encoding/xml"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// settings.xml is read statically for three things: <localRepository>, <mirrors> and <activeProfiles>. The
// file comes from SYNAPSE_MAVEN_SETTINGS when set, otherwise from ~/.m2/settings.xml of the account the scan
// runs as. Both are operator-controlled; a settings.xml inside the scanned repository is never read, because
// a scanned repository must not be able to redirect where the scanner fetches from.
//
// <servers> is never decoded. Repository credentials are not sent by the fetcher at all, so a mirror that
// requires authentication yields a warning and a lower-bound tree, and no password from a settings file is
// held in memory or can reach a log.

// MavenRepository is one remote repository by its Maven id and base URL. The id is what <mirrorOf> matches.
type MavenRepository struct {
	ID  string
	URL string
}

// mavenCentralID is the id Maven gives the super-POM's Central repository; <mirrorOf>central</mirrorOf> and
// a project <repository> with this id both refer to it.
const mavenCentralID = "central"

// mavenMirror is one <mirror> entry.
type mavenMirror struct {
	ID       string `xml:"id"`
	URL      string `xml:"url"`
	MirrorOf string `xml:"mirrorOf"`
	Blocked  string `xml:"blocked"`
}

func (m mavenMirror) blocked() bool { return strings.EqualFold(strings.TrimSpace(m.Blocked), "true") }

// mavenSettings is the subset of settings.xml the static read honours.
type mavenSettings struct {
	LocalRepository string `xml:"localRepository"`
	Mirrors         struct {
		Mirror []mavenMirror `xml:"mirror"`
	} `xml:"mirrors"`
	ActiveProfiles struct {
		ActiveProfile []string `xml:"activeProfile"`
	} `xml:"activeProfiles"`
}

// mavenSettingsPath returns the settings.xml to read and whether an operator named it explicitly. An explicit
// path that cannot be read is reported; a missing default is ordinary.
func mavenSettingsPath() (string, bool) {
	if p := strings.TrimSpace(os.Getenv("SYNAPSE_MAVEN_SETTINGS")); p != "" {
		return p, true
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", false
	}
	return filepath.Join(home, ".m2", "settings.xml"), false
}

// loadMavenSettings reads a settings.xml. ok=false when the file is absent, unreadable or not XML.
func loadMavenSettings(path string) (mavenSettings, bool) {
	if path == "" {
		return mavenSettings{}, false
	}
	data, err := readBounded(path, maxPomBytes)
	if err != nil {
		return mavenSettings{}, false
	}
	var s mavenSettings
	if err := xml.Unmarshal(data, &s); err != nil {
		return mavenSettings{}, false
	}
	return s, true
}

// operatorMavenSettings loads the operator's settings and a warning when an explicitly configured file could
// not be used. The warning names the variable, never the file's contents.
func operatorMavenSettings() (mavenSettings, string) {
	path, explicit := mavenSettingsPath()
	s, ok := loadMavenSettings(path)
	if !ok && explicit {
		return mavenSettings{}, "SYNAPSE_MAVEN_SETTINGS names a settings.xml that could not be read as XML; " +
			"its mirrors and active profiles are not applied"
	}
	return s, ""
}

// usableMirrors drops entries a fetch could not use: no id, no mirrorOf, or a URL with an unresolved property.
func usableMirrors(in []mavenMirror) []mavenMirror {
	out := make([]mavenMirror, 0, len(in))
	for _, m := range in {
		m.ID = strings.TrimSpace(m.ID)
		m.URL = strings.TrimRight(strings.TrimSpace(m.URL), "/")
		m.MirrorOf = strings.TrimSpace(m.MirrorOf)
		if m.ID == "" || m.MirrorOf == "" || m.URL == "" || strings.Contains(m.URL, "${") {
			continue
		}
		out = append(out, m)
	}
	return out
}

// selectMavenMirror returns the mirror that serves a repository, following Maven's DefaultMirrorSelector: a
// mirror whose <mirrorOf> is exactly the repository id wins first, then the first mirror whose pattern
// matches, in declaration order.
func selectMavenMirror(mirrors []mavenMirror, repo MavenRepository) (mavenMirror, bool) {
	for _, m := range mirrors {
		if m.MirrorOf == repo.ID {
			return m, true
		}
	}
	for _, m := range mirrors {
		if mirrorOfMatches(m.MirrorOf, repo) {
			return m, true
		}
	}
	return mavenMirror{}, false
}

// mirrorOfMatches ports DefaultMirrorSelector.matchPattern. "*" matches every repository, "external:*" every
// repository that is not on localhost and not a file: URL, "external:http:*" an external one over plain http,
// a bare id matches that repository, and "!id" excludes it even when a wildcard earlier in the list matched.
// An exclusion ends the evaluation; a wildcard does not, so a later exclusion can still apply.
func mirrorOfMatches(pattern string, repo MavenRepository) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "*" || pattern == repo.ID {
		return true
	}
	matched := false
	for _, entry := range strings.Split(pattern, ",") {
		entry = strings.TrimSpace(entry)
		switch {
		case len(entry) > 1 && strings.HasPrefix(entry, "!"):
			if entry[1:] == repo.ID {
				return false
			}
		case entry == repo.ID:
			return true
		case entry == "external:*" && isExternalMavenRepo(repo):
			matched = true
		case entry == "external:http:*" && isExternalMavenRepo(repo) && isHTTPMavenRepo(repo):
			matched = true
		case entry == "*":
			matched = true
		}
	}
	return matched
}

func isExternalMavenRepo(repo MavenRepository) bool {
	u, err := url.Parse(strings.TrimSpace(repo.URL))
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Scheme, "file") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host != "localhost" && host != "127.0.0.1"
}

func isHTTPMavenRepo(repo MavenRepository) bool {
	u, err := url.Parse(strings.TrimSpace(repo.URL))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || strings.HasPrefix(scheme, "dav")
}
