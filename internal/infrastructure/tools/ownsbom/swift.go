package ownsbom

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Swift reads release and revision pins from Swift Package Manager's Package.resolved.
type Swift struct{}

// Ecosystem identifies this parser's package ecosystem.
func (Swift) Ecosystem() string { return "swift" }

// Markers are the lockfile basenames Swift claims.
func (Swift) Markers() []string { return []string{"Package.resolved"} }

// swiftResolved spans the v1 (object.pins) and v2/v3 (top-level pins) Package.resolved layouts.
type swiftResolved struct {
	Pins   []swiftPin `json:"pins"`
	Object struct {
		Pins []swiftPin `json:"pins"`
	} `json:"object"`
}

type swiftPin struct {
	Identity      string `json:"identity"` // v2/v3 name (lowercased repo identity)
	Package       string `json:"package"`  // v1 name
	Location      string `json:"location"`
	RepositoryURL string `json:"repositoryURL"`
	State         struct {
		Version  string `json:"version"`
		Revision string `json:"revision"`
		Branch   string `json:"branch"`
	} `json:"state"`
}

// Parse uses the literal commit for a revision-only pin. A branch alone is not a pinned dependency.
func (Swift) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var doc swiftResolved
	if err := json.Unmarshal(in.Content, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse Package.resolved: %w", err)
	}
	pins := doc.Pins
	if len(pins) == 0 {
		pins = doc.Object.Pins // v1 layout
	}
	scope := in.PathScope()
	set := newComponentSet()
	for _, p := range pins {
		name := cmp.Or(strings.TrimSpace(p.Identity), strings.TrimSpace(p.Package))
		revision := lockedRevision(p.State.Revision)
		version := cmp.Or(strings.TrimSpace(p.State.Version), revision)
		if name == "" || version == "" {
			continue
		}
		coordinate := url.PathEscape(name)
		q := url.Values{}
		if u := lockOrigin(cmp.Or(p.Location, p.RepositoryURL), true); u != nil {
			coordinate = u.Host + strings.TrimSuffix(strings.ToLower(u.EscapedPath()), ".git")
			q.Set("vcs_url", u.String())
		}
		if revision != "" {
			q.Set("revision", revision)
			if validGitPath(p.State.Branch) {
				q.Set("branch", p.State.Branch)
			}
		}
		purl := "pkg:swift/" + coordinate + "@" + url.PathEscape(version)
		if len(q) > 0 {
			purl += "?" + q.Encode()
		}
		set.add(sbom.Component{
			Name:     name,
			Version:  version,
			PURL:     purl,
			Location: in.Path,
			Scope:    scope,
		})
	}
	comps := set.components()
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })
	return comps, nil, nil
}

var gitObjectID = regexp.MustCompile(`^[a-fA-F0-9]{4,64}$`)

func lockedRevision(raw string) string {
	if rev := strings.TrimSpace(raw); gitObjectID.MatchString(rev) {
		return rev
	}
	return ""
}

func validGitPath(s string) bool {
	return s != "." && fs.ValidPath(s) && !strings.ContainsAny(s, "\\:@?#%&=;\r\n\t") && !strings.HasPrefix(s, "~")
}

// lockOrigin retains the remote coordinates only. Userinfo, query strings, fragments and local
// checkouts from SwiftPM and Pub lockfiles must never become part of package identity.
func lockOrigin(raw string, git bool) *url.URL {
	raw = strings.TrimSpace(raw)
	if git {
		raw = strings.TrimPrefix(raw, "git+")
		if !strings.Contains(raw, "://") {
			// Git also accepts the scp spelling user@host:owner/repository.
			user, remote, ok := strings.Cut(raw, "@")
			host, path, colon := strings.Cut(remote, ":")
			if !ok || !colon || strings.ContainsAny(user+host, "/\\@?#:") {
				return nil
			}
			raw = "ssh://" + host + "/" + path
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	if u.Scheme != "https" && u.Scheme != "http" && !(git && (u.Scheme == "ssh" || u.Scheme == "git")) {
		return nil
	}
	path := strings.TrimRight(u.Path, "/")
	if (git || path != "") && !validGitPath(strings.TrimPrefix(path, "/")) {
		return nil
	}
	if git && u.Scheme != "git" {
		u.Scheme = "git+" + u.Scheme
	}
	return &url.URL{Scheme: u.Scheme, Host: strings.ToLower(u.Host), Path: path}
}
