// Package acquire prepares an isolated workspace for an SCA target.
// The artifact is fetched/validated and only ever read, never executed.
//
// Scope + authorization-window enforcement happens in the SCA use case BEFORE
// Acquire is called; this package assumes the target was authorized.
package acquire

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scmconnector"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitrepo"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// MaxWorkspaceBytes caps the total size of a prepared workspace.
// Configurable per-engagement later; a const backstop for now.
const MaxWorkspaceBytes = 2 << 30 // 2 GiB

// credsRE matches `scheme://userinfo@` so credentials can be redacted from logs.
var credsRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@\s]+@`)

// Acquirer prepares isolated workspaces for SCA targets.
type Acquirer struct {
	sandbox            ports.ToolRunner            // when set, git clone uses the hardened runner; image pull is fail-closed unless egressScoped
	egressScoped       bool                        // when true, request scoped egress; false requests legacy host-net and is rejected by the hardened runner
	maxWorkspaceBytes  int64                       // prepared-workspace size cap; <=0 ⇒ the MaxWorkspaceBytes default
	materializeRootFS  bool                        // when true, an image pull also assembles the layers into a walkable rootfs
	comparisonDepth    int                         // bounded history depth for Code comparison resolution
	gitCreds           ports.GitCredentialResolver // when set, a git clone whose host has a tenant connector authenticates (private repos)
	allowInternalHosts bool                        // test-only: permit a loopback/link-local git host (a loopback httptest server). Never set in production.
	floor              *TargetFloor                // operator floor on local paths and private origins; nil for the CLI, which scans its own checkout
}

// WithTargetFloor installs the origin half of the operator's floor: a git or registry origin in
// private address space the floor does not allow is refused before anything is dialled, and again at
// connect time for a registry pull. The path half is GuardPaths, which must sit in front of the
// whole chain because the source-upload acquirer feeds this one server-built archive paths.
func (a *Acquirer) WithTargetFloor(f TargetFloor) *Acquirer {
	a.floor = &f
	return a
}

// rejectInternalHost refuses a git clone target that resolves to a loopback/link-local/metadata
// address (SSRF guard), matching image acquisition. The test-only allowInternalHosts escape permits a
// loopback httptest server; it is never set by any composition root.
func (a *Acquirer) rejectInternalHost(host string) error {
	if a.allowInternalHosts {
		return nil
	}
	if err := rejectInternalAcquisitionHost(host); err != nil {
		return err
	}
	if a.floor == nil || a.floor.allowPrivateOrigins {
		return nil
	}
	ips, ok := resolveAcquisitionHost(host)
	if !ok {
		// Under a floor an origin that cannot be judged is refused: a resolver that answers nothing
		// now and a private address at clone time is the rebinding the floor exists to stop.
		return fmt.Errorf("%w: acquisition host %q does not resolve", shared.ErrValidation, host)
	}
	for _, ip := range ips {
		if why := a.floor.refusedOrigin(ip); why != "" {
			return fmt.Errorf("%w: acquisition host %q resolves to %s", shared.ErrValidation, host, why)
		}
	}
	return nil
}

// refuseIP is the dial-time form of the origin check, for a transport that resolves again at
// connect time. It returns why ip is refused, or "".
func (a *Acquirer) refuseIP(ip net.IP) string {
	if a.allowInternalHosts {
		return ""
	}
	if a.floor == nil {
		if isInternalAcquisitionIP(ip) {
			return "a loopback/link-local address"
		}
		return ""
	}
	return a.floor.refusedOrigin(ip)
}

// New returns a new Acquirer.
func New() *Acquirer {
	return &Acquirer{maxWorkspaceBytes: MaxWorkspaceBytes, comparisonDepth: 256}
}

// WithComparisonDepth bounds Git history fetched for immutable Code comparisons.
// A non-positive value retains the conservative default.
func (a *Acquirer) WithComparisonDepth(depth int) *Acquirer {
	if depth > 0 {
		a.comparisonDepth = depth
	}
	return a
}

// WithMaxWorkspaceBytes overrides the prepared-workspace size cap (wired from
// SYNAPSE_MAX_WORKSPACE_BYTES at the composition root). A value <= 0 is ignored, so the
// MaxWorkspaceBytes default (2 GiB) stands. Lower it to fail fast in CI; raise it for a
// legitimately large monorepo. The same cap also bounds archive extraction (bomb guard).
func (a *Acquirer) WithMaxWorkspaceBytes(n int64) *Acquirer {
	if n > 0 {
		a.maxWorkspaceBytes = n
	}
	return a
}

// WithImageRootFS makes an image pull ALSO materialize the assembled root filesystem from the OCI layout
// (layers applied with whiteouts) into the workspace, exposed on Workspace.RootFS, so owned parsers can read
// on-disk OS-package DBs and /etc/os-release. Off by default (extra disk + time); wired from
// SYNAPSE_IMAGE_ROOTFS_ENABLED at the composition root.
func (a *Acquirer) WithImageRootFS(enabled bool) *Acquirer {
	a.materializeRootFS = enabled
	return a
}

// WithSandbox makes git clone ALWAYS run inside the sandbox (F4) – caps dropped,
// seccomp-filtered, curated read-only FS, cgroup-limited, workspace the only writable
// path – so a hostile repo/server/hook cannot touch the host or read its secrets.
// egressScoped selects the network posture: true confines the fetch to a netns whose
// egress is DNS-pinned to the repo/registry host (needs CAP_NET_ADMIN); false shares the
// host network un-scoped (still fully sandboxed otherwise) for an unprivileged deployment
// that cannot build a netns. A nil runner is the only path that execs git directly.
//
// Image pull no longer execs an external binary: it runs in-process (go-containerregistry)
// with an egress-pinned HTTP transport, so egress confinement moved from the sandbox netns
// into the transport (host allow-list + loopback/link-local/metadata rejection). The
// sandbox posture for a pull is UNCHANGED: a sandboxed acquirer without egress scoping
// still fail-closes a remote pull (the production wiring), and the sandbox runner is not
// consulted for the pull itself.
func (a *Acquirer) WithSandbox(r ports.ToolRunner, egressScoped bool) *Acquirer {
	a.sandbox, a.egressScoped = r, egressScoped
	return a
}

// WithGitCredentialResolver lets a git clone authenticate to a PRIVATE repository. When set,
// acquireGit resolves the clone URL's host to a tenant source-control connector (server-side,
// from ctx) and, when one exists, injects the personal access token via GIT_ASKPASS, never
// into argv, the URL, or the workspace's .git/config. A nil resolver, or a host with no
// connector, clones unauthenticated exactly as before (public repos).
func (a *Acquirer) WithGitCredentialResolver(r ports.GitCredentialResolver) *Acquirer {
	a.gitCreds = r
	return a
}

// sandboxNet returns the network fields for an acquisition ToolSpec: an egress-scoped
// policy when available, else a host-network (un-scoped but sandboxed) request.
func (a *Acquirer) sandboxNet(allowHosts []string) (*ports.EgressPolicy, bool) {
	if a.egressScoped {
		return &ports.EgressPolicy{AllowDomains: allowHosts}, false
	}
	return nil, true // compatibility request; the hardened runner rejects host networking before execution
}

var _ ports.Acquirer = (*Acquirer)(nil)

// Acquire dispatches on the target kind. local is scanned in place; git is
// shallow-cloned into a temp workspace that is cleaned up after the scan.
func (a *Acquirer) Acquire(ctx context.Context, req ports.AcquireRequest) (*ports.Workspace, error) {
	if req.ProjectSource != nil {
		return acquireProjectSource(ctx, req, a.maxWorkspaceBytes)
	}
	switch req.Kind {
	case "", ports.TargetLocal:
		return acquireLocal(req.Value, a.maxWorkspaceBytes)
	case ports.TargetGit:
		return a.acquireGit(ctx, req.Value, req.Ref, req.FetchRef, req.Commit, req.BaseRef, req.BaseCommit, req.RequireCodeQualityHistory, req.DisableGitCredentials)
	case ports.TargetArchive:
		return acquireArchive(req.Value, a.maxWorkspaceBytes)
	case ports.TargetImage:
		return a.acquireImage(ctx, req.Value, req.Platform, req.ImagePin)
	default:
		return nil, fmt.Errorf("%w: unknown target kind %q", shared.ErrValidation, req.Kind)
	}
}

func acquireLocal(value string, maxBytes int64) (*ports.Workspace, error) {
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("%w: target value is required", shared.ErrValidation)
	}
	fi, err := os.Lstat(value) // do not follow a symlinked root
	if err != nil {
		return nil, fmt.Errorf("stat target: %w", err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: target path is a symlink", shared.ErrValidation)
	}
	// A single-file target (e.g. a .rpm / .deb / .msi / .jar package artifact) is staged into a fresh
	// workspace directory so the catalogers — which walk a directory — can process it. This lets Syft's
	// rpm-archive / deb-archive / java-archive catalogers (and the owned MSI cataloger) identify a loose
	// package for a supply-chain / pre-install scan, not only packages already installed in an image.
	if fi.Mode().IsRegular() {
		return acquireFileArtifact(value, fi.Size(), maxBytes)
	}
	lockfiles, localModules, unresolved, err := inspectWorkspace(value, maxBytes)
	if err != nil {
		return nil, err
	}
	// Scanned in place (no container isolation until P3); per-file symlink/special
	// guards live in the detector, which re-walks this dir.
	return &ports.Workspace{Dir: value, Lockfiles: lockfiles, LocalModules: localModules, UnresolvedEcosystems: unresolved}, nil
}

// acquireFileArtifact stages a single regular file into a temp workspace dir (bounded copy), so a loose
// package artifact can be cataloged. The workspace carries a Cleanup that removes the temp dir.
func acquireFileArtifact(value string, size, maxBytes int64) (*ports.Workspace, error) {
	if maxBytes <= 0 {
		maxBytes = MaxWorkspaceBytes
	}
	if size > maxBytes {
		return nil, fmt.Errorf("%w: file %q (%d bytes) exceeds the workspace cap (%d bytes)", shared.ErrValidation, filepath.Base(value), size, maxBytes)
	}
	dir, err := os.MkdirTemp("", "synapse-ws-*")
	if err != nil {
		return nil, fmt.Errorf("stage file artifact: %w", err)
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	// Keep the original basename so extension-based catalogers (rpm/deb/msi/jar) recognize the artifact.
	dst := filepath.Join(dir, filepath.Base(value))
	if err := copyFileBounded(value, dst, maxBytes); err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("stage file artifact: %w", err)
	}
	// Some package artifacts bundle files the SBOM generator can only catalog once they are on disk. Best-
	// effort: a corrupt/oversized archive just leaves the raw file staged (no worse than before). The
	// extraction budget is what remains under the workspace cap after the raw copy, so the raw file plus
	// the extracted tree never exceed it.
	unpackDir := filepath.Join(dir, filepath.Base(value)+"-unpacked")
	budget := maxBytes - size
	if budget < 0 {
		budget = 0
	}
	switch strings.ToLower(filepath.Ext(value)) {
	case ".whl", ".egg":
		// Extract ONLY the package metadata (<name>.dist-info / *.egg-info / EGG-INFO) — enough for the
		// generator to identify the package + version, WITHOUT unpacking its source modules. This keeps a
		// wheel/egg a package artifact (SCA identity + advisory match, like .rpm/.deb/.msi) rather than
		// turning it into a source tree that also draws SAST/quality findings on third-party library code.
		_ = unpackZipBounded(dst, unpackDir, budget, isPyDistMetadata)
	case ".rpm":
		// Extract the cpio payload so the generator catalogs the binaries the package SHIPS (e.g. a bundled
		// Go binary + its embedded module list), surfacing bundled-dependency CVEs the rpm header alone hides.
		_ = extractRPMPayload(dst, unpackDir, budget)
	case ".deb":
		_ = extractDebPayload(dst, unpackDir, budget) // ditto for a .deb's data.tar
	}
	lockfiles, localModules, unresolved, err := inspectWorkspace(dir, maxBytes)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	return &ports.Workspace{Dir: dir, Lockfiles: lockfiles, LocalModules: localModules, UnresolvedEcosystems: unresolved, Cleanup: cleanup}, nil
}

// copyFileBounded copies src to dst, failing if src exceeds maxBytes (defense against a size that changed
// between stat and copy). dst is created 0600 under the caller's fresh temp dir.
func copyFileBounded(src, dst string, maxBytes int64) error {
	in, err := os.Open(src) // #nosec G304 -- caller-supplied scan target, opened read-only
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, maxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("%w: file exceeds the workspace cap (%d bytes)", shared.ErrValidation, maxBytes)
	}
	return nil
}

// unpackZipBounded extracts a ZIP (a Python wheel/egg) into destDir with hard bounds: every entry is
// confined to destDir (zip-slip / path-traversal rejected), the cumulative uncompressed size is capped and
// the entry count is capped (decompression bomb), and symlink/device entries are skipped (never created or
// followed). It only ever writes regular files under a caller-owned fresh temp dir. Any malformed entry
// aborts extraction with an error; callers treat it as best-effort.
func unpackZipBounded(zipPath, destDir string, maxTotalBytes int64, keep func(name string) bool) error {
	const maxEntries = 20000
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if len(zr.File) > maxEntries {
		return errors.New("zip: too many entries")
	}
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return err
	}
	clean := filepath.Clean(destDir)
	var written int64
	for _, f := range zr.File {
		if keep != nil && !keep(f.Name) {
			continue // caller only wants a subset (e.g. a wheel's metadata, not its source); a kept
			// file's parent dirs are created on write, so filtered-out directory entries need no MkdirAll
		}
		target := filepath.Join(clean, f.Name) // #nosec G305 -- Join cleans the path; the very next line rejects any target that escapes the (cleaned) destination root
		if target != clean && !strings.HasPrefix(target, clean+string(os.PathSeparator)) {
			return fmt.Errorf("zip: entry %q escapes destination", f.Name)
		}
		info := f.FileInfo()
		if info.IsDir() {
			if err := os.MkdirAll(target, 0o750); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() { // skip symlinks/devices encoded in the archive
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		n, err := extractZipEntry(f, target, maxTotalBytes-written)
		if err != nil {
			return err
		}
		if written += n; written > maxTotalBytes {
			return errors.New("zip: uncompressed size exceeds cap")
		}
	}
	return nil
}

// isPyDistMetadata reports whether a zip entry path is Python package metadata — a wheel's
// "<name>-<ver>.dist-info/…" or an egg's "*.egg-info/…" / "EGG-INFO/…" — which the SBOM generator reads to
// identify the package. Source modules (.py, etc.) are excluded so a wheel stays a package artifact.
func isPyDistMetadata(name string) bool {
	for _, seg := range strings.Split(name, "/") {
		if seg == "EGG-INFO" || strings.HasSuffix(seg, ".dist-info") || strings.HasSuffix(seg, ".egg-info") {
			return true
		}
	}
	return false
}

// extractZipEntry writes one zip entry to target, copying at most remaining+1 bytes so the caller's
// cumulative cap is enforced (defends against a compression bomb). Returns the bytes written.
func extractZipEntry(f *zip.File, target string, remaining int64) (int64, error) {
	if remaining <= 0 {
		return 0, errors.New("zip: uncompressed size exceeds cap")
	}
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer func() { _ = rc.Close() }()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(rc, remaining+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if n > remaining {
		return n, errors.New("zip: uncompressed size exceeds cap")
	}
	return n, nil
}

// gitAuth resolves a source-control connector for the clone URL's host and, when one exists,
// returns the clone URL rewritten with the connector username (NO secret) plus the GIT_ASKPASS
// environment that supplies the token from a 0600 file. The token never enters argv, the URL, the
// cloned workspace's .git/config, or the audited sandbox spec env: only the file PATH is passed,
// and the file is bound read-only into the sandbox via roPaths. Returns the original url, no auth,
// and a no-op cleanup when no resolver is wired or the host has no connector (public clone).
func (a *Acquirer) gitAuth(ctx context.Context, rawURL string) (cloneURL string, authEnv, roPaths []string, cleanup func(), err error) {
	noop := func() {}
	if a.gitCreds == nil {
		return rawURL, nil, nil, noop, nil
	}
	u0, perr0 := neturl.Parse(rawURL)
	if perr0 != nil || !strings.EqualFold(u0.Scheme, "https") {
		// Only ever attach a credential to an https clone (defense in depth: validateGitURL already
		// enforces https before we get here). Never authenticate a non-https target.
		return rawURL, nil, nil, noop, nil
	}
	// Resolve by the port-aware host key (scheme+host+non-default port), so a connector for one host:port
	// never authenticates a clone of a different port on the same host.
	normHost, nerr := scmconnector.NormalizeHost(rawURL)
	if nerr != nil {
		return rawURL, nil, nil, noop, nil // an unusual host we cannot key a connector by; clone unauthenticated
	}
	cred, ok, rerr := a.gitCreds.ResolveGitCredential(ctx, normHost)
	if rerr != nil {
		return "", nil, nil, noop, fmt.Errorf("resolve git credential: %w", rerr)
	}
	if !ok || len(cred.Token) == 0 {
		return rawURL, nil, nil, noop, nil
	}
	// A 0600 token file plus a constant askpass helper, in a temp dir OUTSIDE the (must-be-empty)
	// clone dir. The dir is bound read-only into the sandbox (the base sandbox masks /tmp with a
	// fresh tmpfs, so an explicit ReadOnlyPaths bind is required for the helper to be visible).
	credDir, derr := os.MkdirTemp("", "synapse-gitcred-*")
	if derr != nil {
		return "", nil, nil, noop, fmt.Errorf("create credential dir: %w", derr)
	}
	cleanup = func() { _ = os.RemoveAll(credDir) }
	tokenFile := filepath.Join(credDir, "token")
	if werr := os.WriteFile(tokenFile, cred.Token, 0o600); werr != nil {
		cleanup()
		return "", nil, nil, noop, fmt.Errorf("write credential: %w", werr)
	}
	usernameFile := filepath.Join(credDir, "username")
	if werr := os.WriteFile(usernameFile, []byte(cred.Username), 0o600); werr != nil {
		cleanup()
		return "", nil, nil, noop, fmt.Errorf("write credential username: %w", werr)
	}
	askpass := filepath.Join(credDir, "askpass")
	// git invokes the helper for the password; it prints the token file's contents. A fixed PATH stops a
	// repo-provided `cat` on an inherited PATH (cwd is the cloned repo during the comparison fetch) from
	// running in place of the system one. /bin/sh is on the host and, in the sandbox, under the ro-bound /bin.
	// Git may ask for the username again after an HTTP authentication challenge.
	// Return the corresponding field, and never return a token for an unknown prompt.
	script := "#!/bin/sh\nPATH=/usr/bin:/bin\ncase \"$1\" in\nUsername*) exec cat \"$SYNAPSE_GIT_USERNAME_FILE\" ;;\nPassword*) exec cat \"$SYNAPSE_GIT_TOKEN_FILE\" ;;\n*) exit 1 ;;\nesac\n"
	if runtime.GOOS == "windows" {
		askpass += ".cmd"
		script = "@echo off\r\ntype \"%SYNAPSE_GIT_TOKEN_FILE%\"\r\n"
	}
	if werr := os.WriteFile(askpass, []byte(script), 0o700); werr != nil {
		cleanup()
		return "", nil, nil, noop, fmt.Errorf("write askpass: %w", werr)
	}
	u, perr := neturl.Parse(rawURL)
	if perr != nil {
		cleanup()
		return "", nil, nil, noop, fmt.Errorf("%w: invalid git url", shared.ErrValidation)
	}
	u.User = neturl.User(cred.Username) // username only; the token is supplied via askpass
	authEnv = []string{"GIT_ASKPASS=" + askpass, "SYNAPSE_GIT_TOKEN_FILE=" + tokenFile, "SYNAPSE_GIT_USERNAME_FILE=" + usernameFile}
	return u.String(), authEnv, []string{credDir}, cleanup, nil
}

func (a *Acquirer) acquireGit(ctx context.Context, url, ref, fetchRef, commit, baseRef, baseCommit string, cqHistory, disableCredentials bool) (*ports.Workspace, error) {
	if err := validateGitURL(url); err != nil {
		return nil, err
	}
	for _, candidate := range []string{ref, fetchRef, baseRef} {
		if err := validateGitRef(candidate); err != nil {
			return nil, err
		}
	}
	if commit != "" && !gitCommitRE.MatchString(commit) {
		return nil, fmt.Errorf("%w: invalid git commit", shared.ErrValidation)
	}
	if baseCommit != "" && !gitCommitRE.MatchString(baseCommit) {
		return nil, fmt.Errorf("%w: invalid git base commit", shared.ErrValidation)
	}
	if a.sandbox != nil && !a.egressScoped {
		return nil, fmt.Errorf("%w: remote git acquisition requires authoritative signed execution grants", shared.ErrValidation)
	}
	// SSRF/metadata guard on BOTH the sandboxed and the direct-exec path (image acquisition already
	// guards unconditionally): refuse a loopback/link-local target BEFORE a credential is resolved, so a
	// tenant PAT is never presented to an internal host and the server cannot be turned into a prober.
	if host, herr := gitHost(url); herr != nil {
		return nil, herr
	} else if herr := a.rejectInternalHost(host); herr != nil {
		return nil, herr
	}
	// Resolve a private-repo credential for this host unless this is an
	// untrusted fork webhook. Fork scans must never receive the connector PAT:
	// they either clone/fetch anonymously from the stored project origin or
	// fail closed. The payload cannot supply an alternate repository URL.
	cloneURL := url
	var authEnv, roPaths []string
	var err error
	authCleanup := func() {}
	if !disableCredentials {
		cloneURL, authEnv, roPaths, authCleanup, err = a.gitAuth(ctx, url)
		if err != nil {
			return nil, err
		}
	}
	defer authCleanup()

	dir, err := os.MkdirTemp("", "synapse-ws-*")
	if err != nil {
		return nil, fmt.Errorf("create workspace: %w", err)
	}
	cleanup := func() error { return os.RemoveAll(dir) }

	cloneDepth := "1"
	if cqHistory && a.comparisonDepth > 1 {
		depth := a.comparisonDepth
		if depth > 2049 { // 2048 scored commits plus the oldest commit's first parent
			depth = 2049
		}
		cloneDepth = strconv.Itoa(depth)
	}

	// argv (no shell), shallow, no tags, restricted transports, no prompts, no redirect to another host.
	args := append(slices.Clone(gitrepo.AcquireArgs),
		"-c", "protocol.file.allow=never", "clone", "--depth", cloneDepth, "--no-tags", "--single-branch")
	if ref != "" && commit == "" {
		args = append(args, "--branch", ref) // validated: no option injection
	}
	args = append(args, "--", cloneURL, dir)
	// GIT_TERMINAL_PROMPT=0 forbids interactive auth; GIT_ASKPASS is the connector helper when a
	// credential resolved, else blanked to defeat any ambient credential helper (public clone).
	// GIT_CONFIG_NOSYSTEM + GIT_CONFIG_GLOBAL=/dev/null run git with NO ambient config, so no
	// system/global credential helper, smudge/clean filter, or LFS process can load and read the
	// token file or run during checkout. This applies to the clone and every follow-on git op.
	gitEnv := []string{"GIT_TERMINAL_PROMPT=0", "GCM_INTERACTIVE=never", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	if len(authEnv) > 0 {
		gitEnv = append(gitEnv, authEnv...)
	} else {
		gitEnv = append(gitEnv, "GIT_ASKPASS=")
	}

	if a.sandbox != nil {
		// Sandboxed clone (E15/F4): confine git with the workspace as the only writable path.
		// validateGitURL guarantees an http(s) URL, so Hostname() is the host to allow when
		// egress can be scoped; otherwise the clone runs host-net but still fully sandboxed.
		host, herr := gitHost(url)
		if herr != nil {
			_ = cleanup()
			return nil, herr
		}
		if herr := rejectInternalAcquisitionHost(host); herr != nil {
			_ = cleanup()
			return nil, herr
		}
		egress, hostNet := a.sandboxNet([]string{host})
		res, rerr := a.sandbox.Run(ctx, ports.ToolSpec{
			Name:          "git",
			Args:          args,
			Env:           gitEnv,
			Workdir:       dir,     // the only writable path; git clones here
			ReadOnlyPaths: roPaths, // the connector askpass helper + token file, when authenticating
			EgressPolicy:  egress,
			HostNetwork:   hostNet,
		})
		if rerr != nil {
			_ = cleanup()
			return nil, fmt.Errorf("git clone (sandboxed) failed: %w", rerr)
		}
		if res.ExitCode != 0 {
			_ = cleanup()
			combined := redactCreds(string(res.Stdout) + string(res.Stderr))
			return nil, fmt.Errorf("git clone failed: exit %d: %s", res.ExitCode, truncate(combined, 400))
		}
	} else {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = append(os.Environ(), gitEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = cleanup()
			// Redact any embedded credentials before the message reaches logs.
			return nil, fmt.Errorf("git clone failed: %w: %s", err, truncate(redactCreds(string(out)), 400))
		}
	}

	if commit != "" {
		// Webhook scans are pinned to the authenticated payload SHA, while the
		// repository URL remains the stored project source. FetchRef is an optional
		// server-owned ref used only to make an otherwise-hidden commit reachable;
		// Ref remains user-facing source metadata. Always verify HEAD == Commit.
		// Try the immutable SHA before the moving MR ref. Older queued deliveries
		// must still acquire their own commit after another push advances the ref.
		fetched := a.gitFetch(ctx, dir, url, gitEnv, roPaths, commit, "refs/synapse-webhook/head")
		if !fetched && fetchRef != "" {
			fetched = a.gitFetch(ctx, dir, url, gitEnv, roPaths, fetchRef, "refs/synapse-webhook/head")
		}
		if !fetched {
			_ = cleanup()
			return nil, fmt.Errorf("git fetch pinned commit failed")
		}
		if !a.gitCheckoutDetached(ctx, dir, url, gitEnv, "refs/synapse-webhook/head") {
			_ = cleanup()
			return nil, fmt.Errorf("git checkout pinned commit failed")
		}
	}
	resolvedCommit, err := a.gitCommit(ctx, dir, url, gitEnv)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	if commit != "" && !strings.EqualFold(resolvedCommit, commit) {
		_ = cleanup()
		return nil, fmt.Errorf("git pinned commit mismatch")
	}
	base, mergeBase := a.resolveComparison(ctx, dir, url, gitEnv, roPaths, resolvedCommit, ref, baseRef, baseCommit)
	lockfiles, localModules, unresolved, err := inspectWorkspace(dir, a.maxWorkspaceBytes)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	return &ports.Workspace{Dir: dir, Commit: resolvedCommit, BaseCommit: base, MergeBase: mergeBase, Lockfiles: lockfiles, LocalModules: localModules, UnresolvedEcosystems: unresolved, Cleanup: cleanup}, nil
}

// resolveComparison is deliberately best-effort: an unavailable base never turns a
// successful source scan into a failure. Git refs were validated before acquisition.
func (a *Acquirer) resolveComparison(ctx context.Context, dir, url string, gitEnv, roPaths []string, head, headRef, baseRef, baseCommit string) (string, string) {
	candidate := strings.TrimSpace(baseCommit)
	if candidate == "" {
		candidate = strings.TrimSpace(baseRef)
	}
	if candidate == "" {
		return "", ""
	}
	// A depth-one clone does not have the head's parents. Fetch the selected
	// refs into private local names: a plain fetch updates only FETCH_HEAD, which
	// cannot be resolved reliably after fetching another ref.
	headCandidate := headRef
	if gitCommitRE.MatchString(head) {
		headCandidate = head
	}
	if headCandidate != "" && !a.gitFetch(ctx, dir, url, gitEnv, roPaths, headCandidate, "refs/synapse-comparison/head") {
		return "", ""
	}
	if baseRef != "" && !a.gitFetch(ctx, dir, url, gitEnv, roPaths, baseRef, "refs/synapse-comparison/base") {
		return "", ""
	}
	if baseRef != "" && baseCommit == "" {
		candidate = "refs/synapse-comparison/base"
	}
	base, ok := a.gitRevision(ctx, dir, url, gitEnv, candidate)
	if !ok {
		return "", ""
	}
	mergeBase, ok := a.gitMergeBase(ctx, dir, url, gitEnv, head, base)
	if !ok {
		return "", ""
	}
	return base, mergeBase
}

func (a *Acquirer) gitFetch(ctx context.Context, dir, url string, gitEnv, roPaths []string, ref, destination string) bool {
	// The comparison fetch is the other networked git op on a possibly-authenticated origin, so it carries
	// the SAME credential hardening as the clone: no ambient credential helper may supply or persist the
	// PAT, and no cross-host redirect may divert it.
	args := append(slices.Clone(gitrepo.AcquireArgs),
		"fetch", "--depth", strconv.Itoa(a.comparisonDepth), "--no-tags", "origin", ref+":"+destination)
	if a.sandbox != nil {
		host, err := gitHost(url)
		if err != nil {
			return false
		}
		egress, hostNet := a.sandboxNet([]string{host})
		res, err := a.sandbox.Run(ctx, ports.ToolSpec{Name: "git", Args: args, Env: gitEnv, Workdir: dir, ReadOnlyPaths: roPaths, EgressPolicy: egress, HostNetwork: hostNet})
		return err == nil && res.ExitCode == 0
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), gitEnv...)
	return cmd.Run() == nil
}

func (a *Acquirer) gitCheckoutDetached(ctx context.Context, dir, url string, gitEnv []string, ref string) bool {
	_, ok := a.gitRead(ctx, dir, url, gitEnv, "checkout", "--detach", ref)
	return ok
}

func (a *Acquirer) gitRevision(ctx context.Context, dir, url string, gitEnv []string, ref string) (string, bool) {
	out, ok := a.gitRead(ctx, dir, url, gitEnv, "rev-parse", "--verify", ref+"^{commit}")
	if !ok {
		return "", false
	}
	commit := strings.TrimSpace(string(out))
	return commit, gitCommitRE.MatchString(commit)
}

func (a *Acquirer) gitMergeBase(ctx context.Context, dir, url string, gitEnv []string, head, base string) (string, bool) {
	out, ok := a.gitRead(ctx, dir, url, gitEnv, "merge-base", "--", head, base)
	if !ok {
		return "", false
	}
	commit := strings.TrimSpace(string(out))
	return commit, gitCommitRE.MatchString(commit)
}

func (a *Acquirer) gitRead(ctx context.Context, dir, url string, gitEnv []string, args ...string) ([]byte, bool) {
	args = append(slices.Clone(gitrepo.AcquireArgs), args...)
	if a.sandbox != nil {
		host, err := gitHost(url)
		if err != nil {
			return nil, false
		}
		egress, hostNet := a.sandboxNet([]string{host})
		res, err := a.sandbox.Run(ctx, ports.ToolSpec{Name: "git", Args: args, Env: gitEnv, Workdir: dir, EgressPolicy: egress, HostNetwork: hostNet})
		if err != nil || res.ExitCode != 0 {
			return nil, false
		}
		return res.Stdout, true
	}
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), gitEnv...)
	out, err := cmd.Output()
	return out, err == nil
}

var gitCommitRE = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)

func (a *Acquirer) gitCommit(ctx context.Context, dir, url string, gitEnv []string) (string, error) {
	var out []byte
	if a.sandbox != nil {
		host, err := gitHost(url)
		if err != nil {
			return "", err
		}
		egress, hostNet := a.sandboxNet([]string{host})
		res, err := a.sandbox.Run(ctx, ports.ToolSpec{Name: "git", Args: append(slices.Clone(gitrepo.AcquireArgs), "rev-parse", "HEAD"), Env: gitEnv, Workdir: dir, EgressPolicy: egress, HostNetwork: hostNet})
		if err != nil {
			return "", fmt.Errorf("git rev-parse (sandboxed) failed: %w", err)
		}
		if res.ExitCode != 0 {
			return "", fmt.Errorf("git rev-parse failed: exit %d: %s", res.ExitCode, truncate(redactCreds(string(res.Stdout)+string(res.Stderr)), 400))
		}
		out = res.Stdout
	} else {
		cmd := exec.CommandContext(ctx, "git", append(slices.Clone(gitrepo.AcquireArgs), "rev-parse", "HEAD")...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), gitEnv...)
		var err error
		out, err = cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git rev-parse failed: %w: %s", err, truncate(redactCreds(string(out)), 400))
		}
	}
	commit := strings.TrimSpace(string(out))
	if !gitCommitRE.MatchString(commit) {
		return "", fmt.Errorf("git rev-parse returned an invalid commit")
	}
	return commit, nil
}

// rejectInternalAcquisitionHost refuses an acquisition target whose host resolves to a
// loopback or link-local address (re-audit SSRF fix). A scan/clone URL is operator-
// supplied and the egress is then scoped TO its host, so without this a target like
// https://169.254.169.254/… (cloud metadata) or https://127.0.0.1/… would be reachable.
// Link-local (169.254/16, fe80::/10) + loopback are NEVER legitimate code/image sources;
// RFC1918 is allowed (an internal git/registry server is a valid acquisition target).
func rejectInternalAcquisitionHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("%w: empty acquisition host", shared.ErrValidation)
	}
	ips, ok := resolveAcquisitionHost(host)
	if !ok {
		return nil // unresolvable: the egress pin / fetch fails closed downstream anyway
	}
	for _, ip := range ips {
		if isInternalAcquisitionIP(ip) {
			return fmt.Errorf("%w: acquisition host %q resolves to a loopback/link-local address (%s) – refused (SSRF/metadata guard)", shared.ErrValidation, host, ip)
		}
	}
	return nil
}

// resolveAcquisitionHost returns the addresses host names, or false when it does not resolve.
func resolveAcquisitionHost(host string) ([]net.IP, bool) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, true
	}
	resolved, err := net.LookupIP(host)
	if err != nil {
		return nil, false
	}
	return resolved, true
}

// metadataIPs are the cloud instance-metadata endpoints that do NOT fall in the IPv4 link-local
// range already blocked below: the Alibaba/OpenStack IPv4 endpoint (100.100.100.200, in the CGNAT
// range) and the AWS EC2 IPv6 endpoint (fd00:ec2::254, in the otherwise-allowed IPv6 ULA range).
// Only these exact addresses are refused, so a legitimate registry reached over a shared-CGNAT
// network (a Tailscale tailnet assigns 100.64.0.0/10) or over IPv6 ULA stays reachable.
var metadataIPs = []net.IP{net.ParseIP("100.100.100.200"), net.ParseIP("fd00:ec2::254")}

// isInternalAcquisitionIP reports whether an IP is a loopback, link-local (169.254/16, fe80::/10,
// incl. the standard IPv4 cloud metadata endpoint), unspecified, or one of the non-link-local cloud
// metadata endpoints – never a legitimate code/image source. RFC1918, CGNAT, and IPv6 ULA are
// intentionally NOT blocked wholesale: an internal git/registry server (including one on a Tailscale
// tailnet) is a valid target.
func isInternalAcquisitionIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, m := range metadataIPs {
		if ip.Equal(m) {
			return true
		}
	}
	return false
}

// gitHost extracts the host to allow through egress from a validated http(s) clone URL.
func gitHost(rawURL string) (string, error) {
	u, err := neturl.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%w: cannot determine git host from URL", shared.ErrValidation)
	}
	return u.Hostname(), nil
}

// imageRefRE bounds a container image reference to safe characters (no shell metacharacters
// or whitespace); validateImageRef also blocks a leading dash so name.ParseReference cannot
// treat the ref as a flag-like token.
var imageRefRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

// remoteImageTarget is a validated registry reference with the egress-pinned transport that every
// request for it must go through.
type remoteImageTarget struct {
	parsed    name.Reference
	transport *boundedRoundTripper
	maxBytes  int64
}

// openRemoteImage validates a registry reference and builds its egress-pinned, byte-bounded
// transport. The caller must call closeIdleConnections on the transport when the pull returns.
func (a *Acquirer) openRemoteImage(ref string) (remoteImageTarget, error) {
	if err := validateImageRef(ref); err != nil {
		return remoteImageTarget{}, err
	}
	// Sandbox posture UNCHANGED: a sandboxed acquirer without egress scoping still fail-closes
	// a remote pull (production wires WithSandbox(sb,false)). Only an unsandboxed or explicitly
	// egress-scoped acquirer proceeds; the pull then runs in-process with the egress-pinned
	// transport below.
	if a.sandbox != nil && !a.egressScoped {
		return remoteImageTarget{}, fmt.Errorf("%w: remote image acquisition requires authoritative signed execution grants", shared.ErrValidation)
	}
	parsed, err := name.ParseReference(ref)
	if err != nil {
		// Do NOT echo ref or the parse error: a ref such as user:pass@host passes imageRefRE, and
		// redactCreds only catches the scheme://user@ form, so echoing it could leak a credential.
		return remoteImageTarget{}, fmt.Errorf("%w: invalid image reference", shared.ErrValidation)
	}
	regHosts := registryHosts(ref)
	for _, h := range regHosts {
		if herr := a.rejectInternalHost(h); herr != nil {
			return remoteImageTarget{}, herr
		}
	}
	maxBytes := a.maxWorkspaceBytes
	if maxBytes <= 0 {
		maxBytes = MaxWorkspaceBytes
	}
	// The transport is per-pull, so its idle keep-alive connections (and their goroutines/FDs) are
	// closed when the pull returns rather than lingering IdleConnTimeout past every pull.
	return remoteImageTarget{parsed: parsed, transport: registryTransport(regHosts, a.refuseIP, maxBytes), maxBytes: maxBytes}, nil
}

// resolvedImage is the single-platform image a pull selected, plus what the reference pointed at.
type resolvedImage struct {
	img v1.Image
	// indexDigest is the digest of the image index the reference resolved to, empty for a reference
	// that names a single-platform manifest.
	indexDigest string
	// indexPlatform is the platform the index gives the image when its config names another one.
	indexPlatform string
	// unscanned lists the other runnable platforms of that index, os/arch[/variant].
	unscanned []string
}

// resolveRemoteImage fetches the reference's descriptor and selects one platform image. An index
// is resolved to the entry for want; an explicitly requested platform the index does not carry is an
// error naming the platforms it does carry. A single-platform manifest is checked against an
// explicitly requested platform so a mismatched image is refused rather than scanned under the
// wrong label.
//
// A pin replaces the reference's tag with the pinned digest, so the registry serves exactly what an
// earlier lookup saw or the pull fails; ggcr checks the fetched manifest against a digest reference.
// A pinned manifest selects the index entry by digest instead of by platform.
func resolveRemoteImage(ctx context.Context, target remoteImageTarget, want v1.Platform, explicit bool, pin ports.ImagePin) (resolvedImage, error) {
	fetch := target.parsed
	if pin.Digest != "" {
		fetch = target.parsed.Context().Digest(pin.Digest)
	}
	desc, err := remote.Get(fetch, remote.WithContext(ctx), remote.WithTransport(target.transport))
	if err != nil {
		return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	if !desc.MediaType.IsIndex() && pin.Manifest != "" {
		return resolvedImage{}, fmt.Errorf("%w: the pinned image %s is not an index, so it has no entry %s", shared.ErrValidation, desc.Digest, pin.Manifest)
	}
	if !desc.MediaType.IsIndex() {
		img, err := desc.Image()
		if err != nil {
			return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
		}
		if explicit {
			cfg, err := img.ConfigFile()
			if err != nil {
				return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
			}
			if !configMatchesPlatform(cfg, want) {
				return resolvedImage{}, fmt.Errorf("%w: image is %s, not the requested %s", shared.ErrValidation, platformString(v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture, Variant: cfg.Variant}), platformString(want))
			}
		}
		return resolvedImage{img: img}, nil
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	manifest, err := idx.IndexManifest()
	if err != nil {
		return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	runnable := runnableManifests(manifest.Manifests)
	entries := runnableEntries(manifest.Manifests)
	// unscanned names every runnable entry and nested index except the one this pull took.
	unscanned := func(pulled v1.Hash) []string {
		return append(platformStrings(runnable, pulled), nestedIndexLabels(manifest.Manifests, pulled)...)
	}
	if pin.Manifest != "" {
		chosen, ok := entryByDigest(runnable, pin.Manifest)
		if !ok {
			return resolvedImage{}, fmt.Errorf("%w: image index %s has no runnable entry %s", shared.ErrValidation, desc.Digest, pin.Manifest)
		}
		if explicit && !digestSatisfies(entries, chosen.Digest, want) {
			return resolvedImage{}, fmt.Errorf("%w: index entry %s is %s, not the requested %s", shared.ErrValidation, pin.Manifest, platformString(*chosen.Platform), platformString(want))
		}
		img, err := idx.Image(chosen.Digest)
		if err != nil {
			return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
		}
		listed := declaredPlatforms(manifest.Manifests, chosen.Digest)
		if explicit {
			listed = requestedPlatforms(entries, chosen.Digest, want)
		}
		return resolvedImage{img: img, indexDigest: desc.Digest.String(), indexPlatform: mislabeledPlatform(img, listed), unscanned: unscanned(chosen.Digest)}, nil
	}
	if !explicit {
		if top, ok := defaultIndexEntry(manifest.Manifests); ok {
			// No platform requested: resolve exactly as the pull before platform selection did, through
			// go-containerregistry's linux/amd64 default (first match, nested indexes followed). The
			// index listing only names what this pull left out.
			img, err := desc.Image()
			if err != nil {
				return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
			}
			return resolvedImage{img: img, indexDigest: desc.Digest.String(),
				indexPlatform: mislabeledPlatform(img, declaredPlatforms(manifest.Manifests, top.Digest)), unscanned: unscanned(top.Digest)}, nil
		}
	}
	chosen, ok := selectPlatform(entries, want)
	if !ok && !explicit && len(runnable) == 1 {
		// No platform was requested and the index carries exactly one runnable image (an arm64-only
		// tag, say): there is nothing to choose between, so scan it rather than refuse it.
		chosen, ok = runnable[0], true
	}
	if !ok {
		available := platformStrings(runnable, v1.Hash{})
		if len(available) == 0 {
			return resolvedImage{}, noRunnablePlatformError(manifest.Manifests)
		}
		return resolvedImage{}, fmt.Errorf("%w: image index has no %s image; it lists %s", shared.ErrValidation, platformString(want), strings.Join(available, ", "))
	}
	img, err := idx.Image(chosen.Digest)
	if err != nil {
		return resolvedImage{}, fmt.Errorf("image pull failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	listed := declaredPlatforms(manifest.Manifests, chosen.Digest)
	if explicit {
		listed = requestedPlatforms(entries, chosen.Digest, want)
	}
	return resolvedImage{img: img, indexDigest: desc.Digest.String(), indexPlatform: mislabeledPlatform(img, listed), unscanned: unscanned(chosen.Digest)}, nil
}

// ImagePlatforms resolves a registry image reference once, through the same validation and
// egress-pinned transport a pull uses, and returns the digest it resolved to with, for an index, every
// runnable entry by manifest digest in index order. A caller that pulls each entry passes the set's
// digest and the entry's digest as a ports.ImagePin, so every pull reads the same index even if the
// tag moves mid-run. A local image archive returns the zero set: there is one image and no registry.
// Only the index manifest is fetched; no layer is downloaded.
func (a *Acquirer) ImagePlatforms(ctx context.Context, ref string) (ImagePlatformSet, error) {
	ref = strings.TrimSpace(ref)
	if isLocalImageArchive(ref) {
		return ImagePlatformSet{}, nil
	}
	target, err := a.openRemoteImage(ref)
	if err != nil {
		return ImagePlatformSet{}, err
	}
	defer target.transport.closeIdleConnections()
	desc, err := remote.Get(target.parsed, remote.WithContext(ctx), remote.WithTransport(target.transport))
	if err != nil {
		return ImagePlatformSet{}, fmt.Errorf("image index lookup failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	set := ImagePlatformSet{Digest: desc.Digest.String()}
	if !desc.MediaType.IsIndex() {
		return set, nil
	}
	set.IsIndex = true
	idx, err := desc.ImageIndex()
	if err != nil {
		return ImagePlatformSet{}, fmt.Errorf("image index lookup failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	manifest, err := idx.IndexManifest()
	if err != nil {
		return ImagePlatformSet{}, fmt.Errorf("image index lookup failed: %s", truncate(redactCreds(err.Error()), 400))
	}
	runnable := runnableManifests(manifest.Manifests)
	switch {
	case len(runnable) == 0:
		return ImagePlatformSet{}, noRunnablePlatformError(manifest.Manifests)
	case len(runnable) > maxListedPlatforms:
		// One scan per platform; an index this wide is not a real multi-arch image.
		return ImagePlatformSet{}, fmt.Errorf("%w: image index lists %d runnable platforms, more than the %d one run scans", shared.ErrValidation, len(runnable), maxListedPlatforms)
	}
	set.Entries = platformEntries(runnable)
	set.Nested = nestedIndexLabels(manifest.Manifests, v1.Hash{})
	return set, nil
}

// acquireImage pulls a container image into an OCI layout for SCA: a DAEMONLESS,
// IN-PROCESS pull (go-containerregistry as a library – never `docker run`, never an external
// crane binary), pinned to one platform, written into the workspace. Egress is confined by an
// allow-list transport (registryHosts + loopback/link-local/metadata rejection) rather than a
// sandbox netns, and the on-disk layout is bounded by the workspace cap. syft auto-detects the
// layout (oci-dir scan).
//
// platform is os/arch[/variant]; empty selects linux/amd64. When the reference is a multi-platform
// index, the pulled image records the index digest and the runnable platforms that were not pulled,
// so a single-platform scan never reads as coverage of the whole index.
func (a *Acquirer) acquireImage(ctx context.Context, ref, platform string, pin ports.ImagePin) (*ports.Workspace, error) {
	ref = strings.TrimSpace(ref)
	want, explicit, err := ParseImagePlatform(platform)
	if err != nil {
		return nil, err
	}
	if err := validateImagePin(pin); err != nil {
		return nil, err
	}
	// Airgapped path: a local `docker save` tarball (offline delivery, e.g. an SFTP bundle)
	// is loaded in-process into an OCI layout — no registry. A bare registry reference has no
	// archive suffix / is not a file on disk, so this never intercepts one.
	if isLocalImageArchive(ref) {
		if pin != (ports.ImagePin{}) {
			return nil, fmt.Errorf("%w: an image pin applies to a registry reference, not a local archive", shared.ErrValidation)
		}
		// A tarball on the server's disk is a local target like any other: under a floor it must be
		// an absolute path below an allowed root. Without this a relative ref such as
		// "data/../../srv/bundles/app.tar" passes the image-reference syntax and reads any archive
		// the process can open.
		if a.floor != nil {
			if err := a.floor.CheckLocal(ref); err != nil {
				return nil, err
			}
		}
		ws, err := a.acquireImageArchive(ctx, ref)
		if err != nil {
			return nil, err
		}
		if explicit && (ws.Image == nil || !imageInfoMatchesPlatform(ws.Image.OS, ws.Image.Architecture, ws.Image.Variant, want)) {
			_ = ws.Cleanup()
			return nil, fmt.Errorf("%w: image archive does not hold a %s image", shared.ErrValidation, platformString(want))
		}
		return ws, nil
	}
	target, err := a.openRemoteImage(ref)
	if err != nil {
		return nil, err
	}
	defer target.transport.closeIdleConnections()

	dir, err := os.MkdirTemp("", "synapse-ws-*")
	if err != nil {
		return nil, fmt.Errorf("create workspace: %w", err)
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	layoutDir := filepath.Join(dir, "image") // the OCI layout syft scans as oci-dir

	// The descriptor and the selected manifest are fetched through the egress-pinned transport; the
	// blobs are downloaded lazily and written by layout.AppendImage below.
	resolved, err := resolveRemoteImage(ctx, target, want, explicit, pin)
	if err != nil {
		_ = cleanup()
		return nil, err
	}
	img := resolved.img
	// Bomb front door: reject before writing any blob when the manifest HONESTLY declares more
	// compressed bytes than the workspace cap. A manifest that LIES (under-declares layer sizes)
	// is caught by the transport's shared pull-wide byte budget, and extractOCIRootFS bounds the
	// DECOMPRESSED tree separately below.
	if err := checkImageManifestSize(img, target.maxBytes); err != nil {
		_ = cleanup()
		return nil, err
	}
	lp, err := layout.Write(layoutDir, empty.Index)
	if err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("init oci layout: %w", err)
	}
	if err := lp.AppendImage(img); err != nil {
		_ = cleanup()
		return nil, fmt.Errorf("write oci layout: %s", truncate(redactCreds(err.Error()), 400))
	}
	// The packages live in the image layers (syft oci-dir scans the layout); there are no
	// host-side lockfiles to inspect, so the workspace carries just the layout dir. Recover
	// image metadata (layer stack + build history) from the OCI config for layer attribution
	// (Epic D) – best-effort: nil if the config is unreadable, never fails the acquisition.
	ws := &ports.Workspace{Dir: layoutDir, Image: readImageInfo(layoutDir, ref), Cleanup: cleanup}
	if ws.Image != nil && resolved.indexDigest != "" {
		ws.Image.IndexDigest = resolved.indexDigest
		ws.Image.IndexPlatform = resolved.indexPlatform
		ws.Image.UnscannedPlatforms = resolved.unscanned
	}
	// Optionally assemble the layers into a walkable root filesystem (owned OS-package cataloging reads it).
	// BEST-EFFORT: the rootfs is supplementary – syft still scans the OCI layout in Dir regardless – and the
	// extractor is fail-closed, so a failure (a hostile layer the hardening refused, an unsupported
	// compression, a malformed layer) SKIPS the rootfs with a recorded reason rather than aborting the scan.
	// RootFS is left empty so no partial tree is ever consumed.
	if a.materializeRootFS {
		rootfs := filepath.Join(dir, "rootfs")
		if layers, err := extractOCIRootFS(ctx, layoutDir, rootfs, a.maxWorkspaceBytes); err != nil {
			ws.RootFSNote = truncate(redactCreds(err.Error()), 200)
		} else {
			ws.RootFS = rootfs
			ws.RootFSLayers = layers
		}
	}
	return ws, nil
}

// imageInfoMatchesPlatform reports whether a recorded os/arch/variant satisfies want (a requested
// variant must match; without one any variant of the architecture does).
func imageInfoMatchesPlatform(osName, arch, variant string, want v1.Platform) bool {
	if osName != want.OS || arch != want.Architecture {
		return false
	}
	return want.Variant == "" || variant == want.Variant
}

// maxImageLayers caps the number of layers a pulled image may declare. layout.AppendImage writes
// each layer in its own goroutine with a concurrent blob GET (ggcr's WriteImage errgroup has no
// concurrency limit), so an attacker-controlled manifest declaring tens of thousands of 1-byte
// layers would pass the byte cap yet fan out into that many goroutines and requests per pull. Real
// images stay well under this (Docker's own soft ceiling is 127); it is a fail-closed DoS bound.
const maxImageLayers = 256

// checkImageManifestSize rejects an image whose manifest declares more compressed bytes
// (config + layers) than the workspace cap allows, or more layers than maxImageLayers, before any
// blob is written to disk.
func checkImageManifestSize(img v1.Image, maxBytes int64) error {
	m, err := img.Manifest()
	if err != nil {
		return fmt.Errorf("read image manifest: %s", truncate(redactCreds(err.Error()), 400))
	}
	if len(m.Layers) > maxImageLayers {
		return fmt.Errorf("%w: image declares %d layers, exceeds the %d-layer cap", shared.ErrValidation, len(m.Layers), maxImageLayers)
	}
	// Overflow-safe accumulation: a hostile manifest can declare negative or MaxInt64 sizes to
	// wrap the sum negative and slip past a naive `total > maxBytes`. Reject any negative size and
	// any overflow; the transport's shared byte budget is the authoritative guard on real bytes.
	if m.Config.Size < 0 {
		return fmt.Errorf("%w: image manifest declares a negative config size", shared.ErrValidation)
	}
	total := m.Config.Size
	for _, l := range m.Layers {
		if l.Size < 0 {
			return fmt.Errorf("%w: image manifest declares a negative layer size", shared.ErrValidation)
		}
		total += l.Size
		if total < 0 {
			return fmt.Errorf("%w: image manifest declared sizes overflow", shared.ErrValidation)
		}
	}
	if maxBytes > 0 && total > maxBytes {
		return fmt.Errorf("%w: image declares %d compressed bytes, exceeds the %d-byte workspace cap", shared.ErrValidation, total, maxBytes)
	}
	return nil
}

// registryTransport is the in-process egress pin for a registry pull. Its DialContext admits
// only a host in allowHosts (the registryHosts allow-list), resolves it, and dials a vetted IP
// directly so a DNS rebind between check and connect cannot redirect the connection. Loopback,
// link-local, and cloud-metadata addresses (IPv4 169.254/16, the Alibaba/OpenStack 100.100.100.200,
// and the AWS IPv6 fd00:ec2::254) are refused (SSRF/metadata guard); RFC1918, CGNAT, and IPv6 ULA
// stay reachable so a self-hosted internal registry (incl. one on a Tailscale tailnet) is valid, matching
// rejectInternalAcquisitionHost. allowInternal is a test-only escape for a loopback httptest
// registry; it is never set in production. Every connection, including a blob-CDN redirect and a
// cross-host token exchange, flows through this DialContext, so a redirect to a non-allow-listed
// host fails closed. The returned transport carries the pull's shared byte budget (maxBytes).
func registryTransport(allowHosts []string, refuse func(net.IP) string, maxBytes int64) *boundedRoundTripper {
	allow := make(map[string]struct{}, len(allowHosts))
	for _, h := range allowHosts {
		allow[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	base := &http.Transport{
		Proxy:                 nil, // never route an egress-pinned pull through a proxy env var
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8, // = MaxConnsPerHost, so an 8-wide blob wave does not discard and re-dial mid-pull
		MaxConnsPerHost:       8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if _, ok := allow[strings.ToLower(host)]; !ok {
				return nil, fmt.Errorf("registry egress: host %q is not in the pull allow-list", host)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if refuse != nil {
					if why := refuse(ip); why != "" {
						lastErr = fmt.Errorf("registry egress: host %q resolves to %s (%s) – refused", host, why, ip)
						continue
					}
				}
				conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("registry egress: host %q has no usable address", host)
		},
	}
	rt := &boundedRoundTripper{base: base, limit: maxBytes}
	rt.remaining.Store(maxBytes + 1) // +1 so a pull whose bytes exactly equal the cap reads fully.
	return rt
}

// boundedRoundTripper caps the TOTAL bytes read across every response body of one pull (manifest,
// token, and all blobs share one budget). A per-response cap would not help: an OCI manifest
// descriptor's Size field is separate from its digest, so a malicious registry can under-declare
// each layer's size (defeating checkImageManifestSize) and serve many digest-honest blobs, writing
// N×cap to disk. One shared budget bounds the whole pull to the workspace cap regardless of layer
// count. layout.AppendImage writes layers concurrently, so several budgetReadCloser instances draw
// on this atomic at once; each Read reads at most the currently-remaining budget, so the only
// overshoot is the in-flight reads at the moment the budget crosses zero, bounded by
// maxImageLayers × one read buffer (a few MiB) against a multi-GiB cap. The budget is per-transport,
// and registryTransport is built once per pull.
type boundedRoundTripper struct {
	base      *http.Transport
	remaining atomic.Int64
	limit     int64
}

func (t *boundedRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if t.limit > 0 && resp.Body != nil {
		resp.Body = &budgetReadCloser{under: resp.Body, budget: &t.remaining, limit: t.limit}
	}
	return resp, nil
}

// closeIdleConnections releases the per-pull transport's idle keep-alive connections (and their
// reader goroutines) instead of letting them linger IdleConnTimeout after the pull returns.
func (t *boundedRoundTripper) closeIdleConnections() { t.base.CloseIdleConnections() }

// budgetReadCloser draws from a shared pull-wide byte budget and fails closed once it is exhausted.
type budgetReadCloser struct {
	under  io.ReadCloser
	budget *atomic.Int64
	limit  int64
}

func (b *budgetReadCloser) Read(p []byte) (int, error) {
	rem := b.budget.Load()
	if rem <= 0 {
		return 0, fmt.Errorf("registry egress: pull exceeds the %d-byte workspace cap", b.limit)
	}
	// io.LimitReader semantics on the SHARED budget: never let one Read draw past what remains, so
	// the cumulative bytes read across all bodies never exceed the initial budget even when a stream
	// returns its bytes together with io.EOF in one call. The budget starts at cap+1 so a pull of
	// exactly cap bytes still reads its trailing EOF probe cleanly; a larger pull runs the budget to
	// zero and the next Read fails closed.
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := b.under.Read(p)
	if n > 0 {
		b.budget.Add(-int64(n))
	}
	return n, err
}

func (b *budgetReadCloser) Close() error { return b.under.Close() }

// registryHosts is the egress allow-list for pulling ref: the registry host, plus the
// auth/CDN hosts the well-known public registries serve tokens/blobs from. A private or
// self-hosted registry is typically single-host. Every entry is a bare hostname (no port):
// the transport's DialContext and rejectInternalAcquisitionHost both compare hostnames, so an
// explicit :port on the ref's registry (e.g. registry.internal:5000) is stripped here.
func registryHosts(ref string) []string {
	reg := "docker.io"
	if i := strings.IndexByte(ref, '/'); i > 0 {
		if first := ref[:i]; strings.ContainsAny(first, ".:") || first == "localhost" {
			reg = first
		}
	}
	reg = hostWithoutPort(reg)
	switch reg {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		// registry + token + the AWS CloudFront blob CDN Docker Hub serves layers from.
		return []string{"registry-1.docker.io", "auth.docker.io", "production.cloudfront.docker.com", "index.docker.io"}
	case "ghcr.io":
		return []string{"ghcr.io", "pkg-containers.githubusercontent.com"}
	case "quay.io":
		return []string{"quay.io", "cdn.quay.io", "cdn01.quay.io", "cdn02.quay.io", "cdn03.quay.io"}
	case "gcr.io", "us.gcr.io", "eu.gcr.io", "asia.gcr.io", "marketplace.gcr.io":
		// GCR/Artifact Registry redirect blob GETs to Google Cloud Storage; without it an
		// anonymous public pull (e.g. gcr.io/distroless/*) fails on the first blob redirect.
		return []string{reg, "storage.googleapis.com"}
	default:
		// Google Artifact Registry (regional *.pkg.dev, e.g. us-docker.pkg.dev) also serves blobs
		// from Google Cloud Storage.
		if strings.HasSuffix(reg, ".pkg.dev") {
			return []string{reg, "storage.googleapis.com"}
		}
		return []string{reg} // private / self-hosted registry (single host)
	}
}

// hostWithoutPort strips an explicit :port from a registry host string, leaving the bare
// hostname (or IP). A value with no port is returned unchanged.
func hostWithoutPort(reg string) string {
	if h, _, err := net.SplitHostPort(reg); err == nil {
		return h
	}
	return reg
}

// validateImageRef rejects refs with whitespace or shell metacharacters and any leading
// dash (option injection) before name.ParseReference sees them.
func validateImageRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fmt.Errorf("%w: image reference is required", shared.ErrValidation)
	}
	if !imageRefRE.MatchString(ref) {
		return fmt.Errorf("%w: invalid image reference %q", shared.ErrValidation, ref)
	}
	return nil
}

// validateGitURL allows only http(s) transports and blocks option injection.
// Plaintext git:// is rejected (unauthenticated, MITM-able).
func validateGitURL(url string) error {
	url = strings.TrimSpace(url)
	if url == "" || strings.HasPrefix(url, "-") {
		return fmt.Errorf("%w: invalid git URL", shared.ErrValidation)
	}
	// Require https – plaintext http:// is unauthenticated + on-path-tamperable (the same
	// reason git:// is rejected): a MITM'd clone could plant a malicious lockfile/source the
	// SCA pipeline then parses. The egress pin limits WHERE the clone connects, not the
	// integrity of what comes back.
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return fmt.Errorf("%w: git URL must be https://", shared.ErrValidation)
	}
	// Refuse credentials embedded in the URL. A scan target must not carry a secret: credentials come
	// from a source-control connector, resolved server-side and injected via askpass, never from the
	// URL (which would otherwise land in argv and the cloned .git/config).
	if u, err := neturl.Parse(url); err != nil || u.User != nil {
		if err != nil {
			return fmt.Errorf("%w: invalid git URL", shared.ErrValidation)
		}
		return fmt.Errorf("%w: git URL must not embed credentials; configure a source-control connector instead", shared.ErrValidation)
	}
	return nil
}

// gitRefPattern allows a branch/tag name: starts alphanumeric, then word chars,
// dot, dash, slash. Blocks leading '-' (option injection) and shell/control chars.
var gitRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// validateGitRef accepts an empty ref (default branch) or a conservative branch/tag.
func validateGitRef(ref string) error {
	if ref == "" {
		return nil
	}
	if len(ref) > 255 || !gitRefPattern.MatchString(ref) {
		return fmt.Errorf("%w: invalid git ref", shared.ErrValidation)
	}
	return nil
}

// lockfileNames are dependency lockfiles whose presence indicates resolved,
// pinned versions (and thus a complete SCA result). Lowercased for matching.
var lockfileNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"bun.lock":     true,
	"gemfile.lock": true, "poetry.lock": true, "pipfile.lock": true, "uv.lock": true,
	"go.sum": true, "cargo.lock": true, "composer.lock": true, "gradle.lockfile": true,
}

// bunBinaryLockfile is the lockfile Bun wrote before 1.2. It is binary and nothing but Bun can read it,
// so it is never a resolving lockfile (the owned Bun parser reads bun.lock only). A directory that has it
// and no bun.lock reports the bun ecosystem as unresolved, so the scan says its lockfile went unread
// instead of reporting whatever else it found as if Bun's install had been read.
const bunBinaryLockfile = "bun.lockb"

var goModModuleRE = regexp.MustCompile(`(?m)^module\s+(\S+)`)

// inspectWorkspace enforces the size cap, collects recognized lockfile basenames
// (completeness signal), and collects local module identities – module paths from
// go.mod files + package.json names – which mark first-party components. Symlinks
// are not followed.
func inspectWorkspace(root string, maxBytes int64) (lockfiles, localModules, unresolvedEco []string, err error) {
	if maxBytes <= 0 {
		maxBytes = MaxWorkspaceBytes
	}
	var total int64
	seenLock := map[string]bool{}
	seenMod := map[string]bool{}
	// build manifest basename -> (ecosystem, lockfile that would resolve it)
	hasManifest := map[string]bool{} // ecosystem -> manifest present
	hasResolved := map[string]bool{} // ecosystem -> resolving lockfile present
	// A bun.lock covers the bun.lockb in its own directory, and the members of the workspace it is the
	// root of. One at the root says nothing about an unrelated package that still has only bun.lockb.
	bunBinaryDirs := map[string]bool{}
	bunTextDirs := map[string]bool{}
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable entry: skip
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		fi, e := d.Info()
		if e != nil {
			return nil
		}
		total += fi.Size()
		if total > maxBytes {
			return fmt.Errorf("%w: target exceeds the %d-byte workspace cap", shared.ErrValidation, maxBytes)
		}
		// The size cap covers the whole tree, but a lockfile or manifest inside a directory the owned
		// producer prunes (node_modules, vendor, .git, ...) is never read, so it says nothing about what
		// the scan resolved or which modules are first-party.
		if underPrunedDir(root, path) {
			return nil
		}
		base := strings.ToLower(d.Name())
		if lockfileNames[base] {
			seenLock[base] = true
		}
		// Track build systems + whether each has a resolving lockfile. A manifest with
		// no lockfile means the SBOM under-reports that ecosystem's transitive deps.
		switch base {
		case "build.gradle", "build.gradle.kts":
			hasManifest["gradle"] = true
		case "gradle.lockfile":
			hasResolved["gradle"] = true
		case "pom.xml":
			hasManifest["maven"] = true // Maven has no standard lockfile; always a resolution risk
		case bunBinaryLockfile:
			bunBinaryDirs[filepath.Dir(path)] = true
		case "bun.lock":
			bunTextDirs[filepath.Dir(path)] = true
		}
		switch base {
		case "go.mod":
			if m := readGoModule(path); m != "" {
				seenMod[m] = true
			}
		case "package.json":
			if m := readPackageName(path); m != "" {
				seenMod[m] = true
			}
		}
		return nil
	})
	if walkErr != nil {
		return nil, nil, nil, walkErr
	}
	unresolved := map[string]bool{}
	for eco := range hasManifest {
		if !hasResolved[eco] {
			unresolved[eco] = true
		}
	}
	hasBunText := func(dir string) bool { return bunTextDirs[dir] }
	for dir := range bunBinaryDirs {
		if !ownsbom.BunBinaryLockfileCovered(root, dir, hasBunText) {
			unresolved["bun"] = true
			break
		}
	}
	return sortedKeys(seenLock), sortedKeys(seenMod), sortedKeys(unresolved), nil
}

// underPrunedDir reports whether path sits below a directory the owned SBOM producer skips. The root
// itself is never pruned, so a target that is itself named vendor still scans.
func underPrunedDir(root, path string) bool {
	rel, err := filepath.Rel(root, filepath.Dir(path))
	if err != nil || rel == "." {
		return false
	}
	for _, segment := range strings.Split(rel, string(filepath.Separator)) {
		if ownsbom.SkipDir(segment) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// readGoModule extracts the `module` path from a go.mod (bounded read).
func readGoModule(path string) string {
	data, err := readCapped(path, 64<<10)
	if err != nil {
		return ""
	}
	if m := goModModuleRE.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// readPackageName extracts the top-level "name" from a package.json (bounded read).
func readPackageName(path string) string {
	data, err := readCapped(path, 256<<10)
	if err != nil {
		return ""
	}
	var pkg struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(data, &pkg) != nil {
		return ""
	}
	return strings.TrimSpace(pkg.Name)
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, max))
}

func redactCreds(s string) string { return credsRE.ReplaceAllString(s, "$1***@") }

// truncate shortens s to at most n runes (never splits a UTF-8 rune).
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
