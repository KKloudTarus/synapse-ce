// Package anchore starts Anchore command-line tools away from the scanned folder. They load a file such as
// .syft.yaml or .grype.yaml from their working folder, so that folder must be an empty one that Synapse made.
package anchore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// WorkFolder makes the empty folder to start a tool in. The path is absolute, also when the folder for temporary
// files is a relative one. The caller removes it.
func WorkFolder(app string) (string, error) {
	base, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", fmt.Errorf("resolve temporary folder: %w", err)
	}
	dir, err := os.MkdirTemp(base, "synapse-"+app+"-")
	if err != nil {
		return "", fmt.Errorf("create %s working folder: %w", app, err)
	}
	return dir, nil
}

// Run starts bin, a tool named app such as "grype", in dir, which comes from WorkFolder. The operator's own
// configuration still applies, except for files inside the folder scanned; scanned may be empty. The entries of env
// win over the operator's settings.
func Run(ctx context.Context, app, bin, dir, scanned string, env []string, args ...string) (ports.ToolResult, error) {
	bin, err := exec.LookPath(bin)
	if err != nil {
		return ports.ToolResult{}, err
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return ports.ToolResult{}, err
	}
	config, err := operatorConfig(ctx, app, bin, dir, scanned, env)
	if err != nil {
		return ports.ToolResult{}, err
	}
	return start(ctx, bin, dir, append([]string{config}, env...), args...)
}

func start(ctx context.Context, bin, dir string, env []string, args ...string) (ports.ToolResult, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- argv only, no shell
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PWD="+dir)
	if !filepath.IsAbs(os.TempDir()) { // a relative path means another folder once the tool starts in dir
		cmd.Env = append(cmd.Env, "TMPDIR="+filepath.Dir(dir))
	}
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 3 * time.Second
	err := cmd.Run()
	return ports.ToolResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, err
}

// operatorConfig returns the entry that names the operator's configuration files, without those that lie inside the
// scanned folder. It always names a file, an empty one if need be: a tool that searches by itself would load a file
// that appears after this check.
func operatorConfig(ctx context.Context, app, bin, dir, scanned string, env []string) (string, error) {
	variable := strings.ToUpper(app) + "_CONFIG"
	var keep []string
	if named := os.Getenv(variable); strings.TrimSpace(named) != "" {
		for _, file := range strings.Split(named, ",") {
			if file = strings.TrimSpace(file); file == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(file, "~"); ok {
				home, err := os.UserHomeDir()
				if err != nil {
					return "", fmt.Errorf("resolve %s configuration: %w", app, err)
				}
				file = home + rest
			}
			file, err := filepath.Abs(file)
			if err != nil {
				return "", fmt.Errorf("resolve %s configuration: %w", app, err)
			}
			if !insideFolder(file, scanned) {
				keep = append(keep, file)
			}
		}
	} else {
		// Only the tool knows the locations for each platform. One that cannot list them gets the empty file.
		locations, err := start(ctx, bin, dir, env, "config", "locations", "--all")
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err == nil {
			for file := range strings.Lines(string(locations.Stdout)) {
				file = strings.TrimSpace(file)
				if info, err := os.Stat(file); filepath.IsAbs(file) && err == nil && !info.IsDir() && !insideFolder(file, scanned) {
					keep = append(keep, file)
				}
			}
		}
	}
	if len(keep) == 0 {
		empty := filepath.Join(dir, "empty.yaml")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			return "", fmt.Errorf("write empty %s configuration: %w", app, err)
		}
		keep = []string{empty}
	}
	return variable + "=" + strings.Join(keep, ","), nil
}

// insideFolder reports whether path, or any step of the links it goes through, lies in folder. It compares files, not
// names, so links and letter case do not matter. A chain of links that is too long to follow counts as inside.
func insideFolder(path, folder string) bool {
	root, err := os.Stat(folder)
	if err != nil {
		return false
	}
	for range 255 {
		for p := path; ; p = filepath.Dir(p) {
			if info, err := os.Stat(p); err == nil && os.SameFile(info, root) {
				return true
			}
			if filepath.Dir(p) == p {
				break
			}
		}
		next, linked, err := followFirstLink(path)
		if err != nil {
			return !errors.Is(err, fs.ErrNotExist)
		}
		if !linked {
			return false
		}
		path = next
	}
	return true
}

// followFirstLink replaces the first link in an absolute path by its target.
func followFirstLink(path string) (string, bool, error) {
	volume := filepath.VolumeName(path)
	current := volume + string(filepath.Separator)
	parts := strings.Split(strings.Trim(path[len(volume):], string(filepath.Separator)), string(filepath.Separator))
	for i, part := range parts {
		next := filepath.Join(current, part)
		info, err := os.Lstat(next)
		if err != nil {
			return "", false, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(next)
			if err != nil {
				return "", false, err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(current, target)
			}
			return filepath.Join(append([]string{target}, parts[i+1:]...)...), true, nil
		}
		current = next
	}
	return path, false, nil
}
