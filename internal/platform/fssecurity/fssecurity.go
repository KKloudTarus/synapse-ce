// Package fssecurity checks effective filesystem access and platform permission guarantees.
package fssecurity

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
)

// UnixModeEnforced reports whether Unix permission bits provide a real access-control guarantee.
// Windows os.Chmod only toggles a read-only attribute, so callers must rely on directory ACLs there.
func UnixModeEnforced() bool { return runtime.GOOS != "windows" }

// CheckDirectorySearch asks the kernel to resolve a child of dir. Listing a directory only
// requires read access on Unix. Looking up "." inside it also requires search access,
// even when there are no files to visit. filepath.Join would remove the final dot.
func CheckDirectorySearch(dir string) error {
	_, err := os.Stat(dir + string(os.PathSeparator) + ".")
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err // callers supply the relative path or the scan-root context
	}
	return err
}

// OpenWalkFile confines a regular-file open to root and verifies the identity supplied by
// the walk. O_NONBLOCK keeps a concurrent replacement with a FIFO from stalling the walk.
func OpenWalkFile(root *os.Root, rel string, expected fs.FileInfo) (*os.File, error) {
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && os.SameFile(expected, info) {
		return f, nil
	}
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	return nil, fs.ErrInvalid
}
