//go:build !windows

package fleetclient

import (
	"errors"
	"os"
	"syscall"
)

func replaceStateFile(from, to string) error {
	return os.Rename(from, to)
}

func lockCredentialFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func syncStateDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
