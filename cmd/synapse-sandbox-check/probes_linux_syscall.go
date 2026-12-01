//go:build linux && (amd64 || arm64)

package main

import "syscall"

// syscallPtrace issues ptrace(2) by its native number (101 on amd64, 117 on arm64). Both
// architectures have a seccomp filter that leaves ptrace off the allowlist.
func syscallPtrace() (uintptr, uintptr, syscall.Errno) {
	return syscall.Syscall(syscall.SYS_PTRACE, 0, 0, 0)
}
