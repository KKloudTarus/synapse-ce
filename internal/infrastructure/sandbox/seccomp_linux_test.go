//go:build linux && (amd64 || arm64)

package sandbox

import (
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNativeSeccompPolicy checks the filter this binary actually ships with: the arch
// constant, the clone numbers, the allowlist verdicts and the dangerous-syscall denials, all
// against golang.org/x/sys/unix for the build architecture.
func TestNativeSeccompPolicy(t *testing.T) {
	wantArch := map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}[runtime.GOARCH]
	if nativeSeccompArch.auditArch != wantArch {
		t.Fatalf("native audit arch %#x, want %#x for %s", nativeSeccompArch.auditArch, wantArch, runtime.GOARCH)
	}
	if nativeSeccompArch.clone != unix.SYS_CLONE || nativeSeccompArch.clone3 != unix.SYS_CLONE3 {
		t.Fatalf("native clone numbers %d/%d, want %d/%d", nativeSeccompArch.clone, nativeSeccompArch.clone3, unix.SYS_CLONE, unix.SYS_CLONE3)
	}

	seen := map[int]bool{}
	for _, nr := range seccompAllow {
		if seen[nr] {
			t.Errorf("syscall %d is listed twice", nr)
		}
		seen[nr] = true
		if nr == unix.SYS_CLONE || nr == unix.SYS_CLONE3 {
			t.Errorf("syscall %d must go through the clone flag check, not the flat allowlist", nr)
		}
	}

	prog := buildSeccompProgram()
	if n := len(prog) / 8; n > 4096 { // BPF_MAXINSNS
		t.Fatalf("program has %d instructions, the kernel limit is 4096", n)
	}
	for _, nr := range seccompAllow {
		if got := runSeccompProgram(t, prog, seccompData{nr: uint32(nr), arch: wantArch}); got != seccompRetAllow {
			t.Errorf("allowlisted syscall %d: verdict %#x", nr, got)
		}
	}
	denied := map[string]int{
		"ptrace": unix.SYS_PTRACE, "process_vm_readv": unix.SYS_PROCESS_VM_READV,
		"process_vm_writev": unix.SYS_PROCESS_VM_WRITEV, "bpf": unix.SYS_BPF,
		"keyctl": unix.SYS_KEYCTL, "add_key": unix.SYS_ADD_KEY, "request_key": unix.SYS_REQUEST_KEY,
		"userfaultfd": unix.SYS_USERFAULTFD, "unshare": unix.SYS_UNSHARE, "setns": unix.SYS_SETNS,
		"mount": unix.SYS_MOUNT, "umount2": unix.SYS_UMOUNT2, "pivot_root": unix.SYS_PIVOT_ROOT,
		"chroot": unix.SYS_CHROOT, "kexec_load": unix.SYS_KEXEC_LOAD,
		"kexec_file_load": unix.SYS_KEXEC_FILE_LOAD, "init_module": unix.SYS_INIT_MODULE,
		"finit_module": unix.SYS_FINIT_MODULE, "delete_module": unix.SYS_DELETE_MODULE,
		"perf_event_open": unix.SYS_PERF_EVENT_OPEN, "io_uring_setup": unix.SYS_IO_URING_SETUP,
		"io_uring_enter": unix.SYS_IO_URING_ENTER, "io_uring_register": unix.SYS_IO_URING_REGISTER,
		"reboot": unix.SYS_REBOOT, "swapon": unix.SYS_SWAPON, "swapoff": unix.SYS_SWAPOFF,
		"clock_settime": unix.SYS_CLOCK_SETTIME, "settimeofday": unix.SYS_SETTIMEOFDAY,
		"sethostname": unix.SYS_SETHOSTNAME, "setdomainname": unix.SYS_SETDOMAINNAME,
		"open_by_handle_at": unix.SYS_OPEN_BY_HANDLE_AT, "fsopen": unix.SYS_FSOPEN,
		"move_mount": unix.SYS_MOVE_MOUNT, "setuid": unix.SYS_SETUID, "setgid": unix.SYS_SETGID,
		"capset": unix.SYS_CAPSET, "seccomp": unix.SYS_SECCOMP,
	}
	for name, nr := range denied {
		if got := runSeccompProgram(t, prog, seccompData{nr: uint32(nr), arch: wantArch}); got != seccompRetErrnoEPERM {
			t.Errorf("%s (%d): verdict %#x, want EPERM", name, nr, got)
		}
	}
}
