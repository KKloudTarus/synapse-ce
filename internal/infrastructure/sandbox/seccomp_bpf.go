// seccomp_bpf.go compiles a seccomp allowlist into the raw cBPF program bubblewrap loads via
// `--seccomp <fd>` (F1). It is pure and carries no build tag, so the program shape is unit
// tested on every platform, including the arm64 variant on an amd64 build host. The
// per-architecture allowlists live in seccomp_linux_<arch>.go.
package sandbox

import (
	"bytes"
	"encoding/binary"
)

// seccomp BPF return actions + classic-BPF opcodes (no extra dep; we control jump offsets).
const (
	seccompRetAllow       = 0x7FFF0000
	seccompRetErrnoEPERM  = 0x00050000 | 1  // SECCOMP_RET_ERRNO | EPERM
	seccompRetErrnoENOSYS = 0x00050000 | 38 // SECCOMP_RET_ERRNO | ENOSYS (forces glibc clone3→clone fallback)
	seccompRetKillProcess = 0x80000000

	auditArchX8664   = 0xC000003E // AUDIT_ARCH_X86_64
	auditArchAArch64 = 0xC00000B7 // AUDIT_ARCH_AARCH64

	bpfLdWAbs = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfAndK   = 0x54 // BPF_ALU | BPF_AND | BPF_K
	bpfRetK   = 0x06 // BPF_RET | BPF_K

	seccompDataNROff   = 0          // offset of seccomp_data.nr
	seccompDataArchOff = 4          // offset of seccomp_data.arch
	seccompDataArg0Off = 16         // offset of seccomp_data.args[0] (low 32 bits on little-endian x86-64 and arm64)
	cloneNewNamespaces = 0x7E020000 // CLONE_NEW{NS,CGROUP,UTS,IPC,USER,PID,NET} OR-mask
)

// seccompArch names the audit architecture a filter accepts and the two syscall numbers the
// program treats specially. Both supported architectures pass clone flags in args[0].
type seccompArch struct {
	auditArch uint32
	clone     int
	clone3    int
}

// buildSeccompProgramFor emits the raw cBPF program bytes (native little-endian struct
// sock_filter, the format bwrap's --seccomp fd expects) for one architecture: KILL on a
// foreign audit arch, ENOSYS for clone3, clone allowed only without CLONE_NEW* flags, ALLOW for
// each allowlisted number, and EPERM for everything else.
func buildSeccompProgramFor(arch seccompArch, allow []int) []byte {
	var b bytes.Buffer
	emit := func(code uint16, jt, jf uint8, k uint32) {
		_ = binary.Write(&b, binary.LittleEndian, code)
		b.WriteByte(jt)
		b.WriteByte(jf)
		_ = binary.Write(&b, binary.LittleEndian, k)
	}
	// Validate architecture: a foreign-arch syscall (i386 on amd64, AArch32 compat on arm64) is
	// KILLED, not just denied, because its syscall numbers mean different calls. x32 reports
	// AUDIT_ARCH_X86_64 with nr|0x40000000, passes this check, matches no exact-number entry
	// below, and gets the default EPERM.
	emit(bpfLdWAbs, 0, 0, seccompDataArchOff)
	emit(bpfJeqK, 1, 0, arch.auditArch) // arch matches ? skip the kill: fall through
	emit(bpfRetK, 0, 0, seccompRetKillProcess)
	emit(bpfLdWAbs, 0, 0, seccompDataNROff) // accumulator = syscall nr

	// clone3 (struct-arg → un-filterable in cBPF): return ENOSYS so glibc falls back to the
	// legacy clone, which IS flag-filtered below. (Go's runtime uses clone directly.)
	emit(bpfJeqK, 0, 1, uint32(arch.clone3)) // nr==clone3 ? fall to ENOSYS: skip
	emit(bpfRetK, 0, 0, seccompRetErrnoENOSYS)

	// clone: ALLOW only when no CLONE_NEW* namespace flag is set – blocks a tool from
	// creating a nested user/mount/net/etc. namespace (the demonstrated nested-userns
	// escape-surface). Go/glibc thread creation sets none of these flags, so it is allowed.
	emit(bpfJeqK, 0, 5, uint32(arch.clone))   // nr==clone ? fall into the 5-instr check: skip past it
	emit(bpfLdWAbs, 0, 0, seccompDataArg0Off) // accumulator = clone flags (args[0] low word)
	emit(bpfAndK, 0, 0, cloneNewNamespaces)   // mask the CLONE_NEW* bits
	emit(bpfJeqK, 0, 1, 0)                    // (flags & NEW*)==0 ? fall to ALLOW: skip to DENY
	emit(bpfRetK, 0, 0, seccompRetAllow)      // no namespace flag → allow (normal thread clone)
	emit(bpfRetK, 0, 0, seccompRetErrnoEPERM) // CLONE_NEW* requested → deny

	// Flat allowlist (2 instrs each, jumps of 0/1 so offsets never overflow u8 jt/jf).
	for _, nr := range allow {
		emit(bpfJeqK, 0, 1, uint32(nr)) // nr == X ? fall to ALLOW: skip it
		emit(bpfRetK, 0, 0, seccompRetAllow)
	}
	emit(bpfRetK, 0, 0, seccompRetErrnoEPERM) // default: deny with EPERM
	return b.Bytes()
}
