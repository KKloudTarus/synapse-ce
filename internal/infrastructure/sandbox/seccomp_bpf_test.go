package sandbox

import (
	"encoding/binary"
	"testing"
)

// seccompData mirrors struct seccomp_data: nr, arch, instruction_pointer, args[6].
type seccompData struct {
	nr   uint32
	arch uint32
	args [6]uint64
}

func (d seccompData) bytes() []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], d.nr)
	binary.LittleEndian.PutUint32(b[4:], d.arch)
	for i, a := range d.args {
		binary.LittleEndian.PutUint64(b[16+8*i:], a)
	}
	return b
}

// runSeccompProgram interprets the cBPF subset buildSeccompProgramFor emits, the same way the
// kernel would, and returns the filter's verdict. It fails the test on an unknown opcode or a
// jump past the end so a malformed program cannot read as "allow".
func runSeccompProgram(t *testing.T, prog []byte, d seccompData) uint32 {
	t.Helper()
	if len(prog)%8 != 0 {
		t.Fatalf("program length %d is not a multiple of 8", len(prog))
	}
	data := d.bytes()
	n := len(prog) / 8
	var acc uint32
	for pc := 0; pc < n; pc++ {
		ins := prog[pc*8 : pc*8+8]
		code := binary.LittleEndian.Uint16(ins[0:])
		jt, jf := int(ins[2]), int(ins[3])
		k := binary.LittleEndian.Uint32(ins[4:])
		switch code {
		case bpfLdWAbs:
			if int(k)+4 > len(data) {
				t.Fatalf("pc %d: load offset %d out of seccomp_data", pc, k)
			}
			acc = binary.LittleEndian.Uint32(data[k:])
		case bpfAndK:
			acc &= k
		case bpfJeqK:
			if acc == k {
				pc += jt
			} else {
				pc += jf
			}
			if pc+1 >= n {
				t.Fatalf("pc %d: jump past the end of a %d-instruction program", pc, n)
			}
		case bpfRetK:
			return k
		default:
			t.Fatalf("pc %d: unexpected opcode %#x", pc, code)
		}
	}
	t.Fatalf("program fell off the end without a return")
	return 0
}

// The syscall numbers below are literals from the kernel's uapi tables so this test runs on any
// build host. seccomp_linux_test.go repeats the checks with the x/sys constants of the host arch.
func TestSeccompProgramVerdicts(t *testing.T) {
	const (
		cloneNewUser = 0x10000000
		cloneNewNS   = 0x00020000
		cloneNewNet  = 0x40000000
		cloneThread  = 0x00010000 | 0x00000100 | 0x00000800 | 0x00000200 // THREAD|VM|SIGHAND|FS
		cloneVfork   = 0x00004000 | 0x00000100 | 17                      // VFORK|VM|SIGCHLD
	)
	arches := []struct {
		name    string
		arch    seccompArch
		foreign uint32
		allowed []int
		denied  []int // ptrace, bpf, mount, setns, unshare on this arch
	}{
		{
			name:    "amd64",
			arch:    seccompArch{auditArch: auditArchX8664, clone: 56, clone3: 435},
			foreign: auditArchAArch64,
			allowed: []int{0, 1, 257, 39}, // read, write, openat, getpid
			denied:  []int{101, 321, 165, 308, 272},
		},
		{
			name:    "arm64",
			arch:    seccompArch{auditArch: auditArchAArch64, clone: 220, clone3: 435},
			foreign: 0x40000028,             // AUDIT_ARCH_ARM, the AArch32 compat entry
			allowed: []int{63, 64, 56, 172}, // read, write, openat, getpid
			denied:  []int{117, 280, 40, 268, 97},
		},
	}
	for _, a := range arches {
		t.Run(a.name, func(t *testing.T) {
			prog := buildSeccompProgramFor(a.arch, a.allowed)
			cases := []struct {
				name string
				d    seccompData
				want uint32
			}{
				{"foreign arch is killed", seccompData{nr: uint32(a.allowed[0]), arch: a.foreign}, seccompRetKillProcess},
				{"unknown arch is killed", seccompData{nr: 0, arch: 0}, seccompRetKillProcess},
				{"x32-style number is denied", seccompData{nr: 0x40000000 | uint32(a.allowed[0]), arch: a.arch.auditArch}, seccompRetErrnoEPERM},
				{"x32-style clone is denied", seccompData{nr: 0x40000000 | uint32(a.arch.clone), arch: a.arch.auditArch}, seccompRetErrnoEPERM},
				{"clone3 gets ENOSYS", seccompData{nr: uint32(a.arch.clone3), arch: a.arch.auditArch}, seccompRetErrnoENOSYS},
				{"thread clone is allowed", seccompData{nr: uint32(a.arch.clone), arch: a.arch.auditArch, args: [6]uint64{cloneThread}}, seccompRetAllow},
				{"vfork-shaped clone is allowed", seccompData{nr: uint32(a.arch.clone), arch: a.arch.auditArch, args: [6]uint64{cloneVfork}}, seccompRetAllow},
				{"clone NEWUSER is denied", seccompData{nr: uint32(a.arch.clone), arch: a.arch.auditArch, args: [6]uint64{cloneNewUser | 17}}, seccompRetErrnoEPERM},
				{"clone NEWNS is denied", seccompData{nr: uint32(a.arch.clone), arch: a.arch.auditArch, args: [6]uint64{cloneNewNS}}, seccompRetErrnoEPERM},
				{"clone NEWNET is denied", seccompData{nr: uint32(a.arch.clone), arch: a.arch.auditArch, args: [6]uint64{cloneNewNet}}, seccompRetErrnoEPERM},
				{"unlisted number is denied", seccompData{nr: 0xFFFF, arch: a.arch.auditArch}, seccompRetErrnoEPERM},
			}
			for _, nr := range a.allowed {
				cases = append(cases, struct {
					name string
					d    seccompData
					want uint32
				}{"allowlisted", seccompData{nr: uint32(nr), arch: a.arch.auditArch}, seccompRetAllow})
			}
			for _, nr := range a.denied {
				cases = append(cases, struct {
					name string
					d    seccompData
					want uint32
				}{"dangerous", seccompData{nr: uint32(nr), arch: a.arch.auditArch}, seccompRetErrnoEPERM})
			}
			for _, c := range cases {
				if got := runSeccompProgram(t, prog, c.d); got != c.want {
					t.Errorf("%s (nr=%d arch=%#x): verdict %#x, want %#x", c.name, c.d.nr, c.d.arch, got, c.want)
				}
			}
		})
	}
}

func TestSeccompAuditArchConstants(t *testing.T) {
	// From include/uapi/linux/audit.h: EM_X86_64 (62) and EM_AARCH64 (183), each OR'd with
	// __AUDIT_ARCH_64BIT (0x80000000) and __AUDIT_ARCH_LE (0x40000000).
	if want := uint32(0x80000000 | 0x40000000 | 62); auditArchX8664 != want {
		t.Errorf("auditArchX8664 = %#x, want %#x", auditArchX8664, want)
	}
	if want := uint32(0x80000000 | 0x40000000 | 183); auditArchAArch64 != want {
		t.Errorf("auditArchAArch64 = %#x, want %#x", auditArchAArch64, want)
	}
}
