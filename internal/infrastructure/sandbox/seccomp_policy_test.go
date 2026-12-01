package sandbox

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// arm64LegacyReplacements is every amd64-allowlisted syscall that the arm64 generic table does
// not have, mapped to the arm64 syscalls that libc and the Go runtime call instead. An empty
// list means no replacement is needed: arch_prctl sets x86 TLS, and arm64 vfork is a clone the
// clone flag check already admits.
var arm64LegacyReplacements = map[string][]string{
	"SYS_ACCESS": {"SYS_FACCESSAT", "SYS_FACCESSAT2"}, "SYS_ALARM": {"SYS_SETITIMER"},
	"SYS_ARCH_PRCTL": {}, "SYS_CHMOD": {"SYS_FCHMODAT"}, "SYS_CHOWN": {"SYS_FCHOWNAT"},
	"SYS_CREAT": {"SYS_OPENAT"}, "SYS_DUP2": {"SYS_DUP3"}, "SYS_EPOLL_CREATE": {"SYS_EPOLL_CREATE1"},
	"SYS_EPOLL_WAIT": {"SYS_EPOLL_PWAIT"}, "SYS_EVENTFD": {"SYS_EVENTFD2"},
	"SYS_FUTIMESAT": {"SYS_UTIMENSAT"}, "SYS_GETDENTS": {"SYS_GETDENTS64"},
	"SYS_GETPGRP": {"SYS_GETPGID"}, "SYS_INOTIFY_INIT": {"SYS_INOTIFY_INIT1"},
	"SYS_LCHOWN": {"SYS_FCHOWNAT"}, "SYS_LINK": {"SYS_LINKAT"}, "SYS_LSTAT": {"SYS_NEWFSTATAT"},
	"SYS_MKDIR": {"SYS_MKDIRAT"}, "SYS_OPEN": {"SYS_OPENAT"}, "SYS_PAUSE": {"SYS_PPOLL", "SYS_RT_SIGSUSPEND"},
	"SYS_PIPE": {"SYS_PIPE2"}, "SYS_POLL": {"SYS_PPOLL"}, "SYS_READLINK": {"SYS_READLINKAT"},
	"SYS_RENAME": {"SYS_RENAMEAT", "SYS_RENAMEAT2"}, "SYS_RMDIR": {"SYS_UNLINKAT"},
	"SYS_SELECT": {"SYS_PSELECT6"}, "SYS_SIGNALFD": {"SYS_SIGNALFD4"},
	"SYS_STAT": {"SYS_NEWFSTATAT", "SYS_STATX"}, "SYS_SYMLINK": {"SYS_SYMLINKAT"},
	"SYS_TIME": {"SYS_CLOCK_GETTIME"}, "SYS_UNLINK": {"SYS_UNLINKAT"},
	"SYS_UTIME": {"SYS_UTIMENSAT"}, "SYS_UTIMES": {"SYS_UTIMENSAT"}, "SYS_VFORK": {},
}

// neverAllowed are the syscalls whose omission is the point of the filter. clone and clone3 are
// here too because they must reach the flag check, never the flat allowlist.
var neverAllowed = []string{
	"SYS_PTRACE", "SYS_PROCESS_VM_READV", "SYS_PROCESS_VM_WRITEV", "SYS_BPF", "SYS_KEYCTL",
	"SYS_ADD_KEY", "SYS_REQUEST_KEY", "SYS_USERFAULTFD", "SYS_UNSHARE", "SYS_SETNS", "SYS_MOUNT",
	"SYS_UMOUNT2", "SYS_PIVOT_ROOT", "SYS_CHROOT", "SYS_KEXEC_LOAD", "SYS_KEXEC_FILE_LOAD",
	"SYS_INIT_MODULE", "SYS_FINIT_MODULE", "SYS_DELETE_MODULE", "SYS_PERF_EVENT_OPEN",
	"SYS_IO_URING_SETUP", "SYS_IO_URING_ENTER", "SYS_IO_URING_REGISTER", "SYS_REBOOT",
	"SYS_SWAPON", "SYS_SWAPOFF", "SYS_MODIFY_LDT", "SYS_IOPL", "SYS_IOPERM", "SYS_CLOCK_SETTIME",
	"SYS_SETTIMEOFDAY", "SYS_SETHOSTNAME", "SYS_SETDOMAINNAME", "SYS_OPEN_BY_HANDLE_AT",
	"SYS_FSOPEN", "SYS_FSMOUNT", "SYS_MOVE_MOUNT", "SYS_OPEN_TREE", "SYS_SETUID", "SYS_SETGID",
	"SYS_SETREUID", "SYS_SETREGID", "SYS_SETRESUID", "SYS_SETRESGID", "SYS_CAPSET",
	"SYS_SECCOMP", "SYS_CLONE", "SYS_CLONE3",
}

// allowlistNames parses one seccomp_linux_<arch>.go file and returns the unix.SYS_* names in its
// seccompAllow literal. Parsing the source lets an amd64 host check the arm64 list, which the Go
// compiler only type-checks under GOARCH=arm64.
func allowlistNames(t *testing.T, file string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	var names []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "seccompAllow" {
			return true
		}
		lit := vs.Values[0].(*ast.CompositeLit)
		for _, e := range lit.Elts {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok || sel.X.(*ast.Ident).Name != "unix" {
				t.Fatalf("%s: allowlist entry %T is not a unix.SYS_* constant", file, e)
			}
			names = append(names, sel.Sel.Name)
		}
		return false
	})
	if len(names) == 0 {
		t.Fatalf("%s: no seccompAllow entries found", file)
	}
	return names
}

func toSet(t *testing.T, label string, names []string) map[string]bool {
	t.Helper()
	s := map[string]bool{}
	for _, n := range names {
		if s[n] {
			t.Errorf("%s: %s is listed twice", label, n)
		}
		s[n] = true
	}
	return s
}

// TestSeccompArm64MatchesAmd64 enforces that the arm64 allowlist is the amd64 allowlist with
// exactly the legacy syscalls arm64 lacks removed, that every removal has its replacement
// allowed, that nothing is added, and that neither list allows a syscall the filter exists to
// deny.
func TestSeccompArm64MatchesAmd64(t *testing.T) {
	amd := toSet(t, "amd64", allowlistNames(t, "seccomp_linux_amd64.go"))
	arm := toSet(t, "arm64", allowlistNames(t, "seccomp_linux_arm64.go"))

	for n := range arm {
		if !amd[n] {
			t.Errorf("arm64 allows %s, which amd64 does not: the arm64 policy must not be wider", n)
		}
	}
	var missing []string
	for n := range amd {
		if arm[n] {
			continue
		}
		repl, ok := arm64LegacyReplacements[n]
		if !ok {
			missing = append(missing, n)
			continue
		}
		for _, r := range repl {
			if !arm[r] {
				t.Errorf("amd64 %s maps to arm64 %s, which the arm64 list does not allow", n, r)
			}
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("amd64 allows %v but arm64 neither allows them nor documents a replacement", missing)
	}
	for n := range arm64LegacyReplacements {
		if !amd[n] {
			t.Errorf("replacement table names %s, which amd64 does not allow; drop the stale entry", n)
		}
		if arm[n] {
			t.Errorf("replacement table names %s, which arm64 lists directly; drop the stale entry", n)
		}
	}
	for _, n := range neverAllowed {
		if amd[n] {
			t.Errorf("amd64 allowlist contains %s", n)
		}
		if arm[n] {
			t.Errorf("arm64 allowlist contains %s", n)
		}
	}
}

// TestSeccompArm64NamesExistInXSys checks every arm64 allowlist name and every legacy name
// against the golang.org/x/sys linux/arm64 table: the allowlist names must exist there, and
// the legacy names must not (otherwise arm64 has the call and the list silently dropped it).
func TestSeccompArm64NamesExistInXSys(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH; GOARCH=arm64 go vet covers the names at compile time")
	}
	out, err := exec.Command(goBin, "list", "-m", "-f", "{{.Dir}}", "golang.org/x/sys").Output()
	if err != nil {
		t.Skipf("locate golang.org/x/sys: %v", err)
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(out)), "unix", "zsysnum_linux_arm64.go"))
	if err != nil {
		t.Skipf("read x/sys arm64 table: %v", err)
	}
	table := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(SYS_[A-Z0-9_]+)\s*=`).FindAllStringSubmatch(string(src), -1) {
		table[m[1]] = true
	}
	for _, n := range allowlistNames(t, "seccomp_linux_arm64.go") {
		if !table[n] {
			t.Errorf("arm64 allowlist names %s, which golang.org/x/sys has no linux/arm64 number for", n)
		}
	}
	for n := range arm64LegacyReplacements {
		if table[n] {
			t.Errorf("%s exists on linux/arm64; allow it in seccomp_linux_arm64.go instead of mapping it away", n)
		}
	}
}

// TestSeccompNativeArchDeclarations parses each per-arch file's nativeSeccompArch literal. The
// arm64 value only compiles under GOARCH=arm64, so without this an amd64 host would accept an arm64
// file that swapped clone and clone3 (sending clone3's struct pointer through the flag check) or
// named the wrong audit arch.
func TestSeccompNativeArchDeclarations(t *testing.T) {
	want := map[string]map[string]string{
		"seccomp_linux_amd64.go": {"auditArch": "auditArchX8664", "clone": "unix.SYS_CLONE", "clone3": "unix.SYS_CLONE3"},
		"seccomp_linux_arm64.go": {"auditArch": "auditArchAArch64", "clone": "unix.SYS_CLONE", "clone3": "unix.SYS_CLONE3"},
	}
	for file, fields := range want {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		got := map[string]string{}
		ast.Inspect(f, func(n ast.Node) bool {
			vs, ok := n.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "nativeSeccompArch" {
				return true
			}
			for _, e := range vs.Values[0].(*ast.CompositeLit).Elts {
				kv := e.(*ast.KeyValueExpr)
				var val string
				switch v := kv.Value.(type) {
				case *ast.Ident:
					val = v.Name
				case *ast.SelectorExpr:
					val = v.X.(*ast.Ident).Name + "." + v.Sel.Name
				}
				got[kv.Key.(*ast.Ident).Name] = val
			}
			return false
		})
		for k, v := range fields {
			if got[k] != v {
				t.Errorf("%s: nativeSeccompArch.%s = %q, want %q", file, k, got[k], v)
			}
		}
		if len(got) != len(fields) {
			t.Errorf("%s: nativeSeccompArch has fields %v, want exactly %v", file, got, fields)
		}
	}
}
