//go:build linux && arm64

// seccomp_linux_arm64.go is the arm64 twin of seccomp_linux_amd64.go. The posture is the
// same: DEFAULT-DENY with EPERM, KILL on a foreign audit arch (AArch32 compat syscalls
// arrive as AUDIT_ARCH_ARM and die), clone3 answered with ENOSYS, clone flag-filtered against
// CLONE_NEW*, and the same deliberate omissions (ptrace, process_vm_*, bpf, keyctl, add_key,
// request_key, userfaultfd, unshare, setns, mount, umount2, pivot_root, kexec_*, *_module,
// perf_event_open, io_uring_*, reboot, swapon/off, clock_settime, settimeofday, sethostname,
// chroot).
//
// The list is the amd64 list minus the syscalls the arm64 generic table never had. arm64
// has no legacy path- or fd-shaped entry points; libc and the Go runtime call the *at or
// newer form, which both lists already allow:
//
//	open, creat           -> openat          stat, lstat        -> newfstatat, statx
//	access                -> faccessat(2)    readlink           -> readlinkat
//	mkdir                 -> mkdirat         rmdir, unlink      -> unlinkat
//	rename                -> renameat(2)     link, symlink      -> linkat, symlinkat
//	chmod                 -> fchmodat        chown, lchown      -> fchownat
//	utime, utimes,        -> utimensat       getdents           -> getdents64
//	futimesat
//	pipe                  -> pipe2           dup2               -> dup3
//	poll                  -> ppoll           select             -> pselect6
//	epoll_create          -> epoll_create1   epoll_wait         -> epoll_pwait
//	eventfd               -> eventfd2        signalfd           -> signalfd4
//	inotify_init          -> inotify_init1   pause              -> ppoll, rt_sigsuspend
//	getpgrp               -> getpgid         time               -> clock_gettime
//	alarm                 -> setitimer       vfork              -> clone(CLONE_VM|CLONE_VFORK)
//	arch_prctl            -> none (TLS lives in TPIDR_EL0, set without a syscall)
//
// glibc's vfork() on arm64 is clone(CLONE_VM|CLONE_VFORK|SIGCHLD), which carries no CLONE_NEW*
// bit and so passes the clone check, the same outcome the explicit vfork entry gives on amd64.
// seccomp_policy_test.go enforces this mapping against the amd64 list.
package sandbox

import "golang.org/x/sys/unix"

// nativeSeccompArch is the audit arch and the clone numbers the arm64 filter checks.
var nativeSeccompArch = seccompArch{auditArch: auditArchAArch64, clone: unix.SYS_CLONE, clone3: unix.SYS_CLONE3}

// seccompAllow is the syscall allowlist (arm64). Same curation as amd64: every omission is
// a deliberate deny.
var seccompAllow = []int{
	// file + descriptor I/O
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_OPENAT, unix.SYS_OPENAT2,
	unix.SYS_CLOSE, unix.SYS_CLOSE_RANGE, unix.SYS_LSEEK, unix.SYS_PREAD64, unix.SYS_PWRITE64,
	unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PIPE2, unix.SYS_DUP,
	unix.SYS_DUP3, unix.SYS_FCNTL, unix.SYS_FLOCK, unix.SYS_FSYNC, unix.SYS_FDATASYNC,
	unix.SYS_FTRUNCATE, unix.SYS_TRUNCATE, unix.SYS_FALLOCATE, unix.SYS_SENDFILE,
	unix.SYS_COPY_FILE_RANGE, unix.SYS_SPLICE, unix.SYS_TEE, unix.SYS_SYNC, unix.SYS_SYNCFS,
	unix.SYS_FADVISE64, unix.SYS_READAHEAD,
	// stat / metadata
	unix.SYS_FSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX,
	unix.SYS_STATFS, unix.SYS_FSTATFS, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
	unix.SYS_GETDENTS64, unix.SYS_GETCWD, unix.SYS_READLINKAT,
	// directory / link mutation (within the writable workdir)
	unix.SYS_CHDIR, unix.SYS_FCHDIR, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2,
	unix.SYS_MKDIRAT, unix.SYS_LINKAT,
	unix.SYS_UNLINKAT, unix.SYS_SYMLINKAT,
	unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHOWN,
	unix.SYS_FCHOWNAT, unix.SYS_UMASK,
	unix.SYS_UTIMENSAT,
	// memory
	unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MREMAP, unix.SYS_MSYNC,
	unix.SYS_MINCORE, unix.SYS_MADVISE, unix.SYS_BRK, unix.SYS_MLOCK, unix.SYS_MUNLOCK,
	// signals
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_RT_SIGPENDING,
	unix.SYS_RT_SIGTIMEDWAIT, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_SIGSUSPEND, unix.SYS_SIGALTSTACK,
	unix.SYS_KILL, unix.SYS_TGKILL, unix.SYS_TKILL,
	// process lifecycle / threads – clone + clone3 are handled in buildSeccompProgramFor
	// (flag-filtered to block CLONE_NEW*), NOT listed here. vfork has no arm64 entry; see above.
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_EXIT,
	unix.SYS_EXIT_GROUP, unix.SYS_WAIT4, unix.SYS_WAITID, unix.SYS_SET_TID_ADDRESS,
	unix.SYS_SET_ROBUST_LIST, unix.SYS_GET_ROBUST_LIST, unix.SYS_RSEQ, unix.SYS_GETPID,
	unix.SYS_GETPPID, unix.SYS_GETTID, unix.SYS_GETPGID, unix.SYS_SETPGID,
	unix.SYS_SETSID, unix.SYS_GETSID, unix.SYS_PRCTL, unix.SYS_RESTART_SYSCALL,
	// scheduling / time
	unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_SCHED_SETAFFINITY,
	unix.SYS_SCHED_GETPARAM, unix.SYS_SCHED_GETSCHEDULER, unix.SYS_SCHED_GET_PRIORITY_MAX,
	unix.SYS_SCHED_GET_PRIORITY_MIN, unix.SYS_GETPRIORITY, unix.SYS_SETPRIORITY,
	unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_GETRES,
	unix.SYS_GETTIMEOFDAY, unix.SYS_TIMES, unix.SYS_GETITIMER, unix.SYS_SETITIMER,
	// futex / polling / events
	unix.SYS_FUTEX, unix.SYS_FUTEX_WAITV, unix.SYS_PPOLL,
	unix.SYS_PSELECT6, unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL,
	unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2,
	unix.SYS_EVENTFD2, unix.SYS_SIGNALFD4, unix.SYS_TIMERFD_CREATE,
	unix.SYS_TIMERFD_SETTIME, unix.SYS_TIMERFD_GETTIME,
	// POSIX per-process timers; GNU timeout needs timer_create (see the amd64 note). alarm has
	// no arm64 entry and glibc implements it with setitimer, allowed above.
	unix.SYS_TIMER_CREATE, unix.SYS_TIMER_SETTIME, unix.SYS_TIMER_GETTIME,
	unix.SYS_TIMER_DELETE, unix.SYS_TIMER_GETOVERRUN,
	// network (TCP/UDP – NOT raw; AF_PACKET blocked by dropping CAP_NET_RAW)
	unix.SYS_SOCKET, unix.SYS_CONNECT, unix.SYS_ACCEPT, unix.SYS_ACCEPT4, unix.SYS_BIND,
	unix.SYS_LISTEN, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, unix.SYS_SOCKETPAIR,
	unix.SYS_SETSOCKOPT, unix.SYS_GETSOCKOPT, unix.SYS_SENDTO, unix.SYS_RECVFROM,
	unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG, unix.SYS_SHUTDOWN,
	// identity / limits / info
	unix.SYS_GETUID, unix.SYS_GETGID, unix.SYS_GETEUID, unix.SYS_GETEGID, unix.SYS_GETGROUPS,
	unix.SYS_GETRESUID, unix.SYS_GETRESGID, unix.SYS_GETRLIMIT, unix.SYS_PRLIMIT64,
	unix.SYS_GETRUSAGE, unix.SYS_SYSINFO, unix.SYS_UNAME, unix.SYS_GETCPU, unix.SYS_CAPGET,
	// randomness / fds / misc runtime
	unix.SYS_GETRANDOM, unix.SYS_MEMFD_CREATE, unix.SYS_MEMBARRIER,
	unix.SYS_INOTIFY_INIT1, unix.SYS_INOTIFY_ADD_WATCH,
	unix.SYS_INOTIFY_RM_WATCH, unix.SYS_IOCTL,
}
