//go:build linux && amd64

// seccomp_linux_amd64.go builds the seccomp-BPF syscall filter handed to bubblewrap via
// `--seccomp <fd>` (F1). The filter is DEFAULT-DENY: it returns EPERM for any syscall not
// on the explicit allowlist, and KILLs the process on a foreign architecture. The
// allowlist is the set a Go/C tool (syft, grype, naabu, subfinder, httpx, git)
// needs to run – it deliberately OMITS the dangerous syscalls a malicious tool/input would
// reach for: ptrace, process_vm_*, bpf, keyctl, add_key, request_key, userfaultfd, unshare,
// setns, mount, umount2, pivot_root, kexec_*, *_module, perf_event_open, io_uring_*,
// reboot, swapon/off, modify_ldt, iopl/ioperm, clock_settime, settimeofday, sethostname.
//
// AF_PACKET raw sockets are blocked structurally (CAP_NET_RAW is no longer granted – F6),
// so this filter need not arg-inspect socket(2); socket() stays allowed for normal
// TCP/UDP. seccomp_bpf.go compiles this list; seccomp_linux_arm64.go is the arm64 twin and
// seccomp_policy_test.go keeps the two in step.
package sandbox

import "golang.org/x/sys/unix"

// nativeSeccompArch is the audit arch and the clone numbers the amd64 filter checks.
var nativeSeccompArch = seccompArch{auditArch: auditArchX8664, clone: unix.SYS_CLONE, clone3: unix.SYS_CLONE3}

// seccompAllow is the syscall allowlist (amd64). Curated to run the pinned tools (Go
// runtime + git/C) while omitting privilege/escape/observe syscalls. Erring toward
// inclusion of benign runtime syscalls; every omission is a deliberate deny.
var seccompAllow = []int{
	// file + descriptor I/O
	unix.SYS_READ, unix.SYS_WRITE, unix.SYS_OPEN, unix.SYS_OPENAT, unix.SYS_OPENAT2,
	unix.SYS_CLOSE, unix.SYS_CLOSE_RANGE, unix.SYS_LSEEK, unix.SYS_PREAD64, unix.SYS_PWRITE64,
	unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_PIPE, unix.SYS_PIPE2, unix.SYS_DUP, unix.SYS_DUP2,
	unix.SYS_DUP3, unix.SYS_FCNTL, unix.SYS_FLOCK, unix.SYS_FSYNC, unix.SYS_FDATASYNC,
	unix.SYS_FTRUNCATE, unix.SYS_TRUNCATE, unix.SYS_FALLOCATE, unix.SYS_SENDFILE,
	unix.SYS_COPY_FILE_RANGE, unix.SYS_SPLICE, unix.SYS_TEE, unix.SYS_SYNC, unix.SYS_SYNCFS,
	unix.SYS_FADVISE64, unix.SYS_READAHEAD,
	// stat / metadata
	unix.SYS_STAT, unix.SYS_FSTAT, unix.SYS_LSTAT, unix.SYS_NEWFSTATAT, unix.SYS_STATX,
	unix.SYS_STATFS, unix.SYS_FSTATFS, unix.SYS_ACCESS, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
	unix.SYS_GETDENTS, unix.SYS_GETDENTS64, unix.SYS_GETCWD, unix.SYS_READLINK, unix.SYS_READLINKAT,
	// directory / link mutation (within the writable workdir)
	unix.SYS_CHDIR, unix.SYS_FCHDIR, unix.SYS_RENAME, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2,
	unix.SYS_MKDIR, unix.SYS_MKDIRAT, unix.SYS_RMDIR, unix.SYS_CREAT, unix.SYS_LINK, unix.SYS_LINKAT,
	unix.SYS_UNLINK, unix.SYS_UNLINKAT, unix.SYS_SYMLINK, unix.SYS_SYMLINKAT,
	unix.SYS_CHMOD, unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_CHOWN, unix.SYS_FCHOWN,
	unix.SYS_LCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UMASK, unix.SYS_UTIME, unix.SYS_UTIMES,
	unix.SYS_UTIMENSAT, unix.SYS_FUTIMESAT,
	// memory
	unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MREMAP, unix.SYS_MSYNC,
	unix.SYS_MINCORE, unix.SYS_MADVISE, unix.SYS_BRK, unix.SYS_MLOCK, unix.SYS_MUNLOCK,
	// signals
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_RT_SIGPENDING,
	unix.SYS_RT_SIGTIMEDWAIT, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_SIGSUSPEND, unix.SYS_SIGALTSTACK,
	unix.SYS_KILL, unix.SYS_TGKILL, unix.SYS_TKILL, unix.SYS_PAUSE,
	// process lifecycle / threads – NOTE: clone + clone3 are handled specially in
	// buildSeccompProgram (flag-filtered to block CLONE_NEW*), NOT listed here.
	//
	// vfork is allowed because it is exactly the clone the filter already permits:
	// CLONE_VM|CLONE_VFORK|SIGCHLD, carrying no CLONE_NEW* bit and so creating no namespace.
	// glibc's vfork() issues the vfork syscall directly rather than routing through clone, so
	// leaving it off the list denied it while the identical clone was allowed. That is an
	// inconsistency, not a boundary: a shell spawning an external command uses vfork for a simple
	// command, so every tool that shells out failed inside the sandbox with "Cannot fork" while
	// the same command inside a pipeline, which forks, worked.
	unix.SYS_VFORK,
	unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_EXIT,
	unix.SYS_EXIT_GROUP, unix.SYS_WAIT4, unix.SYS_WAITID, unix.SYS_SET_TID_ADDRESS,
	unix.SYS_SET_ROBUST_LIST, unix.SYS_GET_ROBUST_LIST, unix.SYS_RSEQ, unix.SYS_GETPID,
	unix.SYS_GETPPID, unix.SYS_GETTID, unix.SYS_GETPGRP, unix.SYS_GETPGID, unix.SYS_SETPGID,
	unix.SYS_SETSID, unix.SYS_GETSID, unix.SYS_PRCTL, unix.SYS_ARCH_PRCTL, unix.SYS_RESTART_SYSCALL,
	// scheduling / time
	unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_SCHED_SETAFFINITY,
	unix.SYS_SCHED_GETPARAM, unix.SYS_SCHED_GETSCHEDULER, unix.SYS_SCHED_GET_PRIORITY_MAX,
	unix.SYS_SCHED_GET_PRIORITY_MIN, unix.SYS_GETPRIORITY, unix.SYS_SETPRIORITY,
	unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_CLOCK_GETTIME, unix.SYS_CLOCK_GETRES,
	unix.SYS_GETTIMEOFDAY, unix.SYS_TIME, unix.SYS_TIMES, unix.SYS_GETITIMER, unix.SYS_SETITIMER,
	// futex / polling / events
	unix.SYS_FUTEX, unix.SYS_FUTEX_WAITV, unix.SYS_POLL, unix.SYS_PPOLL, unix.SYS_SELECT,
	unix.SYS_PSELECT6, unix.SYS_EPOLL_CREATE, unix.SYS_EPOLL_CREATE1, unix.SYS_EPOLL_CTL,
	unix.SYS_EPOLL_WAIT, unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2, unix.SYS_EVENTFD,
	unix.SYS_EVENTFD2, unix.SYS_SIGNALFD, unix.SYS_SIGNALFD4, unix.SYS_TIMERFD_CREATE,
	unix.SYS_TIMERFD_SETTIME, unix.SYS_TIMERFD_GETTIME,
	// POSIX per-process timers and alarm, which are how a tool bounds its own work. Both were
	// denied, and GNU timeout uses timer_create with alarm as its fallback, so `timeout 4 cmd`
	// inside the sandbox warned once on stderr and then did not time out at all: it waited for the
	// command to finish. A tool relying on timeout for a bound silently lost it, which is a safety
	// property going missing rather than an inconvenience. These are process-local, create no
	// namespace and grant nothing, so allowing them takes nothing away from the filter.
	unix.SYS_TIMER_CREATE, unix.SYS_TIMER_SETTIME, unix.SYS_TIMER_GETTIME,
	unix.SYS_TIMER_DELETE, unix.SYS_TIMER_GETOVERRUN, unix.SYS_ALARM,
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
	unix.SYS_INOTIFY_INIT, unix.SYS_INOTIFY_INIT1, unix.SYS_INOTIFY_ADD_WATCH,
	unix.SYS_INOTIFY_RM_WATCH, unix.SYS_IOCTL,
}
