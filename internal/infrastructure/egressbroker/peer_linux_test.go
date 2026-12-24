//go:build linux

package egressbroker

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSandboxProcessAliveUsesPidfdReadiness(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	waited := false
	defer func() {
		if waited {
			return
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pidfd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if errors.Is(err, unix.ENOSYS) {
		t.Skip("pidfd_open is unavailable on this kernel")
	}
	if err != nil {
		t.Fatalf("open pidfd: %v", err)
	}
	process := &sandboxProcess{pidfd: pidfd, netnsFD: -1}
	defer func() {
		if err := process.Close(); err != nil {
			t.Errorf("close sandbox process: %v", err)
		}
	}()

	if err := process.Alive(); err != nil {
		t.Fatalf("live process reported dead: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("killed child exited successfully")
	}
	waited = true

	if err := process.Alive(); err == nil || !strings.Contains(err.Error(), "exited") {
		t.Fatalf("exited process result = %v, want exited error", err)
	}
}

// whileInterrupted keeps signalling the calling thread and calls check in turn with a poll of its own, until
// that poll was interrupted twenty times. A check that gives up on an interrupted poll then fails almost surely.
// On a single CPU the signals rarely meet a poll, so the test is skipped there.
func whileInterrupted(t *testing.T, check func()) {
	t.Helper()
	control, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatalf("open pidfd: %v", err)
	}
	defer func() { _ = unix.Close(control) }()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, thread := os.Getpid(), unix.Gettid()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = unix.Tgkill(pid, thread, unix.SIGURG)
				time.Sleep(time.Microsecond) // lets the thread reach its next poll
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	calls, deadline := 0, time.Now().Add(time.Minute)
	for interrupted := 0; interrupted < 20; calls++ {
		if time.Now().After(deadline) {
			t.Skipf("only %d of %d polls were interrupted in a minute, too few to test the retry", interrupted, calls)
		}
		check()
		if _, err := unix.Poll([]unix.PollFd{{Fd: int32(control), Events: unix.POLLIN}}, 0); errors.Is(err, unix.EINTR) {
			interrupted++
		}
	}
	t.Logf("20 of %d control polls were interrupted", calls)
}

func TestSandboxProcessAliveIgnoresInterruptedPolls(t *testing.T) {
	pidfd, err := unix.PidfdOpen(startSleep(t), 0)
	if err != nil {
		t.Fatalf("open pidfd: %v", err)
	}
	process := &sandboxProcess{pidfd: pidfd, netnsFD: -1}
	defer func() { _ = process.Close() }()
	whileInterrupted(t, func() {
		if err := process.Alive(); err != nil {
			t.Fatalf("live process refused: %v", err)
		}
	})
}

func TestSandboxProcessAliveRejectsClosedIdentity(t *testing.T) {
	process := &sandboxProcess{pidfd: -1, netnsFD: -1}
	if err := process.Alive(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed process result = %v, want closed error", err)
	}
}

// fakeBubblewrapEnv makes this test binary act as a held bubblewrap child: the process keeps the inherited
// descriptors, changes one number as told and waits, so /proc shows the state the broker inspects.
const fakeBubblewrapEnv = "SYNAPSE_TEST_FAKE_BUBBLEWRAP"

func TestMain(m *testing.M) {
	if reuse := os.Getenv(fakeBubblewrapEnv); reuse != "" {
		fakeBubblewrap(reuse)
	}
	if flags := os.Getenv(namespacePeerEnv); flags != "" {
		namespacePeer(flags)
	}
	os.Exit(m.Run())
}

const (
	fakeBlockFD  = 4
	fakeStatusFD = 5
)

func fakeBubblewrap(reuse string) {
	place := func(fd int, open func() (int, error)) {
		other, err := open()
		if err == nil {
			err = unix.Dup3(other, fd, 0)
		}
		if err != nil {
			panic(err)
		}
	}
	socket := func() (int, error) { return unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0) }
	directory := func() (int, error) { return unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0) }
	switch reuse {
	case "status-pipe":
	case "status-closed":
		_ = unix.Close(fakeStatusFD)
	case "status-socket":
		place(fakeStatusFD, socket)
	case "status-directory":
		place(fakeStatusFD, directory)
	case "block-closed":
		_ = unix.Close(fakeBlockFD)
	case "block-socket":
		place(fakeBlockFD, socket)
	case "block-directory":
		place(fakeBlockFD, directory)
	default:
		panic("unknown descriptor state " + reuse)
	}
	_, _ = os.Stdout.WriteString("ready\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func startFakeBubblewrap(t *testing.T, reuse string, args []string) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), fakeBubblewrapEnv+"="+reuse)
	filter, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer filter.Close()
	blockReader, blockWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer blockReader.Close()
	statusReader, statusWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusWriter.Close()
	cmd.ExtraFiles = []*os.File{filter, blockReader, statusWriter}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
		_ = blockWriter.Close()
		_ = statusReader.Close()
	})
	if _, err := bufio.NewReader(stdout).ReadString('\n'); err != nil {
		t.Fatalf("fake bubblewrap did not start: %v", err)
	}
	return cmd.Process.Pid
}

var heldArgs = []string{"--unshare-all", "--die-with-parent", "--new-session", "--seccomp", "3", "--block-fd", "4", "--json-status-fd", "5", "--", "tool"}

func TestRequireBubblewrapProcess(t *testing.T) {
	held := heldArgs
	without := func(flag string) []string {
		return slices.DeleteFunc(slices.Clone(held), func(arg string) bool { return arg == flag })
	}
	for _, tc := range []struct {
		name    string
		reuse   string
		args    []string
		refused string
	}{
		{"status descriptor still open", "status-pipe", held, ""},
		{"status descriptor closed", "status-closed", held, ""},
		{"status number reused for a socket", "status-socket", held, ""},
		{"status number reused for a directory", "status-directory", held, ""},
		{"block descriptor closed after release", "block-closed", held, "inspect bubblewrap block fd"},
		{"block number reused for a socket", "block-socket", held, "not a pipe"},
		{"block number reused for a directory", "block-directory", held, "not a pipe"},
		{"never blocked", "status-pipe", without("--block-fd"), "missing required --block-fd"},
		{"no syscall filter", "status-pipe", without("--seccomp"), "missing required --seccomp"},
		{"namespaces not all unshared", "status-pipe", without("--unshare-all"), "missing required --unshare-all"},
		{"one number for both descriptors", "status-pipe", append(slices.Clone(held[:8]), "4", "--", "tool"), "must be distinct"},
		{"shared host network", "status-pipe", append([]string{"--share-net"}, held...), "shares the host network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid := startFakeBubblewrap(t, tc.reuse, tc.args)
			err := requireBubblewrapProcess(pid, os.Args[0])
			if tc.refused == "" {
				if err != nil {
					t.Fatalf("held child refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.refused) {
				t.Fatalf("error = %v, want %q", err, tc.refused)
			}
		})
	}
	t.Run("another executable", func(t *testing.T) {
		pid := startFakeBubblewrap(t, "status-pipe", held)
		other, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("no second executable to compare with")
		}
		if err := requireBubblewrapProcess(pid, other); err == nil || !strings.Contains(err.Error(), "not the configured bubblewrap") {
			t.Fatalf("error = %v, want another executable refused", err)
		}
	})
}

// TestAuthorizeSandboxProcessWithBubblewrap starts real sandboxes one after the other. Each child must be
// accepted at the moment its pid is published, whatever it does with its descriptors by then, and refused
// once it is released.
func TestAuthorizeSandboxProcessWithBubblewrap(t *testing.T) {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("bubblewrap is not installed")
	}
	if out, err := exec.Command(bwrap, "--unshare-all", "--ro-bind", "/", "/", "--", "/bin/true").CombinedOutput(); err != nil {
		t.Skipf("bubblewrap cannot create a sandbox here: %v: %s", err, out)
	}
	self := peerIdentity{pid: os.Getpid(), uid: os.Getuid()}
	unrelated := peerIdentity{pid: startSleep(t), uid: self.uid}
	for run := range 40 {
		filter, err := os.CreateTemp(t.TempDir(), "filter")
		if err != nil {
			t.Fatal(err)
		}
		// One BPF instruction: return SECCOMP_RET_ALLOW.
		if err := binary.Write(filter, binary.NativeEndian, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}); err != nil {
			t.Fatal(err)
		}
		if _, err := filter.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		blockReader, blockWriter, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		statusReader, statusWriter, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/", "/", "--proc", "/proc",
			"--seccomp", "3", "--block-fd", "4", "--json-status-fd", "5", "--", "/bin/sleep", "30")
		cmd.ExtraFiles = []*os.File{filter, blockReader, statusWriter}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_ = filter.Close()
		_ = blockReader.Close()
		_ = statusWriter.Close()
		var status struct {
			PID int `json:"child-pid"`
		}
		decodeErr := json.NewDecoder(statusReader).Decode(&status)
		process, authErr := authorizeSandboxProcess(self, status.PID, self.uid, bwrap)
		_ = process.Close()
		_, outerErr := authorizeSandboxProcess(self, cmd.Process.Pid, self.uid, bwrap)
		_, uidErr := authorizeSandboxProcess(peerIdentity{pid: self.pid, uid: self.uid + 1}, status.PID, self.uid, bwrap)
		_, unrelatedErr := authorizeSandboxProcess(unrelated, status.PID, self.uid, bwrap)

		_, _ = blockWriter.Write([]byte{1})
		_ = blockWriter.Close()
		blockPath := filepath.Join("/proc", strconv.Itoa(status.PID), "fd", "4")
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if _, err := os.Readlink(blockPath); err != nil {
				break
			}
		}
		_, releasedErr := authorizeSandboxProcess(self, status.PID, self.uid, bwrap)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = statusReader.Close()

		if decodeErr != nil {
			t.Fatalf("run %d: read child pid: %v", run, decodeErr)
		}
		if authErr != nil {
			t.Fatalf("run %d: held sandbox child refused: %v", run, authErr)
		}
		if outerErr == nil {
			t.Fatalf("run %d: the outer bubblewrap process, which shares the host network, was accepted", run)
		}
		if uidErr == nil {
			t.Fatalf("run %d: a peer that is not the worker user was accepted", run)
		}
		if !refusedByAncestry(unrelatedErr) {
			t.Fatalf("run %d: held child named by an unrelated process: error = %v, want it refused", run, unrelatedErr)
		}
		if releasedErr == nil || !strings.Contains(releasedErr.Error(), "block fd") {
			t.Fatalf("run %d: released sandbox child: error = %v, want the block descriptor refused", run, releasedErr)
		}
	}
}

func TestAuthorizeSandboxProcessRefusesPlainChild(t *testing.T) {
	pid := startSleep(t)
	self := peerIdentity{pid: os.Getpid(), uid: os.Getuid()}
	if _, err := authorizeSandboxProcess(self, pid, self.uid, os.Args[0]); err == nil || !strings.Contains(err.Error(), "not the configured bubblewrap") {
		t.Fatalf("error = %v, want a plain child refused", err)
	}
}

func startSleep(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	// Start can return while /proc still shows this test binary as the child's executable.
	want, err := os.Stat(cmd.Path)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join("/proc", strconv.Itoa(cmd.Process.Pid), "exe")
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if got, err := os.Stat(exe); err == nil && os.SameFile(want, got) {
			return cmd.Process.Pid
		}
	}
	t.Fatal("sleep did not start")
	return 0
}

// refusedByAncestry accepts both ends of the walk up from the sandbox: no parent is left, or one of them
// belongs to another user, which depends on what started the tests.
func refusedByAncestry(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "not a descendant") || strings.Contains(err.Error(), "does not match worker uid"))
}

// An unrelated process of the worker user must not get egress for a sandbox that another process started.
func TestAuthorizeSandboxProcessRefusesUnrelatedPeer(t *testing.T) {
	uid := os.Getuid()
	pid := startFakeBubblewrap(t, "status-pipe", heldArgs)
	_, err := authorizeSandboxProcess(peerIdentity{pid: startSleep(t), uid: uid}, pid, uid, os.Args[0])
	if !refusedByAncestry(err) {
		t.Fatalf("error = %v, want the child of another process refused", err)
	}
}

func TestRequireDescendantChecksEveryUser(t *testing.T) {
	self, uid := os.Getpid(), os.Getuid()
	child := startSleep(t)
	if err := requireDescendant(child, self, uid); err != nil {
		t.Fatalf("own child refused: %v", err)
	}
	if err := requireDescendant(child, self, uid+1); err == nil || !strings.Contains(err.Error(), "does not match worker uid") {
		t.Fatalf("error = %v, want a child of another user refused", err)
	}
	// The chain needs an ancestor of another user that has a parent itself, such as a root shell. PID 1 has none.
	for current := self; current > 1; {
		status, err := readProcStatus(current)
		if err != nil {
			t.Skipf("ancestor %d is not visible: %v", current, err)
		}
		if status.uid != uid && status.parent > 0 {
			if err := requireDescendant(self, status.parent, uid); err == nil || !strings.Contains(err.Error(), "does not match worker uid") {
				t.Fatalf("error = %v, want a chain through a process of another user refused", err)
			}
			return
		}
		current = status.parent
	}
	t.Skip("no ancestor below PID 1 runs as another user")
}

// namespacePeerEnv makes this test binary act as a peer that owns a user namespace. It starts a child with the
// given clone flags and prints its pid. Without that ownership, a child cannot share only the user namespace.
const namespacePeerEnv = "SYNAPSE_TEST_NAMESPACE_PEER"

func namespacePeer(flags string) {
	clone, err := strconv.ParseUint(flags, 10, 64)
	if err != nil {
		panic(err)
	}
	child := exec.Command("sleep", "300")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: uintptr(clone)}
	if err := child.Start(); err != nil {
		fmt.Println("no namespaces:", err)
		os.Exit(0)
	}
	fmt.Println(child.Process.Pid)
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = child.Process.Kill()
	_ = child.Wait()
	os.Exit(0)
}

func TestRequirePrivateNamespaces(t *testing.T) {
	flags := map[string]uintptr{"net": unix.CLONE_NEWNET, "user": unix.CLONE_NEWUSER, "pid": unix.CLONE_NEWPID, "mnt": unix.CLONE_NEWNS}
	for _, shared := range []string{"none", "net", "user", "pid", "mnt"} {
		t.Run("shared "+shared, func(t *testing.T) {
			var clone uintptr
			for namespace, flag := range flags {
				if namespace != shared {
					clone |= flag
				}
			}
			peer := exec.Command(os.Args[0])
			peer.Env = append(os.Environ(), namespacePeerEnv+"="+strconv.FormatUint(uint64(clone), 10))
			peer.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:  unix.CLONE_NEWUSER,
				UidMappings: []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}},
				GidMappings: []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}},
			}
			stdin, err := peer.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := peer.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.Start(); err != nil {
				t.Skipf("user namespaces are not available here: %v", err)
			}
			defer func() {
				_ = stdin.Close()
				_ = peer.Wait()
			}()
			line, err := bufio.NewReader(stdout).ReadString('\n')
			if err != nil {
				t.Fatalf("namespace peer did not start: %v", err)
			}
			child, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil {
				t.Skip(strings.TrimSpace(line))
			}
			err = requirePrivateNamespaces(child, peer.Process.Pid)
			if shared == "none" {
				if err != nil {
					t.Fatalf("child with its own namespaces refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "shares the peer "+shared+" namespace") {
				t.Fatalf("error = %v, want the shared %s namespace refused", err, shared)
			}
		})
	}
}
