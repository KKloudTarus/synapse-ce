//go:build linux && (amd64 || arm64)

package sandbox

import "os"

// buildSeccompProgram emits the filter for the architecture this binary was built for, using
// the allowlist and syscall numbers in seccomp_linux_<GOARCH>.go.
func buildSeccompProgram() []byte {
	return buildSeccompProgramFor(nativeSeccompArch, seccompAllow)
}

// seccompFile writes the compiled filter to an unlinked temp file and returns it open at
// offset 0, ready to pass to bwrap as an inherited fd (--seccomp). The caller closes it
// after the run. Unlinking immediately means the bytes live only as long as the open fd.
func seccompFile() (*os.File, error) {
	f, err := os.CreateTemp("", "synapse-seccomp-*.bpf")
	if err != nil {
		return nil, err
	}
	_ = os.Remove(f.Name()) // unlink; the open fd keeps it readable
	if _, err := f.Write(buildSeccompProgram()); err != nil {
		_ = f.Close()
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// seccompSupported reports that seccomp filtering can be built on this platform.
const seccompSupported = true
