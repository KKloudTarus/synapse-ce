package advisory

import "strings"

// Bundler writes a platform build in Gemfile.lock as `name (version-platform)`, for example
// `nokogiri (1.16.5-x86_64-linux)` or `nokogiri (1.16.5-java)`. Bundler's lockfile grammar splits the
// spec at the first '-', so the gem version never contains one there and everything after it is the
// platform. Advisories name gem versions without a platform, so a platform build must be compared by
// its gem version: `1.16.5-x86_64-linux` is release 1.16.5, not a pre-release below it.
//
// A '-' is not always a platform separator. Gem::Version reads "1.0.0-rc1" as a pre-release, so the
// suffix is treated as a platform only when it has the shape of a Gem::Platform string: a bare platform
// name (`java`, `mswin64`, ...) or a known CPU followed by a known operating system, with an optional
// trailing version or ABI (`x86_64-linux`, `arm64-darwin-23`, `x64-mingw-ucrt`, `x86_64-linux-musl`).

// gemBarePlatforms are platform strings that carry no CPU part.
var gemBarePlatforms = map[string]bool{
	"java": true, "jruby": true, "dalvik": true, "dotnet": true,
	"mswin32": true, "mswin64": true, "mingw32": true, "mingw": true,
}

// gemPlatformCPUs are the CPU names Gem::Platform recognises, plus the spellings Bundler writes for
// common hosts.
var gemPlatformCPUs = map[string]bool{
	"x86": true, "x86_64": true, "x64": true, "i386": true, "i486": true, "i586": true, "i686": true,
	"amd64": true, "arm": true, "armv5": true, "armv6": true, "armv7": true, "armv8": true, "arm64": true,
	"aarch64": true, "universal": true, "powerpc": true, "powerpc64": true, "powerpc64le": true, "ppc": true,
	"ppc64": true, "ppc64le": true, "s390": true, "s390x": true, "sparc": true, "sparcv9": true, "mips": true,
	"mipsel": true, "mips64": true, "mips64el": true, "riscv64": true, "loongarch64": true, "wasm32": true,
	"ia64": true, "hppa": true,
}

// gemPlatformOSes are the operating-system names Gem::Platform recognises. An OS token may carry a
// version glued to it (`darwin19`, `freebsd13`), so a token matches when it starts with one of these
// and the rest is digits.
var gemPlatformOSes = []string{
	"linux", "darwin", "mingw32", "mingw", "mswin32", "mswin64", "mswin", "cygwin", "freebsd", "openbsd",
	"netbsdelf", "netbsd", "bitrig", "solaris", "aix", "hpux", "java", "dalvik", "dotnet", "wasi", "macruby",
}

// splitGemPlatform separates a Bundler platform suffix from a gem version. It returns the gem version
// and the platform, or the input unchanged and "" when the suffix is not a platform.
func splitGemPlatform(v string) (version, platform string) {
	i := strings.IndexByte(v, '-')
	if i <= 0 || i == len(v)-1 {
		return v, ""
	}
	if isGemPlatform(v[i+1:]) {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// RubyGemsReleaseVersion returns the gem version of a possibly platform-qualified Bundler spec version:
// "1.16.5-x86_64-linux" and "1.16.5-java" give "1.16.5", while "1.0.0-rc1" (a pre-release, not a
// platform) is returned unchanged. Callers that query an advisory source by version use it so a platform
// build is looked up as the release it is.
func RubyGemsReleaseVersion(v string) string {
	version, _ := splitGemPlatform(v)
	return version
}

func isGemPlatform(s string) bool {
	s = strings.ToLower(s)
	if gemBarePlatforms[s] {
		return true
	}
	parts := strings.Split(s, "-")
	if len(parts) < 2 || !gemPlatformCPUs[parts[0]] {
		return false
	}
	return gemPlatformOS(parts[1])
}

func gemPlatformOS(token string) bool {
	for _, os := range gemPlatformOSes {
		if !strings.HasPrefix(token, os) {
			continue
		}
		rest := token[len(os):]
		if rest == "" || isNumericStr(rest) {
			return true
		}
	}
	return false
}
