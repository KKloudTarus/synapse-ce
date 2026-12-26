package advisory

import (
	"regexp"
	"strings"
)

// Bundler writes a platform build in Gemfile.lock as `name (version-platform)`, for example
// `nokogiri (1.16.5-x86_64-linux)` or `nokogiri (1.16.5-java)`. Bundler's lockfile grammar splits the
// spec at the first '-', so the gem version never contains one there and everything after it is the
// platform. Advisories name gem versions without a platform, so a platform build must be compared by
// its gem version: `1.16.5-x86_64-linux` is release 1.16.5, not a pre-release below it.
//
// Gem::Platform reads a platform as [cpu-]os[-version]. It accepts any CPU name and recognises the
// platform by its operating system, so new CPU spellings (`armv7l`, `universal.x86_64`) need no list
// here. The version is an OS release or, for Linux and MinGW, the C library: `java`, `x86_64-linux`,
// `arm64-darwin-23`, `x64-mingw-ucrt`, `x86_64-linux-musl`.
//
// A '-' is not always a platform separator. Gem::Version reads "1.0.0-rc1" as a pre-release, so a suffix
// without a known operating system, or with a pre-release marker in place of the CPU, is not a platform.
var (
	gemPlatformRE = regexp.MustCompile(`(?i)^(?:([a-z]\w*(?:\.\w+)?)-)?(?:(linux|mingw)(?:-(\w+))?|(mswin\d*)(?:[-_](\d+))?|` +
		`(aix|bitrig|cygwin|dalvik|darwin|dotnet|freebsd|hpux|java|jruby|linux|macruby|mingw32|netbsd|netbsdelf|openbsd|solaris|wasi)(?:-?(\d+(?:\.\d+)*))?)$`)
	gemPrereleaseRE = regexp.MustCompile(`(?i)^(?:a|alpha|b|beta|c|canary|dev|edge|hotfix|next|nightly|patch|post|pre|prerelease|preview|rc|snapshot|test)(?:[\d.].*)?$`)
	gemX86RE        = regexp.MustCompile(`^i\d86$`)
)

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
	m := gemPlatformRE.FindStringSubmatch(s)
	return m != nil && !gemPrereleaseRE.MatchString(m[1])
}

// canonicalGemPlatform folds the spellings Gem::Platform treats as one platform: i686 is x86, jruby is
// java, darwin19 is darwin-19, and mswin32 without a CPU is x86-mswin32.
func canonicalGemPlatform(s string) string {
	m := gemPlatformRE.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return ""
	}
	cpu, os, version := gemX86RE.ReplaceAllString(m[1], "x86"), m[2]+m[4]+m[6], m[3]+m[5]+m[7]
	if os == "jruby" {
		os = "java"
	}
	if cpu == "" && os == "mswin32" {
		cpu = "x86"
	}
	return cpu + "-" + os + "-" + version
}

// gemEntryCovers reports whether a version an advisory lists can apply to an inventoried build. An entry
// without a platform covers every build of its version; "1.16.4-java" does not cover another platform's
// build. A plain version is covered too: an installed gem or an imported SBOM records no platform, so it
// may be the listed build.
func gemEntryCovers(entry, version string) bool {
	_, listed := splitGemPlatform(entry)
	if listed == "" {
		return true
	}
	_, locked := splitGemPlatform(version)
	return locked == "" || canonicalGemPlatform(listed) == canonicalGemPlatform(locked)
}

// SameGemBuild returns candidate for the platform of the locked version, so an upgrade from
// "1.16.4-java" to 1.16.5 is judged as "1.16.5-java". Other ecosystems return candidate unchanged.
func SameGemBuild(ecosystem, locked, candidate string) string {
	if ecosystem != "RubyGems" {
		return candidate
	}
	_, platform := splitGemPlatform(locked)
	if _, own := splitGemPlatform(candidate); platform == "" || own != "" {
		return candidate
	}
	return candidate + "-" + platform
}
