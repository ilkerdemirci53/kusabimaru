package kernel

import (
	"regexp"
	"strings"
)

// releasePattern accepts Debian/Ubuntu kernel releases such as
// "6.8.0-45-generic", "6.1.0-26-cloud-amd64" or "5.15.0-1050-aws". Anything
// else is not compared: a wrong "reboot required" is worse than none.
var releasePattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}(-[0-9A-Za-z][0-9A-Za-z.+~]*)*$`)

const maxReleaseLen = 128

func validRelease(r string) bool {
	return len(r) <= maxReleaseLen && releasePattern.MatchString(r)
}

// flavor is the part after the ABI number: "generic" in "6.8.0-45-generic".
// Only kernels of the running flavor are candidates for the next boot.
func flavor(release string) string {
	if parts := strings.SplitN(release, "-", 3); len(parts) == 3 {
		return parts[2]
	}
	return ""
}

// short drops the flavor for display: "6.8.0-45".
func short(release string) string {
	if parts := strings.SplitN(release, "-", 3); len(parts) >= 2 {
		return parts[0] + "-" + parts[1]
	}
	return release
}

// compareVersions orders two versions like dpkg does: runs of digits are
// compared numerically, everything else character by character with '~'
// sorting before anything (even the end of the string) and letters before
// other characters. So 6.8.0-45-generic > 6.8.0-31-generic and
// 6.8.0-100-generic > 6.8.0-99-generic.
func compareVersions(a, b string) int {
	for a != "" || b != "" {
		var an, bn string
		an, a = splitNonDigits(a)
		bn, b = splitNonDigits(b)
		if c := compareNonDigits(an, bn); c != 0 {
			return c
		}
		an, a = splitDigits(a)
		bn, b = splitDigits(b)
		if c := compareDigits(an, bn); c != 0 {
			return c
		}
	}
	return 0
}

func splitNonDigits(s string) (string, string) {
	i := strings.IndexFunc(s, isDigit)
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func splitDigits(s string) (string, string) {
	i := strings.IndexFunc(s, func(r rune) bool { return !isDigit(r) })
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

func order(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func compareNonDigits(a, b string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		if oa, ob := order(a, i), order(b, i); oa != ob {
			return sign(oa - ob)
		}
	}
	return 0
}

// compareDigits compares digit runs of any length without overflowing.
func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
