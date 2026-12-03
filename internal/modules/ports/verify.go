package ports

import (
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/hostfs"
)

const (
	maxRouteLines = 10000
	rtfUp         = 0x1
	rtfReject     = 0x200
	loopbackIface = "lo"
	// noteAlsoConfigured follows the verify commands for addresses that are
	// not used as the target because they may belong to another server.
	noteAlsoConfigured = "%s is also configured on this host (floating or secondary IP); it may currently route to another server. Verify it separately."
)

// defaultRoutes holds the interfaces the default routes leave through ("" if
// there is none).
type defaultRoutes struct {
	v4, v6 string
}

// readDefaultRoutes reads the lowest-metric default routes from
// /proc/net/route and /proc/net/ipv6_route. A file that is missing,
// unreadable or too large counts as "no default route" (a partial read could
// miss the best route), which only affects hints.
func readDefaultRoutes(fsys fs.FS) defaultRoutes {
	var r defaultRoutes
	best := -1
	err := scanRoutes(fsys, "proc/net/route", func(f []string) {
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			return
		}
		flags, err1 := strconv.ParseUint(f[3], 16, 32)
		metric, err2 := strconv.Atoi(f[6])
		if err1 != nil || err2 != nil || flags&rtfUp == 0 || f[0] == loopbackIface {
			return
		}
		if best < 0 || metric < best {
			r.v4, best = f[0], metric
		}
	})
	if err != nil {
		r.v4 = ""
	}
	best6 := uint64(0)
	err = scanRoutes(fsys, "proc/net/ipv6_route", func(f []string) {
		// dest plen src srcplen nexthop metric refcnt use flags iface
		if len(f) < 10 || f[0] != strings.Repeat("0", 32) || f[1] != "00" {
			return
		}
		metric, err1 := strconv.ParseUint(f[5], 16, 32)
		flags, err2 := strconv.ParseUint(f[8], 16, 32)
		if err1 != nil || err2 != nil || flags&rtfUp == 0 || flags&rtfReject != 0 || f[9] == loopbackIface {
			return
		}
		if r.v6 == "" || metric < best6 {
			r.v6, best6 = f[9], metric
		}
	})
	if err != nil {
		r.v6 = ""
	}
	return r
}

func scanRoutes(fsys fs.FS, name string, fn func([]string)) error {
	return hostfs.ScanLines(fsys, name, maxRouteLines, func(line string) error {
		fn(strings.Fields(line))
		return nil
	})
}

// verifyTarget is the address verify hints use for ports bound to all
// interfaces, and the public addresses that must not be: those on a loopback
// interface (floating IPs of failover setups) and further public addresses
// of the same family on one interface (secondary IPs). Both may currently be
// routed to another server, so testing them could probe the wrong host.
type verifyTarget struct {
	primary string
	others  []string
}

func chooseTarget(addrs []discovery.IfaceAddr, routes defaultRoutes) verifyTarget {
	var t verifyTarget
	type famKey struct {
		iface string
		v4    bool
	}
	seen := map[famKey]bool{}
	var primaries []discovery.IfaceAddr
	for _, ia := range addrs {
		a := ia.Addr.Unmap()
		if !isPublic(a) {
			continue
		}
		k := famKey{ia.Interface, a.Is4()}
		if ia.Loopback || ia.Interface == loopbackIface || seen[k] {
			t.others = appendUnique(t.others, a.String())
			continue
		}
		seen[k] = true
		primaries = append(primaries, discovery.IfaceAddr{Interface: ia.Interface, Addr: a})
	}

	pick := func(iface string, want4 bool) string {
		for _, p := range primaries {
			if p.Addr.Is4() == want4 && (iface == "" || p.Interface == iface) {
				return p.Addr.String()
			}
		}
		return ""
	}
	switch {
	case routes.v4 != "" && pick(routes.v4, true) != "":
		t.primary = pick(routes.v4, true)
	case routes.v6 != "" && pick(routes.v6, false) != "":
		t.primary = pick(routes.v6, false)
	default:
		// No usable default route: the first public IPv4, else IPv6.
		t.primary = pick("", true)
		if t.primary == "" {
			t.primary = pick("", false)
		}
	}
	t.others = slices.DeleteFunc(t.others, func(s string) bool { return s == t.primary })
	return t
}

// notes are printed under the verify commands.
func (t verifyTarget) notes() []string {
	out := make([]string, len(t.others))
	for i, ip := range t.others {
		out[i] = fmt.Sprintf(noteAlsoConfigured, ip)
	}
	return out
}

func appendUnique(list []string, s string) []string {
	if slices.Contains(list, s) {
		return list
	}
	return append(list, s)
}
