// Package firewall reads host firewall configuration from files only; it never
// runs firewall commands.
package firewall

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/hostfs"
)

const (
	ufwConfPath     = "etc/ufw/ufw.conf"
	ufwDefaultsPath = "etc/default/ufw"
	maxConfigBytes  = 256 * 1024
	maxRuleLines    = 100000
)

var (
	ufwRulePaths  = []string{"etc/ufw/user.rules", "etc/ufw/user6.rules"}
	ufwAfterPaths = []string{"etc/ufw/after.rules", "etc/ufw/after6.rules"}
)

// Verdict is UFW's decision for inbound traffic to a port from an arbitrary
// source address.
type Verdict int

// Possible verdicts.
const (
	// VerdictInactive means UFW is not installed or not enabled.
	VerdictInactive Verdict = iota
	// VerdictUnknown means UFW is enabled but its rules could not be read.
	VerdictUnknown
	VerdictAllowed
	VerdictDenied
)

// UFW is a parsed UFW configuration.
type UFW struct {
	Enabled bool
	// DefaultDeny is true when the default incoming policy drops or rejects.
	DefaultDeny bool
	// RulesReadable is false when user rules exist but could not be read
	// (normally because kusabi is not running as root).
	RulesReadable bool
	Rules         []Rule
	// RouteRules are the "ufw route" (forward) rules.
	RouteRules []Rule
	// DockerIntegration is true when after.rules sends Docker's DOCKER-USER
	// chain through UFW (the ufw-docker setup). Only then do route rules
	// filter traffic to published container ports.
	DockerIntegration bool
}

// Rule is one user rule from /etc/ufw/user*.rules.
type Rule struct {
	Allow bool
	// Route marks a forward rule ("ufw route ...").
	Route bool
	// Protocol is "tcp", "udp" or "any".
	Protocol string
	// Ports is empty when the rule matches any port.
	Ports []PortRange
	// AnySource is true when the rule applies to every source address.
	AnySource bool
}

// PortRange is an inclusive port range.
type PortRange struct {
	From, To uint16
}

// LoadUFW reads UFW state from fsys (the host root). A host without UFW yields
// a disabled config and no error.
func LoadUFW(fsys fs.FS) (*UFW, error) {
	conf, err := readKeyValues(fsys, ufwConfPath)
	if errors.Is(err, fs.ErrNotExist) {
		return &UFW{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("ufw: %w", err)
	}
	u := &UFW{Enabled: strings.EqualFold(conf["ENABLED"], "yes"), DefaultDeny: true}
	if !u.Enabled {
		return u, nil
	}

	defaults, err := readKeyValues(fsys, ufwDefaultsPath)
	switch {
	case err == nil:
		policy := strings.ToUpper(defaults["DEFAULT_INPUT_POLICY"])
		u.DefaultDeny = policy != "ACCEPT"
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("ufw: %w", err)
	}

	u.RulesReadable = true
	for _, path := range ufwRulePaths {
		rules, err := parseRulesFile(fsys, path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case errors.Is(err, fs.ErrPermission):
			u.RulesReadable = false
		case err != nil:
			return nil, fmt.Errorf("ufw: %w", err)
		default:
			for _, r := range rules {
				if r.Route {
					u.RouteRules = append(u.RouteRules, r)
				} else {
					u.Rules = append(u.Rules, r)
				}
			}
		}
	}
	for _, path := range ufwAfterPaths {
		wired, err := dockerUserWired(fsys, path)
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
			// Unknown integration is treated as absent: Docker then bypasses
			// UFW, which is the safe assumption.
		case err != nil:
			return nil, fmt.Errorf("ufw: %w", err)
		default:
			u.DockerIntegration = u.DockerIntegration || wired
		}
	}
	return u, nil
}

// Check returns UFW's verdict for inbound proto/port traffic from an
// arbitrary source. Rules are evaluated first-match, as UFW does; rules
// limited to specific sources do not decide traffic from everyone else.
func (u *UFW) Check(proto string, port uint16) Verdict {
	switch {
	case u == nil || !u.Enabled:
		return VerdictInactive
	case !u.RulesReadable:
		return VerdictUnknown
	}
	for _, r := range u.Rules {
		if r.AnySource && r.matches(proto, port) {
			if r.Allow {
				return VerdictAllowed
			}
			return VerdictDenied
		}
	}
	if u.DefaultDeny {
		return VerdictDenied
	}
	return VerdictAllowed
}

// RouteVerdict is UFW's decision for forwarded traffic, which is what
// traffic to a published Docker port is once DOCKER-USER is wired to UFW.
type RouteVerdict int

// Possible route verdicts.
const (
	// RouteNone means no route rule matches.
	RouteNone RouteVerdict = iota
	// RouteLimited means route rules allow the port only from specific
	// sources.
	RouteLimited
	// RouteAllowed means a route rule allows the port from any source.
	RouteAllowed
	// RouteDenied means a route rule denies the port for every source.
	RouteDenied
)

// Route evaluates the route rules for proto/port, first match wins. port is
// the destination port after Docker's DNAT, i.e. the container port.
// Destination addresses are ignored: ufw-docker writes rules for container
// IPs, which kusabi does not resolve.
func (u *UFW) Route(proto string, port uint16) RouteVerdict {
	if u == nil || !u.Enabled || !u.RulesReadable {
		return RouteNone
	}
	limited := false
	for _, r := range u.RouteRules {
		if !r.matches(proto, port) {
			continue
		}
		switch {
		case !r.AnySource:
			// Rules for specific sources do not decide traffic from
			// everyone else.
			limited = limited || r.Allow
		case r.Allow:
			return RouteAllowed
		default:
			if limited {
				return RouteLimited
			}
			return RouteDenied
		}
	}
	if limited {
		return RouteLimited
	}
	return RouteNone
}

// dockerUserWired reports whether an after.rules file jumps from the
// DOCKER-USER chain to UFW's forward chain or to ufw-docker's own chains.
func dockerUserWired(fsys fs.FS, path string) (bool, error) {
	wired := false
	err := hostfs.ScanLines(fsys, path, maxRuleLines, func(line string) error {
		f := strings.Fields(line)
		if len(f) < 4 || (f[0] != "-A" && f[0] != "-I") || f[1] != "DOCKER-USER" {
			return nil
		}
		for i := 2; i+1 < len(f); i++ {
			if f[i] != "-j" && f[i] != "-g" {
				continue
			}
			if t := f[i+1]; t == "ufw-user-forward" || strings.HasPrefix(t, "ufw-docker") {
				wired = true
			}
		}
		return nil
	})
	return wired, err
}

func (r Rule) matches(proto string, port uint16) bool {
	if r.Protocol != "any" && r.Protocol != proto {
		return false
	}
	if len(r.Ports) == 0 {
		return true
	}
	for _, pr := range r.Ports {
		if port >= pr.From && port <= pr.To {
			return true
		}
	}
	return false
}

func readKeyValues(fsys fs.FS, path string) (map[string]string, error) {
	data, err := hostfs.ReadFile(fsys, path, maxConfigBytes)
	if err != nil {
		return nil, err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return kv, nil
}

const tuplePrefix = "### tuple ### "

func parseRulesFile(fsys fs.FS, path string) ([]Rule, error) {
	var rules []Rule
	err := hostfs.ScanLines(fsys, path, maxRuleLines, func(line string) error {
		rest, ok := strings.CutPrefix(line, tuplePrefix)
		if !ok {
			return nil
		}
		r, ok, err := parseTuple(rest)
		if err != nil {
			return err
		}
		if ok {
			rules = append(rules, r)
		}
		return nil
	})
	return rules, err
}

// parseTuple parses the metadata UFW writes above each rule:
//
//	action proto dport dst sport src [dapp sapp] direction
//
// e.g. "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in". It reports ok=false for
// outbound rules, which never filter inbound or forwarded traffic. Route
// rules ("route:allow ...") are returned with Route set.
func parseTuple(s string) (Rule, bool, error) {
	f := strings.Fields(s)
	if len(f) != 7 && len(f) != 9 {
		return Rule{}, false, fmt.Errorf("unexpected ufw tuple with %d fields", len(f))
	}
	action, direction := f[0], f[len(f)-1]
	var r Rule
	action, r.Route = strings.CutPrefix(action, "route:")
	if !r.Route && !strings.HasPrefix(direction, "in") {
		return Rule{}, false, nil
	}

	switch base, _, _ := strings.Cut(action, "_"); base {
	case "allow", "limit":
		r.Allow = true
	case "deny", "reject":
	default:
		return Rule{}, false, fmt.Errorf("unknown ufw action %q", action)
	}

	switch proto := f[1]; proto {
	case "tcp", "udp", "any":
		r.Protocol = proto
	default:
		// Rules for other protocols (esp, ah, ...) never match tcp/udp ports.
		return Rule{}, false, nil
	}

	if dport := f[2]; dport != "any" {
		ports, err := parsePorts(dport)
		if err != nil {
			return Rule{}, false, err
		}
		r.Ports = ports
	}
	src := f[5]
	r.AnySource = src == "0.0.0.0/0" || src == "::/0" || src == "any"
	return r, true, nil
}

// parsePorts parses "22", "80,443" and "8000:8100" style port lists.
func parsePorts(s string) ([]PortRange, error) {
	var out []PortRange
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		from, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		to := from
		if isRange {
			if to, err = parsePort(hi); err != nil {
				return nil, err
			}
			if to < from {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
		}
		out = append(out, PortRange{From: from, To: to})
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}
