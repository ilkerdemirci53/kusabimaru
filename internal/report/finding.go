// Package report defines the Finding model shared by all modules and renders
// findings as a table, JSON or SARIF.
package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Severity ranks how urgent a finding is.
type Severity int

// Severity levels, ordered from least to most severe.
const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < SeverityInfo || s > SeverityCritical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

// MarshalText encodes the severity as its lowercase name.
func (s Severity) MarshalText() ([]byte, error) {
	if s < SeverityInfo || s > SeverityCritical {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText decodes a lowercase severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseSeverity parses a severity name such as "high".
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(name, n) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want one of %s)", name, strings.Join(severityNames[:], ", "))
}

// Finding is a single issue reported by a module.
type Finding struct {
	Module string `json:"module"`
	// Rule is a stable identifier such as "ports/docker-ufw-bypass", used to
	// group findings across runs (for example as the SARIF ruleId).
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	// Risk says why this kind of exposure is dangerous in general; Why
	// explains the situation on this host (firewall, bind address, ...).
	Risk        string `json:"risk,omitempty"`
	Why         string `json:"why,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Remediation string `json:"remediation,omitempty"`

	// Accepted is set when the user accepted this finding as a known risk.
	// Accepted findings are listed separately and never fail a run.
	Accepted *Acceptance `json:"accepted,omitempty"`

	// Summary is the one-line view used by the terminal renderer. It is not
	// part of the JSON or SARIF output.
	Summary Summary `json:"-"`
	// Verify, if set, tells the terminal renderer how the user can check
	// from outside that the port is reachable. Not part of JSON or SARIF.
	Verify *Probe `json:"-"`
}

// Probe is a network endpoint to test from another network.
type Probe struct {
	// Host is an IP address, or a placeholder such as "<server-ip>" when no
	// public address is known.
	Host string
	Port uint16
	// Proto is "tcp" or "udp".
	Proto string
}

// IPv6 reports whether Host is an IPv6 address.
func (p Probe) IPv6() bool { return strings.Contains(p.Host, ":") }

// Acceptance records why and until when a finding is accepted.
type Acceptance struct {
	Reason string `json:"reason"`
	// Expires is the last day of the acceptance, as YYYY-MM-DD.
	Expires string `json:"expires"`
}

// Summary describes a finding in short, human-readable columns. All fields
// are optional; a finding without a Summary is shown by its Title.
type Summary struct {
	// Key identifies the subject, e.g. "6379/tcp".
	Key string
	// Name says what it is, e.g. "Redis".
	Name string
	// Source says who exposes it, e.g. "sshd", "NodePort", "container web".
	Source string
	// Location says where, e.g. "all interfaces" or "default/redis".
	Location string
	// FixTopic and Fix are a one-line remediation shown once per distinct
	// pair in the "How to fix" section, e.g. "Databases" / "Use ClusterIP".
	FixTopic string
	Fix      string
}

// Sort orders findings by descending severity, then module, resource and title.
func Sort(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity, a.Severity),
			cmp.Compare(a.Module, b.Module),
			cmp.Compare(a.Resource, b.Resource),
			cmp.Compare(a.Title, b.Title),
		)
	})
}

// AnyAtLeast reports whether any open finding has at least the given
// severity. Accepted findings are not counted.
func AnyAtLeast(findings []Finding, threshold Severity) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool { return f.Accepted == nil && f.Severity >= threshold })
}
