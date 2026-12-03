package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func verifyReport(probes ...*Probe) Report {
	r := terminalReport()
	fs := r.Sections[0].Findings
	for i, p := range probes {
		fs[i].Verify = p
	}
	return r
}

func TestVerifyDetails(t *testing.T) {
	tests := []struct {
		name  string
		probe *Probe
		want  []string
		not   []string
	}{
		{name: "tcp public IPv4", probe: &Probe{Host: "198.51.100.7", Port: 10250, Proto: "tcp"},
			want: []string{"    Verify nc -zv -w 3 198.51.100.7 10250\n           Run from a network that is NOT on your firewall allowlist",
				"refused =\n           reachable but closed.\n    ID     ports/x"}},
		{name: "no public address", probe: &Probe{Port: 10250, Proto: "tcp"},
			want: []string{"Verify nc -zv -w 3 <server-ip> 10250"}},
		{name: "IPv6", probe: &Probe{Host: "2001:db8::7", Port: 10250, Proto: "tcp"},
			want: []string{"Verify nc -zv -w 3 2001:db8::7 10250"}},
		{name: "udp", probe: &Probe{Host: "198.51.100.7", Port: 8472, Proto: "udp"},
			want: []string{"Verify UDP reachability can't be reliably tested with nc; use nmap -sU -p 8472 198.51.100.7 from\n           outside."},
			not:  []string{"nc -zv", "Connected = reachable"}},
		{name: "untrusted host never reaches the command", probe: &Probe{Host: "1.2.3.4;reboot", Port: 10250, Proto: "tcp"},
			want: []string{"nc -zv -w 3 <server-ip> 10250"}, not: []string{"reboot"}},
		{name: "zone is dropped", probe: &Probe{Host: "fe80::1%eth0", Port: 10250, Proto: "tcp"},
			want: []string{"nc -zv -w 3 <server-ip> 10250"}},
		{name: "no probe", want: []string{"    Fix    Full fix for kubelet.\n    ID"}, not: []string{"Verify"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := renderString(t, verifyReport(tt.probe), Options{Width: 100, Details: true})
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, n := range tt.not {
				if strings.Contains(out, n) {
					t.Errorf("unexpected %q in:\n%s", n, out)
				}
			}
		})
	}
}

func TestVerifySummary(t *testing.T) {
	pub := func(port uint16, proto string) *Probe { return &Probe{Host: "198.51.100.7", Port: port, Proto: proto} }
	tests := []struct {
		name   string
		probes []*Probe
		accept []int
		all    bool
		want   string
	}{
		{name: "grouped and sorted by address",
			probes: []*Probe{pub(10250, "tcp"), {Host: "203.0.113.10", Port: 30379, Proto: "tcp"}, pub(30432, "tcp"), pub(22, "tcp")},
			want:   "Verify from outside (a network not on your allowlist):\n  nmap -Pn -p 22,10250,30432 198.51.100.7\n  nmap -Pn -p 30379 203.0.113.10\n\n"},
		{name: "IPv6 needs -6",
			probes: []*Probe{{Host: "2001:db8::7", Port: 22, Proto: "tcp"}},
			want:   "  nmap -6 -Pn -p 22 2001:db8::7\n"},
		{name: "placeholder",
			probes: []*Probe{{Port: 22, Proto: "tcp"}},
			want:   "  nmap -Pn -p 22 <server-ip>\n"},
		{name: "udp, accepted and info findings are left out",
			probes: []*Probe{pub(8472, "udp"), pub(30379, "tcp"), pub(30432, "tcp"), nil, pub(80, "tcp")},
			accept: []int{1},
			want:   "  nmap -Pn -p 30432 198.51.100.7\n\n"},
		{name: "info findings with --all",
			probes: []*Probe{nil, nil, nil, nil, pub(80, "tcp")},
			all:    true,
			want:   "  nmap -Pn -p 80 198.51.100.7\n\n"},
		{name: "nothing to verify",
			probes: []*Probe{pub(8472, "udp")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := verifyReport(tt.probes...)
			for _, i := range tt.accept {
				r.Sections[0].Findings[i].Accepted = &Acceptance{Reason: "x", Expires: "2027-01-01"}
			}
			out := renderString(t, r, Options{Width: 100, ShowAll: tt.all})
			if tt.want == "" {
				if strings.Contains(out, "Verify from outside") {
					t.Fatalf("unexpected summary:\n%s", out)
				}
				return
			}
			if !strings.Contains(out, tt.want) {
				t.Fatalf("missing %q in:\n%s", tt.want, out)
			}
		})
	}
}

func TestVerifySummaryWrapsLongPortLists(t *testing.T) {
	r := Report{Command: "ports", Sections: []Section{{Module: "ports"}}}
	for p := uint16(30000); p < 30030; p++ {
		f := portFinding(SeverityHigh, "x", "x", "x", "x", "x", "x", "x")
		f.Resource += strings.Repeat("x", int(p-30000))
		f.Verify = &Probe{Host: "198.51.100.7", Port: p, Proto: "tcp"}
		r.Sections[0].Findings = append(r.Sections[0].Findings, f)
	}
	out := renderString(t, r, Options{Width: 60})
	seen := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "  nmap ") {
			if len(l) > 60 {
				t.Errorf("line wider than 60: %q", l)
			}
			seen += strings.Count(l, ",") + 1
		}
	}
	if seen != 30 {
		t.Fatalf("ports listed = %d, want 30:\n%s", seen, out)
	}
}

func TestHideVerify(t *testing.T) {
	r := verifyReport(&Probe{Host: "198.51.100.7", Port: 10250, Proto: "tcp"}, &Probe{Host: "198.51.100.7", Port: 8472, Proto: "udp"})
	for _, details := range []bool{false, true} {
		out := renderString(t, r, Options{Width: 100, Details: details, HideVerify: true})
		for _, s := range []string{"Verify", "nmap", "nc -zv"} {
			if strings.Contains(out, s) {
				t.Errorf("details=%v: %q in:\n%s", details, s, out)
			}
		}
	}
}

func TestVerifyIsTerminalOnly(t *testing.T) {
	r := verifyReport(&Probe{Host: "198.51.100.7", Port: 10250, Proto: "tcp"})
	for _, format := range []Format{FormatJSON, FormatSARIF} {
		var b strings.Builder
		if err := Render(&b, format, r, Options{}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "198.51.100.7") || strings.Contains(b.String(), "nc -zv") {
			t.Errorf("%s output contains verify data", format)
		}
		if !json.Valid([]byte(b.String())) {
			t.Errorf("%s output is not JSON", format)
		}
	}
}
