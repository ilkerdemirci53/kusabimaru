package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string { return ansi.ReplaceAllString(s, "") }

func portFinding(sev Severity, key, name, source, loc, topic, fix, detail string) Finding {
	return Finding{
		Module: "ports", Rule: "ports/x", Severity: sev, Title: name + " on " + key, Resource: "host " + key,
		Risk: detail, Remediation: "Full fix for " + name + ".",
		Summary: Summary{Key: key, Name: name, Source: source, Location: loc, FixTopic: topic, Fix: fix},
	}
}

func terminalReport() Report {
	shared := "Shared explanation that appears in many findings."
	return Report{
		Command: "ports",
		Host:    "vps1",
		Notes:   []string{"Not running as root: process names and UFW rules may be missing. Use sudo for a full report."},
		Sections: []Section{{
			Module: "ports",
			OK:     "No exposed ports found",
			Notes:  []string{"No host firewall (UFW) found."},
			Findings: []Finding{
				portFinding(SeverityCritical, "10250/tcp", "kubelet", "k3s-server", "all interfaces", "Control plane", "Never expose", shared),
				portFinding(SeverityHigh, "30379/tcp", "Redis", "NodePort", "dev/redis", "Databases", "Use ClusterIP", shared),
				portFinding(SeverityHigh, "30432/tcp", "PostgreSQL", "NodePort", "dev/postgres", "Databases", "Use ClusterIP", "Postgres detail."),
				portFinding(SeverityLow, "22/tcp", "SSH", "sshd", "all interfaces", "SSH", "Key-only auth", "SSH detail."),
				portFinding(SeverityInfo, "80/tcp", "traefik", "LoadBalancer", "kube-system/traefik", "Ingress", "Expected", "Controller."),
				{Module: "ports", Rule: "ports/y", Severity: SeverityMedium, Title: "Finding without a summary"},
			},
		}},
	}
}

func renderString(t *testing.T, r Report, opts Options) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, FormatTable, r, opts); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTerminalLayout(t *testing.T) {
	tests := []struct {
		name    string
		report  func() Report
		opts    Options
		want    []string
		notWant []string
	}{
		{
			name:   "grouped by severity with one row per finding",
			report: terminalReport,
			want: []string{
				"kusabi ports · vps1\n",
				"CRITICAL (1)\n  10250/tcp   kubelet      k3s-server   all interfaces\n",
				"HIGH (2)\n  30379/tcp   Redis",
				"MEDIUM (1)\n  Finding without a summary\n",
				"+ 1 info (traefik) · use --all to show",
				"! Not running as root: process names and UFW rules may be missing. Use sudo for a full report.",
				"! No host firewall (UFW) found.",
				"How to fix\n  Control plane  Never expose\n  Databases      Use ClusterIP\n  SSH            Key-only auth\n",
				"6 findings · run with --details for full explanations",
			},
			notWant: []string{"INFO (", "Expected", "Shared explanation", "Full fix"},
		},
		{
			name:    "--all shows info findings and their fixes",
			report:  terminalReport,
			opts:    Options{ShowAll: true},
			want:    []string{"INFO (1)\n  80/tcp", "  Ingress        Expected"},
			notWant: []string{"use --all"},
		},
		{
			name:   "--details shows a labelled block per finding",
			report: terminalReport,
			opts:   Options{Details: true},
			want: []string{
				`CRITICAL (1)
  10250/tcp  kubelet · k3s-server · all interfaces
    Risk   Shared explanation that appears in many findings.
    Fix    Full fix for kubelet.
    ID     ports/x · host 10250/tcp

HIGH (2)
`,
				`  30379/tcp  Redis · NodePort · dev/redis
    Risk   Shared explanation that appears in many findings.
    Fix    Full fix for Redis.
    ID     ports/x · host 30379/tcp

  30432/tcp`,
				`MEDIUM (1)
  Finding without a summary
    ID     ports/y

`,
				"6 findings\n",
			},
			notWant: []string{"run with --details"},
		},
		{
			name: "no findings",
			report: func() Report {
				return Report{Command: "ports", Sections: []Section{{Module: "ports", OK: "No exposed ports found"}}}
			},
			want:    []string{"kusabi ports\n\n✓ No exposed ports found\n"},
			notWant: []string{"findings", "How to fix"},
		},
		{
			name: "only info findings",
			report: func() Report {
				return Report{Command: "ports", Sections: []Section{{Module: "ports", OK: "No exposed ports found",
					Findings: []Finding{portFinding(SeverityInfo, "80/tcp", "traefik", "LoadBalancer", "x", "", "", "")}}}}
			},
			want: []string{"✓ No exposed ports found\n", "+ 1 info (traefik) · use --all to show", "1 finding ·"},
		},
		{
			name: "scan prints a header per module and a default OK text",
			report: func() Report {
				r := terminalReport()
				r.Command, r.ShowSections = "scan", true
				r.Sections = append(r.Sections, Section{Module: "certs"})
				return r
			},
			want: []string{"kusabi scan · vps1\n", "── ports ", "── certs ", "✓ No issues found\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			opts.Width = 100
			out := renderString(t, tt.report(), opts)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in:\n%s", w, out)
				}
			}
			if strings.Count(out, "Not running as root") > 1 || strings.Count(out, "No host firewall") > 1 {
				t.Errorf("notes must be printed once:\n%s", out)
			}
		})
	}
}

func TestTerminalColors(t *testing.T) {
	r := terminalReport()
	plain := renderString(t, r, Options{Width: 100, ShowAll: true})
	color := renderString(t, r, Options{Width: 100, ShowAll: true, Color: true})

	if stripANSI(color) != plain {
		t.Fatalf("colors must not change the layout:\n%s\n---\n%s", stripANSI(color), plain)
	}
	if strings.ContainsRune(plain, '\x1b') {
		t.Fatal("plain output contains escape codes")
	}
	for _, want := range []string{
		"\x1b[1;97;41mCRITICAL\x1b[0m",      // badge
		"\x1b[1;31mHIGH\x1b[0m",             // red bold
		"\x1b[33mMEDIUM\x1b[0m",             // yellow
		"\x1b[34mLOW\x1b[0m",                // blue
		"\x1b[90mINFO\x1b[0m",               // gray
		"\x1b[36m10250/tcp\x1b[0m",          // port in cyan
		"\x1b[1mkubelet\x1b[0m",             // name in bold
		"\x1b[1mkusabi ports · vps1\x1b[0m", // title bold
		"\x1b[33m! No host firewall",        // notes yellow
		"\x1b[1mHow to fix\x1b[0m",          // section title bold
	} {
		if !strings.Contains(color, want) {
			t.Errorf("missing %q in colored output:\n%q", want, color)
		}
	}
	if strings.Contains(color, "\x1b[2mk3s-server") {
		t.Error("source must not be dim: it is unreadable on low-contrast themes")
	}
	details := renderString(t, r, Options{Width: 100, Details: true, Color: true})
	for _, want := range []string{"\x1b[1mRisk\x1b[0m   ", "\x1b[1mFix\x1b[0m    ", "\x1b[1mID\x1b[0m     \x1b[2mports/x · host 10250/tcp\x1b[0m"} {
		if !strings.Contains(details, want) {
			t.Errorf("missing %q in --details output:\n%q", want, details)
		}
	}
	// Within the finding blocks only the ID line is dim.
	for _, l := range strings.Split(details, "\n") {
		if strings.HasPrefix(l, "    ") && strings.Contains(l, "\x1b[2m") && !strings.Contains(l, "ID\x1b[0m") {
			t.Errorf("dim text outside an ID line: %q", l)
		}
	}
	empty := Report{Command: "ports", Sections: []Section{{OK: "No exposed ports found"}}}
	if !strings.Contains(renderString(t, empty, Options{Color: true}), "\x1b[1;32m✓ No exposed ports found") {
		t.Error("success line must be green")
	}
}

func TestTerminalFitsWidth(t *testing.T) {
	r := terminalReport()
	r.Sections[0].Findings[1].Summary.Location = "a-very-long-namespace-name/an-even-longer-service-name-that-goes-on"
	for _, width := range []int{40, 60, 80} {
		out := renderString(t, r, Options{Width: width, Details: true, ShowAll: true})
		for _, line := range strings.Split(out, "\n") {
			if n := utf8.RuneCountInString(line); n > width {
				t.Errorf("width %d: line has %d runes: %q", width, n, line)
			}
		}
		if !strings.Contains(out, "…") {
			t.Errorf("width %d: expected truncation", width)
		}
	}
}

func TestFitColumns(t *testing.T) {
	tests := []struct {
		rows  [][]string
		avail int
		want  []int
	}{
		{rows: [][]string{{"22/tcp", "SSH", "sshd", "all"}}, avail: 100, want: []int{6, 3, 4, 3}},
		{rows: [][]string{{"", "title only", "", ""}}, avail: 100, want: []int{0, 10, 0, 0}},
		{rows: [][]string{{"10250/tcp", "kubelet", "k3s-server", "all interfaces"}}, avail: 30, want: []int{6, 5, 5, 5}},
	}
	for _, tt := range tests {
		got := fitColumns(tt.rows, tt.avail)
		if len(got) != len(tt.want) {
			t.Fatalf("got %v", got)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("fitColumns(%v, %d) = %v, want %v", tt.rows, tt.avail, got, tt.want)
				break
			}
		}
	}
}

func TestWrap(t *testing.T) {
	got := wrap("one two three four five", 10)
	want := []string{"one two", "three four", "five"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("wrap = %q", got)
	}
}

func TestDetailsAndNotesWrapWithoutLosingText(t *testing.T) {
	fix := "Allow only your Prometheus server, e.g. `ufw allow from <prometheus-ip> to any port 9100 proto tcp`, or bind the exporter to a private address."
	long := "k8s service a-namespace-with-a-name-far-longer-than-any-terminal-line-could-ever-hold/x"
	f := portFinding(SeverityLow, "9100/tcp", "node_exporter", "node_exporter", "all interfaces", "Metrics exporters", "Allow only your Prometheus server", "Detail text that is long enough to need several lines at this width.")
	f.Remediation, f.Resource = fix, long
	r := Report{Command: "ports", Notes: []string{"No host firewall (UFW) found. Provider firewalls such as Hetzner Cloud Firewall may still block these; kusabi can't see them."},
		Sections: []Section{{Module: "ports", Findings: []Finding{f}}}}

	for _, width := range []int{40, 60, 100} {
		out := renderString(t, r, Options{Width: width, Details: true})
		lines := strings.Split(out, "\n")
		for _, l := range lines {
			if n := utf8.RuneCountInString(l); n > width {
				t.Errorf("width %d: %d runes: %q", width, n, l)
			}
		}
		for i, l := range lines {
			if strings.HasPrefix(l, "    Fix    ") {
				for _, next := range lines[i+1:] {
					if !strings.HasPrefix(next, "           ") || strings.HasPrefix(next, "    ID") {
						break
					}
					if strings.HasPrefix(next, "            ") {
						t.Errorf("width %d: fix continuation over-indented: %q", width, next)
					}
				}
			}
		}
		// Every word survives wrapping: details are wrapped, never cut.
		flat := strings.Join(strings.Fields(out), " ")
		for _, text := range []string{fix, f.Risk, r.Notes[0], "Allow only your Prometheus server"} {
			if !strings.Contains(flat, text) {
				t.Errorf("width %d: text lost or cut: %q", width, text)
			}
		}
		if !strings.Contains(strings.ReplaceAll(out, "\n           ", ""), strings.TrimPrefix(long, "k8s service ")) {
			t.Errorf("width %d: long resource was cut", width)
		}
	}

	narrow := renderString(t, r, Options{Width: 40, Details: true})
	for _, want := range []string{
		"    Fix    Allow only your Prometheus\n           server,",
		"! No host firewall (UFW) found. Provider\n  firewalls such as Hetzner Cloud\n",
		"  Metrics exporters  Allow only your\n                     Prometheus server\n",
	} {
		if !strings.Contains(narrow, want) {
			t.Errorf("missing %q in:\n%s", want, narrow)
		}
	}
}

func TestWideTerminalStaysReadable(t *testing.T) {
	r := terminalReport()
	r.Sections[0].Findings[1].Risk = strings.Repeat("A long explanation of why this is risky. ", 8)
	for _, opts := range []Options{{Width: 160}, {Width: 160, Details: true, ShowAll: true}} {
		out := renderString(t, r, opts)
		for _, l := range strings.Split(out, "\n") {
			if n := utf8.RuneCountInString(l); n > 100 {
				t.Errorf("details=%v: line of %d runes on a 160-column terminal: %q", opts.Details, n, l)
			}
		}
	}
}

func TestAcceptedSection(t *testing.T) {
	r := terminalReport()
	fs := r.Sections[0].Findings
	fs[1].Accepted = &Acceptance{Reason: "Only reachable via VPN", Expires: "2027-06-01"}
	fs[4].Accepted = &Acceptance{Reason: "Expected", Expires: "2027-01-01"} // info
	out := renderString(t, r, Options{Width: 100})
	for _, want := range []string{
		"HIGH (1)\n  30432/tcp",
		"Accepted (2)\n" +
			"  30379/tcp   Redis     NodePort       dev/redis\n" +
			"    accepted until 2027-06-01 · Only reachable via VPN\n" +
			"  80/tcp      traefik   LoadBalancer   kube-system/traefik\n" +
			"    accepted until 2027-01-01 · Expected\n\n",
		"4 findings · 2 accepted · run with --details",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	open, _, _ := strings.Cut(out, "Accepted (2)")
	if strings.Contains(open, "30379/tcp") || strings.Contains(out, "+ 1 info") {
		t.Errorf("accepted findings must not be listed with the open ones:\n%s", out)
	}
	if strings.Contains(out, "ID ") {
		t.Errorf("the ID is only shown with --details:\n%s", out)
	}
	colored := renderString(t, r, Options{Width: 100, Color: true})
	// The row looks like an open finding's row; only the acceptance line is dim.
	if !strings.Contains(colored, "\x1b[36m30379/tcp\x1b[0m") || !strings.Contains(colored, "\x1b[2m    accepted until 2027-06-01 · Only reachable via VPN\x1b[0m") {
		t.Errorf("accepted styling:\n%q", colored)
	}

	details := renderString(t, r, Options{Width: 100, Details: true})
	if !strings.Contains(details, "    accepted until 2027-06-01 · Only reachable via VPN\n    ID     ports/x · host 30379/tcp\n") {
		t.Errorf("--details must show the full ID:\n%s", details)
	}

	// Only the reason is shortened, never the row, the date or the ID.
	long := Report{Command: "ports", Sections: []Section{{Module: "ports", Findings: []Finding{fs[1]}}}}
	long.Sections[0].Findings[0].Accepted = &Acceptance{Reason: strings.Repeat("very long reason ", 10), Expires: "2027-06-01"}
	narrow := renderString(t, long, Options{Width: 60})
	if !strings.Contains(narrow, "  30379/tcp   Redis   NodePort   dev/redis\n    accepted until 2027-06-01 · very long reason very long …\n") {
		t.Errorf("long reason:\n%s", narrow)
	}

	only := Report{Command: "ports", Sections: []Section{{Module: "ports", OK: "No exposed ports found", Findings: []Finding{fs[1]}}}}
	if out := renderString(t, only, Options{}); !strings.Contains(out, "✓ No open findings (1 accepted)") {
		t.Errorf("only accepted findings:\n%s", out)
	}
}
