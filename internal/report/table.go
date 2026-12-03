package report

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DefaultWidth is used when the terminal width is unknown. It is also the
// maximum: longer lines are hard to read, however wide the terminal is.
const DefaultWidth = 100

const (
	minWidth     = 40
	indent       = "  "
	labelIndent  = "    "
	labelWidth   = 7 // "Risk" plus padding, so text starts in one column
	columnGap    = 3
	minColumn    = 4
	maxInfoNames = 3
)

// terminal renders the human-readable report. It knows nothing about any
// particular module: rows come from Finding.Summary.
type terminal struct {
	w     *bufio.Writer
	st    Style
	opts  Options
	width int
}

func renderTerminal(w io.Writer, r Report, opts Options) error {
	t := &terminal{w: bufio.NewWriter(w), st: NewStyle(opts.Color), opts: opts, width: opts.Width}
	if t.width <= 0 {
		t.width = DefaultWidth
	}
	t.width = min(max(t.width, minWidth), DefaultWidth)

	title := "kusabi " + r.Command
	if r.Host != "" {
		title += " · " + r.Host
	}
	t.line(t.st.Bold(truncate(title, t.width)))
	t.line("")
	if len(r.Notes) > 0 {
		t.notes(r.Notes)
		t.line("")
	}

	total := 0
	var accepted []Finding
	for _, s := range r.Sections {
		if r.ShowSections {
			t.line(t.st.Bold(truncate("── "+s.Module+" ", t.width)) + t.st.Dim(strings.Repeat("─", max(0, min(t.width, 60)-utf8.RuneCountInString(s.Module)-4))))
			t.line("")
		}
		var open []Finding
		nAccepted := 0
		for _, f := range s.Findings {
			if f.Accepted != nil {
				accepted = append(accepted, f)
				nAccepted++
			} else {
				open = append(open, f)
			}
		}
		s.Findings = open
		t.section(s, nAccepted)
		total += len(open)
	}
	t.accepted(accepted)
	t.verifySummary(r.Sections)

	if total > 0 || len(accepted) > 0 {
		summary := plural(total, "finding", "findings")
		if len(accepted) > 0 {
			summary += fmt.Sprintf(" · %d accepted", len(accepted))
		}
		if !t.opts.Details && total > 0 {
			summary += " · run with --details for full explanations"
		}
		t.line(t.st.Dim(truncate(summary, t.width)))
	}
	return t.w.Flush()
}

func (t *terminal) line(s string) {
	_, _ = t.w.WriteString(s)
	_ = t.w.WriteByte('\n')
}

// section prints one module's open findings; accepted ones are listed at
// the end of the report.
func (t *terminal) section(s Section, accepted int) {
	findings := slices.Clone(s.Findings)
	Sort(findings)

	var visible, hidden []Finding
	for _, f := range findings {
		if f.Severity == SeverityInfo && !t.opts.ShowAll {
			hidden = append(hidden, f)
		} else {
			visible = append(visible, f)
		}
	}

	if len(visible) == 0 {
		ok := s.OK
		if ok == "" {
			ok = "No issues found"
		}
		if accepted > 0 {
			ok = fmt.Sprintf("No open findings (%d accepted)", accepted)
		}
		t.line(t.st.Success(truncate(ok, t.width-2)))
		t.line("")
	} else {
		t.groups(visible)
	}

	if len(hidden) > 0 {
		t.line(t.st.Dim(truncate(infoLine(hidden), t.width)))
		t.line("")
	}
	if len(s.Notes) > 0 {
		t.notes(s.Notes)
		t.line("")
	}
	if t.fixes(visible) {
		t.line("")
	}
}

// groups prints visible findings grouped by severity: one aligned row each,
// or one labelled block each with --details.
func (t *terminal) groups(findings []Finding) {
	var rows [][]string
	for _, f := range findings {
		if hasColumns(f) {
			rows = append(rows, rowCells(f))
		}
	}
	widths := fitColumns(rows, t.width-len(indent))

	for i := 0; i < len(findings); {
		sev := findings[i].Severity
		j := i
		for j < len(findings) && findings[j].Severity == sev {
			j++
		}
		t.line(t.st.Severity(sev, strings.ToUpper(sev.String())) + fmt.Sprintf(" (%d)", j-i))
		for _, f := range findings[i:j] {
			switch {
			case t.opts.Details:
				t.details(f)
			case hasColumns(f):
				t.row(rowCells(f), widths)
			default:
				// Findings without a summary are shown by their title.
				t.line(indent + t.st.Bold(truncate(f.Title, t.width-len(indent))))
			}
		}
		if !t.opts.Details {
			t.line("")
		}
		i = j
	}
}

func hasColumns(f Finding) bool {
	s := f.Summary
	return s.Key != "" || s.Name != "" || s.Source != "" || s.Location != ""
}

func rowCells(f Finding) []string {
	s := f.Summary
	return []string{s.Key, s.Name, s.Source, s.Location}
}

func plain(s string) string { return s }

// Source and location stay in the normal color: dim text is unreadable on
// many low-contrast themes.
var columnStyles = []func(Style, string) string{Style.Accent, Style.Bold, Style.plain, Style.plain}

// row pads cells before styling so escape codes never skew alignment.
func (t *terminal) row(cells []string, widths []int) {
	var b strings.Builder
	b.WriteString(indent)
	last := -1
	for i := range cells {
		if widths[i] > 0 {
			last = i
		}
	}
	for i, cell := range cells {
		if widths[i] == 0 {
			continue
		}
		cell = truncate(cell, widths[i])
		pad := ""
		if i < last {
			pad = strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)+columnGap)
		}
		b.WriteString(columnStyles[i](t.st, cell))
		b.WriteString(pad)
	}
	t.line(strings.TrimRight(b.String(), " "))
}

// details prints one finding as a labelled block followed by a blank line:
//
//	6443/tcp  Kubernetes API · k3s-server · all interfaces
//	  Risk   ...
//	  Why    ...
//	  Fix    ...
//	  Verify nc -zv -w 3 203.0.113.10 6443
//	  ID     ports/host-listener · host [::]:6443
func (t *terminal) details(f Finding) {
	t.header(f)
	t.labelled("Risk", f.Risk, plain)
	if f.Why != f.Risk {
		t.labelled("Why", f.Why, plain)
	}
	t.labelled("Fix", f.Remediation, plain)
	t.verify(f.Verify)
	t.labelled("ID", findingID(f), t.st.Dim)
	t.line("")
}

const verifyHelp = "Run from a network that is NOT on your firewall allowlist (e.g. a phone hotspot), " +
	"not from this server or your VPN. Connected = reachable, timeout = filtered, refused = reachable but closed."

// verify prints how to test reachability from outside.
func (t *terminal) verify(p *Probe) {
	if p == nil || t.opts.HideVerify {
		return
	}
	host := probeHost(*p)
	switch p.Proto {
	case "tcp":
		t.labelled("Verify", fmt.Sprintf("nc -zv -w 3 %s %d", host, p.Port), plain)
		t.labelled("", verifyHelp, plain)
	case "udp":
		t.labelled("Verify", fmt.Sprintf("UDP reachability can't be reliably tested with nc; use %s from outside.",
			nmapCommand(host, p.IPv6(), true, []uint16{p.Port})), plain)
	}
}

// serverPlaceholder stands for the host's address when no public one is
// known.
const serverPlaceholder = "<server-ip>"

// probeHost only lets an IP address or the fixed placeholder into a command
// the user may paste into a shell: hosts can come from untrusted API data.
func probeHost(p Probe) string {
	if a, err := netip.ParseAddr(p.Host); err == nil && a.Zone() == "" {
		return a.String()
	}
	return serverPlaceholder
}

func nmapCommand(host string, ipv6, udp bool, ports []uint16) string {
	parts := []string{"nmap"}
	if ipv6 {
		parts = append(parts, "-6")
	}
	if udp {
		parts = append(parts, "-sU")
	} else {
		parts = append(parts, "-Pn")
	}
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(int(p))
	}
	return strings.Join(append(parts, "-p", strings.Join(list, ","), host), " ")
}

// verifySummary prints one nmap command per address for the open TCP
// findings, so the whole report can be checked at once.
func (t *terminal) verifySummary(sections []Section) {
	if t.opts.HideVerify {
		return
	}
	type target struct {
		host  string
		ipv6  bool
		ports []uint16
	}
	var targets []*target
	byHost := map[string]*target{}
	for _, s := range sections {
		for _, f := range s.Findings {
			p := f.Verify
			// Only what the report shows: accepted findings are left out,
			// info findings unless --all.
			if p == nil || p.Proto != "tcp" || f.Accepted != nil || (f.Severity == SeverityInfo && !t.opts.ShowAll) {
				continue
			}
			host := probeHost(*p)
			tg, ok := byHost[host]
			if !ok {
				tg = &target{host: host, ipv6: p.IPv6() && host != serverPlaceholder}
				byHost[host] = tg
				targets = append(targets, tg)
			}
			if !slices.Contains(tg.ports, p.Port) {
				tg.ports = append(tg.ports, p.Port)
			}
		}
	}
	if len(targets) == 0 {
		return
	}
	t.line(t.st.Bold("Verify from outside (a network not on your allowlist):"))
	for _, tg := range targets {
		slices.Sort(tg.ports)
		// Long port lists are split so every command fits on one line and
		// can be copied as is.
		for rest := tg.ports; len(rest) > 0; {
			n := len(rest)
			for n > 1 && len(indent)+len(nmapCommand(tg.host, tg.ipv6, false, rest[:n])) > t.width {
				n--
			}
			t.line(indent + nmapCommand(tg.host, tg.ipv6, false, rest[:n]))
			rest = rest[n:]
		}
	}
	var notes []string
	for _, s := range sections {
		for _, n := range s.VerifyNotes {
			if !slices.Contains(notes, n) {
				notes = append(notes, n)
			}
		}
	}
	for _, n := range notes {
		t.wrapped(indent, "", n, func(s string) string { return s })
	}
	t.line("")
}

func findingID(f Finding) string {
	if f.Resource == "" {
		return f.Rule
	}
	return f.Rule + " · " + f.Resource
}

// header is "<key>  <name> · <source> · <location>"; only the trailing
// source and location are shortened if the line is too long.
func (t *terminal) header(f Finding) {
	if !hasColumns(f) {
		t.wrapped(indent, "", f.Title, t.st.Bold)
		return
	}
	s := f.Summary
	var b strings.Builder
	b.WriteString(indent)
	room := t.width - len(indent)
	if s.Key != "" {
		key := truncate(s.Key, room)
		b.WriteString(t.st.Accent(key) + "  ")
		room -= utf8.RuneCountInString(key) + 2
	}
	var parts []string
	for _, p := range []string{s.Source, s.Location} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	name := truncate(s.Name, max(room, 0))
	b.WriteString(t.st.Bold(name))
	room -= utf8.RuneCountInString(name)
	if len(parts) > 0 && s.Name != "" {
		rest := truncate(" · "+strings.Join(parts, " · "), max(room, 0))
		b.WriteString(rest)
	} else if len(parts) > 0 {
		b.WriteString(truncate(strings.Join(parts, " · "), max(room, 0)))
	}
	t.line(strings.TrimRight(b.String(), " "))
}

// labelled prints "<label>  <text>" with the label bold and every line of
// the text starting in the same column.
func (t *terminal) labelled(label, text string, style func(string) string) {
	if text == "" {
		return
	}
	hang := labelIndent + strings.Repeat(" ", labelWidth)
	for i, l := range wrap(text, t.width-len(hang)) {
		if i == 0 {
			pad := strings.Repeat(" ", labelWidth-len(label))
			t.line(labelIndent + t.st.Bold(label) + pad + style(l))
		} else {
			t.line(hang + style(l))
		}
	}
}

// accepted lists accepted findings so an accepted risk is never hidden: the
// same row as an open finding, then a dim line with expiry and reason, and
// with --details the full ID.
//
//	5432/tcp  PostgreSQL  container db  all interfaces
//	  accepted until 2027-06-01 · Only reachable via VPN
func (t *terminal) accepted(findings []Finding) {
	if len(findings) == 0 {
		return
	}
	Sort(findings)
	t.line(t.st.Dim(fmt.Sprintf("Accepted (%d)", len(findings))))
	var rows [][]string
	for _, f := range findings {
		if hasColumns(f) {
			rows = append(rows, rowCells(f))
		}
	}
	widths := fitColumns(rows, t.width-len(indent))
	for _, f := range findings {
		if hasColumns(f) {
			t.row(rowCells(f), widths)
		} else {
			t.line(indent + t.st.Bold(truncate(f.Title, t.width-len(indent))))
		}
		// Only the reason is shortened, never the date.
		until := "accepted until " + f.Accepted.Expires
		room := t.width - len(labelIndent) - utf8.RuneCountInString(until) - 3
		line := until
		if f.Accepted.Reason != "" && room > 0 {
			line += " · " + truncate(f.Accepted.Reason, room)
		}
		t.line(t.st.Dim(labelIndent + line))
		if t.opts.Details {
			t.labelled("ID", findingID(f), t.st.Dim)
		}
	}
	t.line("")
}

// fixes prints the distinct one-line remediations of the visible findings.
func (t *terminal) fixes(findings []Finding) bool {
	type fix struct{ topic, text string }
	var list []fix
	seen := map[fix]bool{}
	for _, f := range findings {
		x := fix{f.Summary.FixTopic, f.Summary.Fix}
		if x.text == "" || seen[x] {
			continue
		}
		seen[x] = true
		list = append(list, x)
	}
	if len(list) == 0 {
		return false
	}

	topicWidth := 0
	for _, x := range list {
		topicWidth = max(topicWidth, utf8.RuneCountInString(x.topic))
	}
	topicWidth = min(topicWidth, (t.width-len(indent))/2)

	t.line(t.st.Bold("How to fix"))
	prev := ""
	textIndent := strings.Repeat(" ", len(indent)+topicWidth+2)
	for _, x := range list {
		topic := ""
		if x.topic != prev {
			topic = truncate(x.topic, topicWidth)
		}
		prev = x.topic
		for i, l := range wrap(x.text, t.width-len(textIndent)) {
			if i == 0 {
				pad := strings.Repeat(" ", topicWidth-utf8.RuneCountInString(topic)+2)
				t.line(indent + topic + pad + l)
			} else {
				t.line(textIndent + l)
			}
		}
	}
	return true
}

func (t *terminal) notes(notes []string) {
	for _, n := range notes {
		for i, l := range wrap(n, t.width-len(warnPrefix)) {
			if i == 0 {
				t.line(t.st.Warning(l))
			} else {
				t.line(t.st.paint(ansiYellow, strings.Repeat(" ", len(warnPrefix))+l))
			}
		}
	}
}

// wrapped prints "<lead><label><text>" word-wrapped to the terminal width;
// continuation lines are indented under the text, not under the label.
func (t *terminal) wrapped(lead, label, text string, style func(string) string) {
	hang := lead + strings.Repeat(" ", utf8.RuneCountInString(label))
	for i, l := range wrap(text, t.width-utf8.RuneCountInString(hang)) {
		if i == 0 {
			t.line(lead + label + style(l))
		} else {
			t.line(hang + style(l))
		}
	}
}

func infoLine(hidden []Finding) string {
	var names []string
	for _, f := range hidden {
		n := f.Summary.Name
		if n == "" {
			n = f.Module
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if len(names) > maxInfoNames {
		names = append(names[:maxInfoNames], "…")
	}
	return fmt.Sprintf("+ %d info (%s) · use --all to show", len(hidden), strings.Join(names, ", "))
}

// fitColumns returns the column widths, shrinking the widest column until
// the row fits. Columns that are empty in every row get width 0.
func fitColumns(rows [][]string, avail int) []int {
	if len(rows) == 0 {
		return nil
	}
	widths := make([]int, len(rows[0]))
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	used := func() int {
		n, cols := 0, 0
		for _, w := range widths {
			if w > 0 {
				n += w
				cols++
			}
		}
		return n + max(0, cols-1)*columnGap
	}
	for used() > avail {
		widest := 0
		for i, w := range widths {
			if w >= widths[widest] {
				widest = i
			}
		}
		if widths[widest] <= minColumn {
			break
		}
		widths[widest]--
	}
	return widths
}

// wrap splits text into lines of at most width runes, breaking at spaces.
func wrap(text string, width int) []string {
	width = max(width, 10)
	var lines []string
	var cur []string
	n := 0
	var words []string
	for _, word := range strings.Fields(text) {
		// A word longer than a line (a long resource name) is split, never
		// cut, so no information is lost.
		for r := []rune(word); len(r) > 0; {
			k := min(len(r), width)
			words = append(words, string(r[:k]))
			r = r[k:]
		}
	}
	for _, word := range words {
		wl := utf8.RuneCountInString(word)
		if n > 0 && n+1+wl > width {
			lines = append(lines, strings.Join(cur, " "))
			cur, n = nil, 0
		}
		if n > 0 {
			n++
		}
		cur = append(cur, word)
		n += wl
	}
	if len(cur) > 0 {
		lines = append(lines, strings.Join(cur, " "))
	}
	return lines
}

func truncate(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
