package report

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// DefaultWidth is used when the terminal width is unknown.
const DefaultWidth = 100

const (
	minWidth     = 40
	indent       = "  "
	detailIndent = "      "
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
	t.width = max(t.width, minWidth)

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
	for _, s := range r.Sections {
		if r.ShowSections {
			t.line(t.st.Bold(truncate("── "+s.Module+" ", t.width)) + t.st.Dim(strings.Repeat("─", max(0, min(t.width, 60)-utf8.RuneCountInString(s.Module)-4))))
			t.line("")
		}
		t.section(s)
		total += len(s.Findings)
	}

	if total > 0 {
		summary := plural(total, "finding", "findings")
		if !t.opts.Details {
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

func (t *terminal) section(s Section) {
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

// groups prints visible findings grouped by severity, one aligned row each.
func (t *terminal) groups(findings []Finding) {
	var rows [][]string
	for _, f := range findings {
		if hasColumns(f) {
			rows = append(rows, rowCells(f))
		}
	}
	widths := fitColumns(rows, t.width-len(indent))

	seenDetail := map[string]bool{}
	for i := 0; i < len(findings); {
		sev := findings[i].Severity
		j := i
		for j < len(findings) && findings[j].Severity == sev {
			j++
		}
		t.line(t.st.Severity(sev, strings.ToUpper(sev.String())) + fmt.Sprintf(" (%d)", j-i))
		for _, f := range findings[i:j] {
			if hasColumns(f) {
				t.row(rowCells(f), widths)
			} else {
				// Findings without a summary are shown by their title.
				t.line(indent + t.st.Bold(truncate(f.Title, t.width-len(indent))))
			}
			if t.opts.Details {
				t.details(f, seenDetail)
			}
		}
		t.line("")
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

var columnStyles = []func(Style, string) string{Style.Accent, Style.Bold, Style.Dim, Style.Dim}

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

// details prints the full explanation under a row. Text already shown in
// this section (shared explanations) is not repeated.
func (t *terminal) details(f Finding, seen map[string]bool) {
	plain := func(s string) string { return s }
	if hasColumns(f) && f.Title != "" {
		t.wrapped(detailIndent, "", f.Title, t.st.Bold)
	}
	if f.Detail != "" && !seen[f.Detail] {
		seen[f.Detail] = true
		t.wrapped(detailIndent, "", f.Detail, plain)
	}
	if f.Remediation != "" && !seen[f.Remediation] {
		seen[f.Remediation] = true
		t.wrapped(detailIndent, "Fix: ", f.Remediation, plain)
	}
	ref := f.Rule
	if f.Resource != "" {
		ref += " · " + f.Resource
	}
	t.wrapped(detailIndent, "", ref, t.st.Dim)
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
