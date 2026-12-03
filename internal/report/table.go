package report

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const maxCellRunes = 60

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
)

var severityColors = map[Severity]string{
	SeverityInfo:     "\x1b[36m",
	SeverityLow:      "\x1b[34m",
	SeverityMedium:   "\x1b[33m",
	SeverityHigh:     "\x1b[31m",
	SeverityCritical: "\x1b[1;35m",
}

type painter bool

func (p painter) paint(code, s string) string {
	if !p || code == "" {
		return s
	}
	return code + s + ansiReset
}

func renderTable(w io.Writer, findings []Finding, opts Options) error {
	bw := bufio.NewWriter(w)
	p := painter(opts.Color)

	if len(findings) == 0 {
		fmt.Fprintln(bw, "No findings.")
		return bw.Flush()
	}

	headers := []string{"#", "SEVERITY", "MODULE", "RESOURCE", "TITLE"}
	rows := make([][]string, len(findings))
	for i, f := range findings {
		rows[i] = []string{
			fmt.Sprint(i + 1),
			strings.ToUpper(f.Severity.String()),
			f.Module,
			truncate(f.Resource, maxCellRunes),
			f.Title,
		}
	}
	widths := columnWidths(headers, rows)

	writeRow(bw, headers, widths, func(_ int, cell string) string { return p.paint(ansiBold, cell) })
	for i, row := range rows {
		sev := findings[i].Severity
		writeRow(bw, row, widths, func(col int, cell string) string {
			if col == 1 {
				return p.paint(severityColors[sev], cell)
			}
			return cell
		})
	}

	fmt.Fprintln(bw)
	for i, f := range findings {
		fmt.Fprintf(bw, "%s %s\n", p.paint(ansiBold, fmt.Sprintf("[%d]", i+1)), p.paint(ansiBold, f.Title))
		writeField(bw, p, "resource", f.Resource)
		writeField(bw, p, "detail", f.Detail)
		writeField(bw, p, "fix", f.Remediation)
		writeField(bw, p, "rule", f.Rule)
		fmt.Fprintln(bw)
	}
	fmt.Fprintln(bw, summary(findings))
	return bw.Flush()
}

func writeField(w io.Writer, p painter, label, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(w, "    %s %s\n", p.paint(ansiDim, label+":"), value)
}

// writeRow pads cells before styling so escape codes do not skew alignment.
func writeRow(w io.Writer, cells []string, widths []int, style func(col int, cell string) string) {
	for i, cell := range cells {
		padded := cell
		if i < len(cells)-1 {
			padded += strings.Repeat(" ", widths[i]-utf8.RuneCountInString(cell)+2)
		}
		fmt.Fprint(w, style(i, padded))
	}
	fmt.Fprintln(w)
}

func columnWidths(headers []string, rows [][]string) []int {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			widths[i] = max(widths[i], utf8.RuneCountInString(cell))
		}
	}
	return widths
}

func truncate(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}

func summary(findings []Finding) string {
	counts := make([]int, len(severityNames))
	for _, f := range findings {
		counts[f.Severity]++
	}
	var parts []string
	for s := SeverityCritical; s >= SeverityInfo; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	noun := "findings"
	if len(findings) == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s: %s", len(findings), noun, strings.Join(parts, ", "))
}
