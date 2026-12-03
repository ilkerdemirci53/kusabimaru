package report

import (
	"fmt"
	"io"
	"strings"
)

// Format selects an output renderer.
type Format string

// Supported output formats.
const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

// Formats lists every supported format.
var Formats = []Format{FormatTable, FormatJSON, FormatSARIF}

// ParseFormat validates an output format name.
func ParseFormat(name string) (Format, error) {
	for _, f := range Formats {
		if Format(strings.ToLower(name)) == f {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown output format %q (want table, json or sarif)", name)
}

// Report is the result of one command: one section per module.
type Report struct {
	// Command and Host form the title line, e.g. "kusabi ports · vps1".
	Command string
	Host    string
	// ShowSections prints a header per section (used by kusabi scan).
	ShowSections bool
	Sections     []Section
	// Notes apply to the whole run, e.g. missing privileges. Shown once.
	Notes []string
}

// Section holds one module's results.
type Section struct {
	Module   string
	Findings []Finding
	// Notes apply to many findings of the module, e.g. "no host firewall".
	Notes []string
	// VerifyNotes follow the "Verify from outside" commands (terminal only).
	VerifyNotes []string
	// OK is shown when there are no findings, e.g. "No exposed ports found".
	OK string
}

// Findings returns the findings of every section, sorted.
func (r Report) Findings() []Finding {
	out := []Finding{}
	for _, s := range r.Sections {
		out = append(out, s.Findings...)
	}
	Sort(out)
	return out
}

// Options configures rendering.
type Options struct {
	// Color enables ANSI colors in table output.
	Color bool
	// ToolVersion is embedded in machine-readable output.
	ToolVersion string
	// Width is the terminal width; 0 means DefaultWidth.
	Width int
	// ShowAll includes info findings in table output.
	ShowAll bool
	// Details adds the full explanation of every finding to table output.
	Details bool
	// HideVerify leaves out the reachability hints (Verify lines and the
	// nmap summary), e.g. for output that goes to a log instead of a person.
	HideVerify bool
}

// Render writes the report to w in the given format. Every text field is
// sanitized first, whatever the format. JSON and SARIF contain the findings
// only.
func Render(w io.Writer, format Format, r Report, opts Options) error {
	for _, s := range r.Sections {
		for _, f := range s.Findings {
			if _, err := f.Severity.MarshalText(); err != nil {
				return fmt.Errorf("finding %q: %w", Sanitize(f.Title), err)
			}
		}
	}
	clean := sanitizeReport(r)
	switch format {
	case FormatTable:
		return renderTerminal(w, clean, opts)
	case FormatJSON:
		return renderJSON(w, clean.Findings(), opts)
	case FormatSARIF:
		return renderSARIF(w, clean.Findings(), opts)
	default:
		return fmt.Errorf("unknown output format %q", format)
	}
}
