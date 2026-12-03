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

// Options configures rendering.
type Options struct {
	// Color enables ANSI colors in table output.
	Color bool
	// ToolVersion is embedded in machine-readable output.
	ToolVersion string
}

// Render writes findings to w in the given format. Every text field is
// sanitized first, whatever the format.
func Render(w io.Writer, format Format, findings []Finding, opts Options) error {
	for _, f := range findings {
		if _, err := f.Severity.MarshalText(); err != nil {
			return fmt.Errorf("finding %q: %w", Sanitize(f.Title), err)
		}
	}
	clean := sanitizeAll(findings)
	switch format {
	case FormatTable:
		return renderTable(w, clean, opts)
	case FormatJSON:
		return renderJSON(w, clean, opts)
	case FormatSARIF:
		return renderSARIF(w, clean, opts)
	default:
		return fmt.Errorf("unknown output format %q", format)
	}
}
