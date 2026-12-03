package report

import (
	"encoding/json"
	"io"
)

type jsonReport struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Findings []Finding `json:"findings"`
}

func renderJSON(w io.Writer, findings []Finding, opts Options) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(jsonReport{Tool: ToolName, Version: opts.ToolVersion, Findings: findings})
}
