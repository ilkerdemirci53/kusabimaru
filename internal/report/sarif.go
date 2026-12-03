package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
)

// ToolName is the tool name embedded in machine-readable output.
const ToolName = "kusabi"

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	toolURI      = "https://github.com/ilkerdemirci53/kusabimaru"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription sarifText       `json:"shortDescription"`
	Help             *sarifText      `json:"help,omitempty"`
	Properties       sarifProperties `json:"properties"`
}

type sarifProperties struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations,omitempty"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
}

// sarifSuppression marks an accepted finding; "external" means the decision
// is recorded outside the scanned code (in accept.yaml).
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// securityScores follow GitHub code scanning's security-severity bands.
var securityScores = map[Severity]float64{
	SeverityInfo:     0.0,
	SeverityLow:      3.0,
	SeverityMedium:   5.5,
	SeverityHigh:     8.0,
	SeverityCritical: 9.5,
}

func sarifLevel(s Severity) string {
	switch {
	case s >= SeverityHigh:
		return "error"
	case s == SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func renderSARIF(w io.Writer, findings []Finding, opts Options) error {
	var rules []sarifRule
	ruleIndex := map[string]int{}
	ruleSeverity := map[string]Severity{}
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		id := f.Rule
		if id == "" {
			id = f.Module
		}
		idx, ok := ruleIndex[id]
		if !ok {
			idx = len(rules)
			ruleIndex[id] = idx
			rule := sarifRule{
				ID:               id,
				ShortDescription: sarifText{Text: f.Title},
				Properties:       sarifProperties{Tags: []string{"security", f.Module}},
			}
			if f.Remediation != "" {
				rule.Help = &sarifText{Text: f.Remediation}
			}
			rules = append(rules, rule)
		}
		if f.Severity >= ruleSeverity[id] {
			ruleSeverity[id] = f.Severity
			rules[idx].Properties.SecuritySeverity = strconv.FormatFloat(securityScores[f.Severity], 'f', 1, 64)
		}

		msg := f.Title
		for _, s := range []string{f.Risk, f.Why} {
			if s != "" {
				msg += ". " + s
			}
		}
		res := sarifResult{
			RuleID:              id,
			RuleIndex:           idx,
			Level:               sarifLevel(f.Severity),
			Message:             sarifText{Text: msg},
			PartialFingerprints: map[string]string{"kusabi/v1": fingerprint(id, f.Resource, f.Title)},
		}
		if a := f.Accepted; a != nil {
			res.Suppressions = []sarifSuppression{{
				Kind:          "external",
				Status:        "accepted",
				Justification: a.Reason + " (accepted until " + a.Expires + ")",
			}}
		}
		if f.Resource != "" {
			res.Locations = []sarifLocation{{LogicalLocations: []sarifLogicalLocation{{
				FullyQualifiedName: f.Resource,
				Kind:               "resource",
			}}}}
		}
		results = append(results, res)
	}
	if rules == nil {
		rules = []sarifRule{}
	}

	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           ToolName,
				Version:        opts.ToolVersion,
				InformationURI: toolURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

func fingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
