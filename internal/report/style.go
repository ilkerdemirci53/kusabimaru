package report

// The single terminal palette. Every renderer and CLI message styles text
// through Style so colors stay consistent and NO_COLOR is honoured in one
// place.
const (
	ansiReset     = "\x1b[0m"
	ansiBold      = "\x1b[1m"
	ansiDim       = "\x1b[2m"
	ansiCyan      = "\x1b[36m"
	ansiYellow    = "\x1b[33m"
	ansiBoldYell  = "\x1b[1;33m"
	ansiGreen     = "\x1b[1;32m"
	ansiBoldRed   = "\x1b[1;31m"
	ansiBlue      = "\x1b[34m"
	ansiGray      = "\x1b[90m"
	ansiRedBadge  = "\x1b[1;97;41m"
	warnPrefix    = "! "
	successPrefix = "✓ "
)

var severityStyles = [...]string{
	SeverityInfo:     ansiGray,
	SeverityLow:      ansiBlue,
	SeverityMedium:   ansiYellow,
	SeverityHigh:     ansiBoldRed,
	SeverityCritical: ansiRedBadge,
}

// Style applies the shared palette. The zero value prints plain text, so
// layout never depends on whether colors are enabled.
type Style struct{ color bool }

// NewStyle returns a Style; color should already account for NO_COLOR,
// TERM=dumb and whether the target is a terminal.
func NewStyle(color bool) Style { return Style{color: color} }

func (s Style) paint(code, text string) string {
	if !s.color || code == "" || text == "" {
		return text
	}
	return code + text + ansiReset
}

// Bold is used for titles and names.
func (s Style) Bold(text string) string { return s.paint(ansiBold, text) }

// Dim is used for secondary information.
func (s Style) Dim(text string) string { return s.paint(ansiDim, text) }

// Accent highlights identifiers such as ports.
func (s Style) Accent(text string) string { return s.paint(ansiCyan, text) }

// Highlight draws attention without signalling a problem (e.g. a new release).
func (s Style) Highlight(text string) string { return s.paint(ansiBoldYell, text) }

// Good marks success and up-to-date states.
func (s Style) Good(text string) string { return s.paint(ansiGreen, text) }

// Bad marks errors.
func (s Style) Bad(text string) string { return s.paint(ansiBoldRed, text) }

// Severity colors text in the severity's color (a badge for critical).
func (s Style) Severity(sev Severity, text string) string {
	if sev < SeverityInfo || sev > SeverityCritical {
		return text
	}
	return s.paint(severityStyles[sev], text)
}

// Warning formats a one-line warning: "! text" in yellow.
func (s Style) Warning(text string) string { return s.paint(ansiYellow, warnPrefix+text) }

// Success formats a one-line success message: "✓ text" in green.
func (s Style) Success(text string) string { return s.paint(ansiGreen, successPrefix+text) }

func (Style) plain(text string) string { return text }
