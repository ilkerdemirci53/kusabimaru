package report

import (
	"strings"
	"unicode"
)

// MaxFieldRunes caps every rendered text field so hostile input cannot flood
// the output.
const MaxFieldRunes = 1024

// Sanitize makes untrusted text safe to print to a terminal: it drops control
// and invisible formatting characters (ANSI escapes, bidi overrides, ...),
// turns line breaks and tabs into spaces and truncates to MaxFieldRunes.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(min(len(s), MaxFieldRunes))
	n := 0
	for _, r := range s {
		if n == MaxFieldRunes {
			b.WriteRune('…')
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			r = ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func sanitizeFinding(f Finding) Finding {
	f.Module = Sanitize(f.Module)
	f.Rule = Sanitize(f.Rule)
	f.Title = Sanitize(f.Title)
	f.Risk = Sanitize(f.Risk)
	f.Why = Sanitize(f.Why)
	f.Resource = Sanitize(f.Resource)
	f.Remediation = Sanitize(f.Remediation)
	if f.Accepted != nil {
		a := *f.Accepted
		a.Reason, a.Expires = Sanitize(a.Reason), Sanitize(a.Expires)
		f.Accepted = &a
	}
	if f.Verify != nil {
		// The host may come from Kubernetes (load balancer IPs): untrusted.
		v := *f.Verify
		v.Host, v.Proto = Sanitize(v.Host), Sanitize(v.Proto)
		f.Verify = &v
	}
	s := &f.Summary
	for _, p := range []*string{&s.Key, &s.Name, &s.Source, &s.Location, &s.FixTopic, &s.Fix} {
		*p = Sanitize(*p)
	}
	return f
}

func sanitizeAll(findings []Finding) []Finding {
	out := make([]Finding, len(findings))
	for i, f := range findings {
		out[i] = sanitizeFinding(f)
	}
	return out
}

func sanitizeStrings(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = Sanitize(s)
	}
	return out
}

func sanitizeReport(r Report) Report {
	r.Command, r.Host = Sanitize(r.Command), Sanitize(r.Host)
	r.Notes = sanitizeStrings(r.Notes)
	sections := make([]Section, len(r.Sections))
	for i, s := range r.Sections {
		s.Module, s.OK = Sanitize(s.Module), Sanitize(s.OK)
		s.Notes = sanitizeStrings(s.Notes)
		s.VerifyNotes = sanitizeStrings(s.VerifyNotes)
		s.Findings = sanitizeAll(s.Findings)
		sections[i] = s
	}
	r.Sections = sections
	return r
}
