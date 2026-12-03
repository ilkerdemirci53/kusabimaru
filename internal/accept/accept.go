// Package accept manages accepted risks: findings the user has reviewed and
// decided to live with until a given date, recorded in
// /etc/kusabi/accept.yaml. The file is trusted like the notifier config
// (root-owned, 0600 in a 0700 directory, no symlinks), because an accepted
// finding no longer fails a run or triggers a notification.
package accept

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
)

// Limits and defaults.
const (
	DefaultDir = "/etc/kusabi"
	FileName   = "accept.yaml"
	// SoonDays is how many days before expiry an acceptance is reported as
	// expiring soon.
	SoonDays = 30

	dateLayout     = "2006-01-02"
	maxFileBytes   = 256 << 10
	maxEntries     = 1000
	maxRuleLen     = 100
	maxResourceLen = 512
	maxReasonLen   = 300
)

var validRule = regexp.MustCompile(`^[a-z][a-z0-9-]*/[a-z0-9][a-z0-9-]*$`)

// Entry is one accepted risk.
type Entry struct {
	Rule     string
	Resource string
	Reason   string
	// Expires is the last day the acceptance applies, as YYYY-MM-DD.
	Expires string
	expires time.Time
}

// ID is the "<rule> · <resource>" form shown by kusabi.
func (e Entry) ID() string { return e.Rule + IDSeparator + e.Resource }

// IDSeparator separates rule and resource in an ID.
const IDSeparator = " · "

// ParseID splits an ID as printed on the ID line of --details ("ID" label
// optional) into rule and resource. The rule never contains the separator,
// so the first one splits.
func ParseID(id string) (rule, resource string, err error) {
	id = strings.TrimSpace(id)
	if rest, ok := strings.CutPrefix(id, "ID "); ok {
		id = strings.TrimSpace(rest)
	}
	rule, resource, ok := strings.Cut(id, IDSeparator)
	rule, resource = strings.TrimSpace(rule), strings.TrimSpace(resource)
	if !ok || rule == "" || resource == "" {
		return "", "", fmt.Errorf("invalid ID %q (want \"<rule> · <resource>\" as on the ID line of --details)", report.Sanitize(id))
	}
	return rule, resource, nil
}

// Module is the module the entry's rule belongs to ("ports" for
// "ports/host-listener").
func (e Entry) Module() string {
	m, _, _ := strings.Cut(e.Rule, "/")
	return m
}

// Matches reports whether the entry covers f. Matching is exact on rule and
// resource; patterns can be added here later without changing callers.
func (e Entry) Matches(f report.Finding) bool {
	return f.Rule == e.Rule && f.Resource == e.Resource
}

// DaysLeft is the number of days until the entry expires: 0 on its last
// day, negative once it has expired.
func (e Entry) DaysLeft(now time.Time) int {
	return int(e.expires.Sub(day(now)).Hours() / 24)
}

// day is the calendar date of t in its own location, as UTC midnight, so
// dates compare without time-of-day or DST effects.
func day(t time.Time) time.Time {
	y, m, d := t.Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

// Status is the state of an entry in a run.
type Status int

// Entry states.
const (
	Active Status = iota
	ExpiringSoon
	Expired
	// Stale means no finding matches the entry any more.
	Stale
)

func (s Status) String() string {
	switch s {
	case Active:
		return "active"
	case ExpiringSoon:
		return "expiring soon"
	case Expired:
		return "expired"
	default:
		return "stale"
	}
}

// timeStatus is the status by date alone.
func (e Entry) timeStatus(now time.Time) Status {
	switch left := e.DaysLeft(now); {
	case left < 0:
		return Expired
	case left <= SoonDays:
		return ExpiringSoon
	default:
		return Active
	}
}

// Validate checks the fields of a new or loaded entry. Expiry dates more
// than a year ahead are refused so every acceptance gets reviewed again.
func Validate(rule, resource, reason, expires string, now time.Time) (Entry, error) {
	e := Entry{Rule: rule, Resource: resource, Reason: strings.TrimSpace(reason), Expires: expires}
	switch {
	case rule == "":
		return Entry{}, errors.New("rule is required")
	case len(rule) > maxRuleLen || !validRule.MatchString(rule):
		return Entry{}, fmt.Errorf("invalid rule %q (want <module>/<rule>, e.g. ports/docker-ufw-bypass)", report.Sanitize(rule))
	case resource == "":
		return Entry{}, errors.New("resource is required")
	case !cleanText(resource, maxResourceLen):
		return Entry{}, fmt.Errorf("invalid resource (at most %d characters on one line, no control characters)", maxResourceLen)
	case e.Reason == "":
		return Entry{}, errors.New("reason is required")
	case !cleanText(e.Reason, maxReasonLen):
		return Entry{}, fmt.Errorf("invalid reason (at most %d characters on one line, no control characters)", maxReasonLen)
	case expires == "":
		return Entry{}, errors.New("expires is required (YYYY-MM-DD)")
	}
	t, err := time.Parse(dateLayout, expires)
	if err != nil {
		return Entry{}, fmt.Errorf("invalid expires %q (want YYYY-MM-DD)", report.Sanitize(expires))
	}
	if limit := day(now).AddDate(1, 0, 0); t.After(limit) {
		return Entry{}, fmt.Errorf("expires %s is more than one year ahead (latest %s)", expires, limit.Format(dateLayout))
	}
	e.expires = t
	return e, nil
}

func cleanText(s string, limit int) bool {
	return s == strings.TrimSpace(s) && utf8.RuneCountInString(s) <= limit && report.Sanitize(s) == s
}

// Store reads and writes accept.yaml.
type Store struct {
	Dir      string
	OwnerUID int64
}

// DefaultStore returns the root-owned store in /etc/kusabi.
func DefaultStore() *Store { return &Store{Dir: DefaultDir, OwnerUID: 0} }

// Path is the file location.
func (s *Store) Path() string { return filepath.Join(s.Dir, FileName) }

func (s *Store) dir() securefile.Dir { return securefile.Dir{Path: s.Dir, OwnerUID: s.OwnerUID} }

// Load returns the valid entries and one warning per invalid entry, which is
// ignored. A missing file means no entries. An error means the whole file
// could not be used (unsafe permissions, not YAML, ...).
func (s *Store) Load(now time.Time) ([]Entry, []string, error) {
	data, err := s.dir().ReadFile(FileName, maxFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	entries, warnings, err := Parse(data, now)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", s.Path(), err)
	}
	for i, w := range warnings {
		warnings[i] = s.Path() + ": " + w
	}
	return entries, warnings, nil
}

var fields = []string{"rule", "resource", "reason", "expires"}

// Parse decodes accept.yaml: a list of mappings with exactly the keys rule,
// resource, reason and expires. Invalid entries are skipped with a warning.
func Parse(data []byte, now time.Time) ([]Entry, []string, error) {
	_, seq, err := decode(data)
	if err != nil {
		return nil, nil, err
	}
	if seq == nil {
		return nil, nil, nil
	}
	if len(seq.Content) > maxEntries {
		return nil, nil, fmt.Errorf("more than %d entries", maxEntries)
	}
	var entries []Entry
	var warnings []string
	for i, item := range seq.Content {
		v, err := entryFields(item)
		var e Entry
		if err == nil {
			e, err = Validate(v["rule"], v["resource"], v["reason"], v["expires"], now)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("entry %d (line %d) ignored: %v", i+1, item.Line, err))
			continue
		}
		entries = append(entries, e)
	}
	return entries, warnings, nil
}

// decode returns the document and its top-level sequence; seq is nil for an
// empty file.
func decode(data []byte) (*yaml.Node, *yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, nil, nil
	} else if err != nil {
		return nil, nil, fmt.Errorf("not valid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("only one YAML document is allowed")
	}
	if len(doc.Content) == 0 || isNull(doc.Content[0]) {
		return &doc, nil, nil
	}
	seq := doc.Content[0]
	if seq.Kind != yaml.SequenceNode {
		return nil, nil, fmt.Errorf("line %d: want a list of entries (- rule: ...)", seq.Line)
	}
	return &doc, seq, nil
}

func isNull(n *yaml.Node) bool { return n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// entryFields reads one entry; unknown or repeated keys and non-text values
// are errors.
func entryFields(n *yaml.Node) (map[string]string, error) {
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("not a mapping of rule, resource, reason and expires")
	}
	v := map[string]string{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, val := n.Content[i], n.Content[i+1]
		key := k.Value
		known := false
		for _, f := range fields {
			known = known || f == key
		}
		switch {
		case k.Kind != yaml.ScalarNode || !known:
			return nil, fmt.Errorf("unknown field %q (allowed: %s)", report.Sanitize(key), strings.Join(fields, ", "))
		case val.Kind != yaml.ScalarNode:
			return nil, fmt.Errorf("%s must be a single value", key)
		}
		if _, dup := v[key]; dup {
			return nil, fmt.Errorf("%s is set twice", key)
		}
		v[key] = val.Value
	}
	return v, nil
}

// Add appends e to the file atomically, creating it if needed. Comments in
// the file are kept. The file must be valid and must not already accept the
// same rule and resource.
func (s *Store) Add(e Entry, now time.Time) error {
	if e.DaysLeft(now) < 0 {
		return fmt.Errorf("expires %s is in the past", e.Expires)
	}
	data, err := s.readForEdit()
	if err != nil {
		return err
	}
	existing, _, err := Parse(data, now)
	if err != nil {
		return fmt.Errorf("%s: %w (fix the file first)", s.Path(), err)
	}
	for _, x := range existing {
		if x.Rule == e.Rule && x.Resource == e.Resource {
			return fmt.Errorf("%s is already accepted until %s; remove it first to change it", e.ID(), x.Expires)
		}
	}
	doc, seq, err := decode(data)
	if err != nil {
		return err
	}
	if doc == nil {
		doc = &yaml.Node{Kind: yaml.DocumentNode, HeadComment: "Accepted risks for kusabi. Manage with 'kusabi accept add' and 'kusabi accept remove'."}
	}
	if seq == nil {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		doc.Content = []*yaml.Node{seq}
	}
	seq.Content = append(seq.Content, entryNode(e))
	return s.write(doc)
}

// Has reports whether the file has an entry, valid or not, with this rule
// and resource.
func (s *Store) Has(rule, resource string) (bool, error) {
	_, seq, err := s.load()
	if err != nil || seq == nil {
		return false, err
	}
	for _, item := range seq.Content {
		if sameEntry(item, rule, resource) {
			return true, nil
		}
	}
	return false, nil
}

func sameEntry(item *yaml.Node, rule, resource string) bool {
	v, err := entryFields(item)
	return err == nil && v["rule"] == rule && v["resource"] == resource
}

func (s *Store) load() (*yaml.Node, *yaml.Node, error) {
	data, err := s.readForEdit()
	if err != nil {
		return nil, nil, err
	}
	doc, seq, err := decode(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w (fix the file first)", s.Path(), err)
	}
	return doc, seq, nil
}

// Remove deletes every entry, valid or not, with this rule and resource. It
// reports whether one was found.
func (s *Store) Remove(rule, resource string) (bool, error) {
	doc, seq, err := s.load()
	if err != nil || seq == nil {
		return false, err
	}
	kept := seq.Content[:0]
	removed := false
	for _, item := range seq.Content {
		if sameEntry(item, rule, resource) {
			removed = true
			continue
		}
		kept = append(kept, item)
	}
	if !removed {
		return false, nil
	}
	seq.Content = kept
	return true, s.write(doc)
}

func (s *Store) readForEdit() ([]byte, error) {
	data, err := s.dir().ReadFile(FileName, maxFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (s *Store) write(doc *yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return s.dir().WriteFile(FileName, buf.Bytes())
}

func entryNode(e Entry) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, kv := range [][2]string{{"rule", e.Rule}, {"resource", e.Resource}, {"reason", e.Reason}, {"expires", e.Expires}} {
		style := yaml.Style(0)
		if kv[0] == "reason" || kv[0] == "resource" {
			style = yaml.DoubleQuotedStyle
		}
		n.Content = append(n.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: kv[0]},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: kv[1], Style: style})
	}
	return n
}

// Evaluate returns the status of every entry against the findings of a run.
// checked reports whether a module ran completely; entries of other modules
// are never called stale, since their findings were not looked for.
func Evaluate(entries []Entry, findings []report.Finding, checked func(module string) bool, now time.Time) []Status {
	out := make([]Status, len(entries))
	for i, e := range entries {
		matched := false
		for _, f := range findings {
			if e.Matches(f) {
				matched = true
				break
			}
		}
		out[i] = e.timeStatus(now)
		if !matched && checked(e.Module()) {
			out[i] = Stale
		}
	}
	return out
}

// Apply marks the findings covered by an unexpired entry as accepted and
// flags findings whose acceptance has expired. It returns notes for expired,
// soon expiring and stale entries.
func Apply(sections []report.Section, entries []Entry, checked func(module string) bool, now time.Time) []string {
	var all []report.Finding
	for _, s := range sections {
		all = append(all, s.Findings...)
	}
	statuses := Evaluate(entries, all, checked, now)

	var notes []string
	for i, e := range entries {
		switch statuses[i] {
		case Stale:
			notes = append(notes, fmt.Sprintf("Stale acceptance: %s matches no finding; remove it with: kusabi accept remove --id %q",
				e.ID(), e.ID()))
			continue
		case ExpiringSoon:
			notes = append(notes, fmt.Sprintf("The acceptance of %s expires on %s (in %s).", e.ID(), e.Expires, days(e.DaysLeft(now))))
		case Expired:
			notes = append(notes, fmt.Sprintf("The acceptance of %s expired on %s; the finding is reported again.", e.ID(), e.Expires))
		}
		for si := range sections {
			fs := sections[si].Findings
			for fi := range fs {
				f := &fs[fi]
				if f.Accepted != nil || !e.Matches(*f) || strings.Contains(f.Title, "(acceptance expired") {
					continue
				}
				if statuses[i] == Expired {
					f.Title += " (acceptance expired " + e.Expires + ")"
					f.Why = strings.TrimSpace(f.Why + " The acceptance of this finding (" + e.Reason + ") expired on " + e.Expires + ".")
					continue
				}
				f.Accepted = &report.Acceptance{Reason: e.Reason, Expires: e.Expires}
			}
		}
	}
	return notes
}

func days(n int) string {
	switch n {
	case 0:
		return "less than a day"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}
