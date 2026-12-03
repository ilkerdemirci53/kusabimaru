package accept

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
)

var now = time.Date(2026, 12, 3, 15, 4, 5, 0, time.UTC)

func testStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Dir: filepath.Join(t.TempDir(), "kusabi"), OwnerUID: int64(os.Getuid())}
}

func writeFile(t *testing.T, s *Store, content string) {
	t.Helper()
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Path(), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const validEntry = `- rule: ports/docker-ufw-bypass
  resource: container perapilot_test-postgres-1
  reason: "Only reachable via VPN IP (Hetzner Cloud Firewall)"
  expires: 2027-06-01
`

func TestParse(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantEntries int
		wantWarn    string
		wantErr     string
	}{
		{name: "valid", yaml: validEntry, wantEntries: 1},
		{name: "quoted date", yaml: strings.Replace(validEntry, "2027-06-01", `"2027-06-01"`, 1), wantEntries: 1},
		{name: "empty file", yaml: ""},
		{name: "only comments", yaml: "# nothing accepted yet\n"},
		{name: "missing reason", yaml: "- rule: ports/x\n  resource: r\n  expires: 2027-01-01\n", wantWarn: "reason is required"},
		{name: "blank reason", yaml: "- rule: ports/x\n  resource: r\n  reason: \"  \"\n  expires: 2027-01-01\n", wantWarn: "reason is required"},
		{name: "missing expires", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n", wantWarn: "expires is required"},
		{name: "bad date", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n  expires: 2027-13-01\n", wantWarn: "invalid expires"},
		{name: "more than a year ahead", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n  expires: 2027-12-04\n", wantWarn: "more than one year ahead"},
		{name: "exactly a year ahead", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n  expires: 2027-12-03\n", wantEntries: 1},
		{name: "already expired is kept", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n  expires: 2026-01-01\n", wantEntries: 1},
		{name: "invalid rule", yaml: "- rule: '*'\n  resource: r\n  reason: ok\n  expires: 2027-01-01\n", wantWarn: "invalid rule"},
		{name: "control character", yaml: "- rule: ports/x\n  resource: \"r\\e[2J\"\n  reason: ok\n  expires: 2027-01-01\n", wantWarn: "invalid resource"},
		{name: "unknown field", yaml: "- rule: ports/x\n  resource: r\n  reason: ok\n  expire: 2027-01-01\n", wantWarn: `unknown field "expire"`},
		{name: "nested value", yaml: "- rule: ports/x\n  resource: [a, b]\n  reason: ok\n  expires: 2027-01-01\n", wantWarn: "single value"},
		{name: "one bad entry keeps the others", yaml: validEntry + "- rule: ports/y\n", wantEntries: 1, wantWarn: "entry 2 (line 5) ignored"},
		{name: "not a list", yaml: "rule: ports/x\n", wantErr: "want a list"},
		{name: "not yaml", yaml: "- [\n", wantErr: "not valid YAML"},
		{name: "two documents", yaml: validEntry + "---\n" + validEntry, wantErr: "one YAML document"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries, warnings, err := Parse([]byte(tt.yaml), now)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != tt.wantEntries {
				t.Errorf("entries = %d, want %d (warnings %v)", len(entries), tt.wantEntries, warnings)
			}
			joined := strings.Join(warnings, "\n")
			if tt.wantWarn == "" && len(warnings) > 0 || !strings.Contains(joined, tt.wantWarn) {
				t.Errorf("warnings = %q, want %q", joined, tt.wantWarn)
			}
		})
	}
}

func entry(t *testing.T, rule, resource, expires string) Entry {
	t.Helper()
	e, err := Validate(rule, resource, "reviewed", expires, now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestApply(t *testing.T) {
	findings := func() []report.Section {
		return []report.Section{
			{Module: "ports", Findings: []report.Finding{
				{Module: "ports", Rule: "ports/k8s-nodeport", Severity: report.SeverityHigh, Title: "Redis", Resource: "k8s service a/redis"},
				{Module: "ports", Rule: "ports/k8s-nodeport", Severity: report.SeverityHigh, Title: "Postgres", Resource: "k8s service a/postgres"},
				{Module: "ports", Rule: "ports/host-listener", Severity: report.SeverityLow, Title: "SSH", Resource: "host 0.0.0.0:22 (sshd)"},
			}},
			{Module: "eol"},
		}
	}
	tests := []struct {
		name      string
		entries   []Entry
		checked   map[string]bool
		wantNotes []string
		wantTitle map[string]string // resource -> title
		accepted  []string
	}{
		{name: "active", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/redis", "2027-06-01")},
			checked: map[string]bool{"ports": true}, accepted: []string{"k8s service a/redis"}},
		{name: "expiring soon", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/redis", "2026-12-20")},
			checked: map[string]bool{"ports": true}, accepted: []string{"k8s service a/redis"},
			wantNotes: []string{"expires on 2026-12-20 (in 17 days)"}},
		{name: "last day is still accepted", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/redis", "2026-12-03")},
			checked: map[string]bool{"ports": true}, accepted: []string{"k8s service a/redis"}, wantNotes: []string{"in less than a day"}},
		{name: "expired", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/postgres", "2026-12-02")},
			checked:   map[string]bool{"ports": true},
			wantNotes: []string{"expired on 2026-12-02; the finding is reported again"},
			wantTitle: map[string]string{"k8s service a/postgres": "Postgres (acceptance expired 2026-12-02)"}},
		{name: "stale", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/gone", "2027-06-01")},
			checked: map[string]bool{"ports": true}, wantNotes: []string{"Stale acceptance: ports/k8s-nodeport · k8s service a/gone", "kusabi accept remove"}},
		{name: "not stale when the module did not run", entries: []Entry{entry(t, "cron/x", "job", "2027-06-01")},
			checked: map[string]bool{"ports": true}},
		{name: "not stale when the module failed", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/gone", "2027-06-01")},
			checked: map[string]bool{}},
		{name: "exact match only", entries: []Entry{entry(t, "ports/k8s-nodeport", "k8s service a/redi", "2027-06-01")},
			checked: map[string]bool{"ports": true}, wantNotes: []string{"Stale acceptance"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sections := findings()
			notes := Apply(sections, tt.entries, func(m string) bool { return tt.checked[m] }, now)
			joined := strings.Join(notes, "\n")
			for _, w := range tt.wantNotes {
				if !strings.Contains(joined, w) {
					t.Errorf("notes %q lack %q", joined, w)
				}
			}
			if len(tt.wantNotes) == 0 && len(notes) > 0 {
				t.Errorf("unexpected notes %q", joined)
			}
			for _, f := range sections[0].Findings {
				want := slicesContains(tt.accepted, f.Resource)
				if (f.Accepted != nil) != want {
					t.Errorf("%s accepted = %v, want %v", f.Resource, f.Accepted != nil, want)
				}
				if want && (f.Accepted.Reason != "reviewed" || f.Accepted.Expires == "") {
					t.Errorf("acceptance = %+v", f.Accepted)
				}
				if title, ok := tt.wantTitle[f.Resource]; ok && f.Title != title {
					t.Errorf("title = %q, want %q", f.Title, title)
				}
			}
		})
	}
}

func slicesContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestStatusString(t *testing.T) {
	statuses := Evaluate([]Entry{
		entry(t, "ports/a", "r", "2027-06-01"),
		entry(t, "ports/a", "r", "2026-12-31"),
		entry(t, "ports/a", "r", "2026-11-01"),
		entry(t, "ports/b", "r", "2027-06-01"),
	}, []report.Finding{{Rule: "ports/a", Resource: "r"}}, func(string) bool { return true }, now)
	var got []string
	for _, s := range statuses {
		got = append(got, s.String())
	}
	if want := "active,expiring soon,expired,stale"; strings.Join(got, ",") != want {
		t.Fatalf("statuses = %v, want %s", got, want)
	}
}

func TestStoreAddRemove(t *testing.T) {
	s := testStore(t)
	if entries, _, err := s.Load(now); err != nil || entries != nil {
		t.Fatalf("missing file: %v %v", entries, err)
	}
	e := entry(t, "ports/docker-ufw-bypass", "container db 0.0.0.0:5432->5432/tcp", "2027-06-01")
	if err := s.Add(e, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(e, now); err == nil || !strings.Contains(err.Error(), "already accepted") {
		t.Fatalf("duplicate add: %v", err)
	}
	if err := s.Add(entry(t, "ports/host-listener", "host 0.0.0.0:22 (sshd)", "2026-12-01"), now); err == nil || !strings.Contains(err.Error(), "in the past") {
		t.Fatalf("past date: %v", err)
	}
	if err := s.Add(entry(t, "ports/host-listener", "host 0.0.0.0:22 (sshd)", "2027-01-01"), now); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	entries, warnings, err := s.Load(now)
	if err != nil || len(warnings) > 0 || len(entries) != 2 {
		t.Fatalf("load: %v %v %v", entries, warnings, err)
	}
	if entries[0].Resource != e.Resource || entries[0].Expires != "2027-06-01" {
		t.Fatalf("round trip: %+v", entries[0])
	}

	if has, err := s.Has("ports/docker-ufw-bypass", e.Resource); err != nil || !has {
		t.Fatalf("has: %v %v", has, err)
	}
	if has, err := s.Has("ports/docker-ufw-bypass", "other"); err != nil || has {
		t.Fatalf("has other: %v %v", has, err)
	}
	removed, err := s.Remove("ports/docker-ufw-bypass", e.Resource)
	if err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	removed, err = s.Remove("ports/docker-ufw-bypass", e.Resource)
	if err != nil || removed {
		t.Fatalf("second remove: %v %v", removed, err)
	}
	entries, _, _ = s.Load(now)
	if len(entries) != 1 || entries[0].Rule != "ports/host-listener" {
		t.Fatalf("after remove: %+v", entries)
	}
}

func TestParseID(t *testing.T) {
	tests := []struct {
		id, rule, resource string
		ok                 bool
	}{
		{"ports/host-listener · host 0.0.0.0:22 (sshd)", "ports/host-listener", "host 0.0.0.0:22 (sshd)", true},
		{"  ID     ports/x · a · b  ", "ports/x", "a · b", true},
		{"ports/x·a", "", "", false},
		{"ports/x · ", "", "", false},
		{" · resource", "", "", false},
		{"", "", "", false},
	}
	for _, tt := range tests {
		rule, resource, err := ParseID(tt.id)
		if (err == nil) != tt.ok || rule != tt.rule || resource != tt.resource {
			t.Errorf("ParseID(%q) = %q, %q, %v", tt.id, rule, resource, err)
		}
	}
}

func TestAddKeepsComments(t *testing.T) {
	s := testStore(t)
	writeFile(t, s, "# reviewed by ops, see ticket 42\n"+validEntry)
	if err := s.Add(entry(t, "ports/host-listener", "host 0.0.0.0:22 (sshd)", "2027-01-01"), now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "ticket 42") || strings.Count(string(data), "- rule:") != 2 {
		t.Fatalf("file:\n%s", data)
	}
}

func TestEditRefusesBrokenFile(t *testing.T) {
	s := testStore(t)
	writeFile(t, s, "rule: ports/x\n")
	if err := s.Add(entry(t, "ports/a", "r", "2027-01-01"), now); err == nil {
		t.Fatal("add to a broken file must fail")
	}
	if _, err := s.Remove("ports/a", "r"); err == nil {
		t.Fatal("remove from a broken file must fail")
	}
}

func TestPermissions(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, s *Store)
		want  error
	}{
		{name: "group readable file", setup: func(t *testing.T, s *Store) {
			writeFile(t, s, validEntry)
			chmod(t, s.Path(), 0o640)
		}, want: securefile.ErrInsecure},
		{name: "world readable directory", setup: func(t *testing.T, s *Store) {
			writeFile(t, s, validEntry)
			chmod(t, s.Dir, 0o755)
		}, want: securefile.ErrInsecure},
		{name: "wrong owner", setup: func(t *testing.T, s *Store) {
			writeFile(t, s, validEntry)
			s.OwnerUID++
		}, want: securefile.ErrInsecure},
		{name: "symlink", setup: func(t *testing.T, s *Store) {
			writeFile(t, s, "")
			target := filepath.Join(t.TempDir(), "elsewhere.yaml")
			if err := os.WriteFile(target, []byte(validEntry), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(s.Path()); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, s.Path()); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "too large", setup: func(t *testing.T, s *Store) {
			writeFile(t, s, "# "+strings.Repeat("x", maxFileBytes)+"\n")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := testStore(t)
			tt.setup(t, s)
			_, _, err := s.Load(now)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if err := s.Add(entry(t, "ports/a", "r", "2027-01-01"), now); err == nil {
				t.Fatal("add must refuse an untrusted file")
			}
		})
	}
}

func chmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
