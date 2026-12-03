package motd

import (
	"bytes"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/modules/kernel"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/*.golden")

var now = time.Date(2026, 12, 3, 4, 17, 0, 0, time.UTC)

func checkGolden(t *testing.T, file string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", file)
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := fs.ReadFile(os.DirFS("testdata"), file)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/motd -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs:\n--- got\n%s\n--- want\n%s", path, got, want)
	}
}

func testStore(t *testing.T) *Store {
	t.Helper()
	base := t.TempDir()
	s := &Store{ScriptDir: filepath.Join(base, "update-motd.d"), StateDir: filepath.Join(base, "state"), OwnerUID: int64(os.Getuid())}
	// #nosec G301 -- mirrors the real /etc/update-motd.d (0755).
	if err := os.Mkdir(s.ScriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return s
}

func f(sev report.Severity) report.Finding {
	return report.Finding{Module: "ports", Rule: "ports/x", Severity: sev, Title: "x"}
}

func reboot(sev report.Severity, source, location string) report.Finding {
	return report.Finding{Module: "kernel", Rule: kernel.RuleRebootRequired, Severity: sev, Title: "reboot",
		Summary: report.Summary{Source: source, Location: location}}
}

func TestScriptGolden(t *testing.T) {
	s := DefaultStore()
	script, err := s.Script()
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "60-kusabi.golden", []byte(script))
}

func TestScriptRefusesUnsafePaths(t *testing.T) {
	for _, dir := range []string{"/var/lib/$(reboot)", "/var/lib/a b", "relative", "/var/lib/../../etc", "/var/lib/`x`"} {
		s := &Store{ScriptDir: "/etc/update-motd.d", StateDir: dir}
		if _, err := s.Script(); err == nil {
			t.Errorf("%q accepted", dir)
		}
	}
}

func TestSummary(t *testing.T) {
	accepted := f(report.SeverityCritical)
	accepted.Accepted = &report.Acceptance{Reason: "ok", Expires: "2027-01-01"}
	tests := []struct {
		file     string
		findings []report.Finding
	}{
		{"summary.golden", []report.Finding{
			f(report.SeverityCritical), f(report.SeverityHigh), f(report.SeverityCritical), f(report.SeverityHigh),
			f(report.SeverityHigh), f(report.SeverityHigh), f(report.SeverityInfo), accepted,
			reboot(report.SeverityHigh, "kernel 6.8.0-31 → 6.8.0-45", "waiting 19 days"),
		}},
		{"summary_packages.golden", []report.Finding{
			f(report.SeverityLow), reboot(report.SeverityMedium, "pending updates", "waiting 2 days"),
		}},
		{"summary_hostile.golden", []report.Finding{
			reboot(report.SeverityMedium, "kernel 1 → \x1b]0;pwned\x07\x1b[2J6.8", "waiting\r\n3 days"),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			got := Summary(tt.findings, report.SeverityLow)
			if bytes.Count([]byte(got), []byte("\n")) > 2 {
				t.Fatalf("more than two lines: %q", got)
			}
			checkGolden(t, tt.file, []byte(got))
		})
	}
}

func TestSummaryIsEmptyWithoutOpenFindings(t *testing.T) {
	accepted := reboot(report.SeverityHigh, "kernel 1 → 2", "waiting 9 days")
	accepted.Accepted = &report.Acceptance{Reason: "ok", Expires: "2027-01-01"}
	for _, fs := range [][]report.Finding{nil, {f(report.SeverityInfo)}, {accepted}} {
		if got := Summary(fs, report.SeverityLow); got != "" {
			t.Errorf("Summary(%v) = %q, want empty", fs, got)
		}
	}
}

func TestSummaryThreshold(t *testing.T) {
	findings := []report.Finding{f(report.SeverityLow), f(report.SeverityMedium), f(report.SeverityHigh),
		reboot(report.SeverityLow, "kernel 1 → 2", "waiting 1 day")}
	tests := []struct {
		min  report.Severity
		want string
	}{
		{DefaultMinSeverity, "⚔ kusabi: 1 high, 1 medium\n"},
		{report.SeverityLow, "⚔ kusabi: 1 high, 1 medium, 2 low · reboot required (kernel 2, waiting 1 day)\n"},
		{report.SeverityHigh, "⚔ kusabi: 1 high\n"},
		{report.SeverityCritical, ""},
	}
	for _, tt := range tests {
		got := Summary(findings, tt.min)
		first, _, _ := strings.Cut(got, "\n")
		if tt.want == "" && got != "" || tt.want != "" && first+"\n" != tt.want {
			t.Errorf("min %s: got %q, want first line %q", tt.min, got, tt.want)
		}
	}
	// Only findings below the threshold: nothing is printed at all.
	if got := Summary([]report.Finding{f(report.SeverityLow)}, DefaultMinSeverity); got != "" {
		t.Errorf("below the threshold: %q", got)
	}
}

func TestStale(t *testing.T) {
	checkGolden(t, "stale.golden", []byte(Stale(now.In(time.FixedZone("x", 3*3600)))))
}

func TestWrite(t *testing.T) {
	s := testStore(t)
	if err := s.Write([]report.Finding{f(report.SeverityHigh)}, DefaultMinSeverity, now); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		SummaryName: "⚔ kusabi: 1 high\n  Run: sudo kusabi scan\n",
		StaleName:   Stale(now),
	} {
		path := filepath.Join(s.StateDir, name)
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil || string(data) != want {
			t.Fatalf("%s = %q, %v", name, data, err)
		}
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %04o, want 0644", name, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(s.StateDir); fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %04o, want 0700", fi.Mode().Perm())
	}
	// No findings: the file is emptied so nothing is shown at login.
	if err := s.Write(nil, DefaultMinSeverity, now); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(s.SummaryPath()); len(data) != 0 {
		t.Fatalf("summary not emptied: %q", data)
	}
}

func TestInstallAndRemove(t *testing.T) {
	s := testStore(t)
	if s.Installed() {
		t.Fatal("installed before Install")
	}
	if err := s.Install(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.ScriptPath())
	if err != nil || fi.Mode().Perm() != 0o755 || !s.Installed() {
		t.Fatalf("script: %v %v", fi, err)
	}
	if fi, _ := os.Stat(s.ScriptDir); fi.Mode().Perm() != 0o755 {
		t.Errorf("script directory mode changed to %04o", fi.Mode().Perm())
	}
	if err := s.Write([]report.Finding{f(report.SeverityHigh)}, DefaultMinSeverity, now); err != nil {
		t.Fatal(err)
	}

	existed, err := s.Remove()
	if err != nil || !existed {
		t.Fatalf("remove: %v %v", existed, err)
	}
	for _, p := range []string{s.ScriptPath(), s.SummaryPath(), filepath.Join(s.StateDir, StaleName)} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s still exists", p)
		}
	}
	if existed, err := s.Remove(); err != nil || existed {
		t.Fatalf("second remove: %v %v", existed, err)
	}
}

func TestInstallRefusals(t *testing.T) {
	s := testStore(t)
	// #nosec G302 -- deliberately insecure to test the refusal.
	if err := os.Chmod(s.ScriptDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(); !errors.Is(err, securefile.ErrInsecure) {
		t.Errorf("world-writable directory: %v", err)
	}

	s = testStore(t)
	s.OwnerUID = int64(os.Getuid()) + 1
	if err := s.Install(); !errors.Is(err, securefile.ErrInsecure) {
		t.Errorf("foreign owner: %v", err)
	}

	s = testStore(t)
	s.ScriptDir = filepath.Join(s.ScriptDir, "missing")
	if err := s.Install(); err == nil {
		t.Error("missing update-motd.d accepted")
	}

	s = testStore(t)
	if err := os.Symlink("/etc/passwd", s.ScriptPath()); err != nil {
		t.Fatal(err)
	}
	if s.Installed() {
		t.Error("a symlink counts as installed")
	}
}
