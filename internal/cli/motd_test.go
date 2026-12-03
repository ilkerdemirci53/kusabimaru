package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func motdConfig(t *testing.T, findings ...report.Finding) (Config, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	reg, err := module.NewRegistry(namedModule{name: "a", findings: findings})
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cfg := testConfig(t, reg, &stdout, &stderr)
	// #nosec G301 -- mirrors the real /etc/update-motd.d (0755).
	if err := os.Mkdir(cfg.MOTD.ScriptDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return cfg, &stdout, &stderr
}

func TestMOTDInstallRemove(t *testing.T) {
	cfg, stdout, stderr := motdConfig(t)
	if code := execute(t, cfg, "motd", "install"); code != ExitOK {
		t.Fatalf("install: %d %s", code, stderr)
	}
	if !strings.Contains(stderr.String(), "Writing "+cfg.MOTD.ScriptPath()+" (mode 0755)") || !strings.Contains(stdout.String(), "Installed.") {
		t.Fatalf("install must say what it does:\n%s%s", stderr, stdout)
	}
	if !cfg.MOTD.Installed() {
		t.Fatal("script not installed")
	}

	stdout.Reset()
	stderr.Reset()
	if code := execute(t, cfg, "motd", "remove"); code != ExitOK || !strings.Contains(stdout.String(), "Removed") {
		t.Fatalf("remove: %d %s %s", code, stdout, stderr)
	}
	if cfg.MOTD.Installed() {
		t.Fatal("script still installed")
	}
}

func TestMOTDMinSeverity(t *testing.T) {
	cfg, stdout, stderr := motdConfig(t, finding("a", report.SeverityMedium))
	summary := func() string {
		t.Helper()
		if code := execute(t, cfg, "scan", "--notify"); code != ExitOK {
			t.Fatalf("scan: %d %s", code, stderr)
		}
		data, err := os.ReadFile(cfg.MOTD.SummaryPath())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// Default: MEDIUM and above.
	if code := execute(t, cfg, "motd", "install"); code != ExitOK || !strings.Contains(stdout.String(), "at or above MEDIUM") {
		t.Fatalf("install: %d %s %s", code, stdout, stderr)
	}
	if got := summary(); got != "⚔ kusabi: 1 medium\n  Run: sudo kusabi scan\n" {
		t.Fatalf("default threshold: %q", got)
	}

	// Raised to HIGH: saved in the config, the medium finding is no longer
	// counted and nothing is shown.
	stdout.Reset()
	stderr.Reset()
	if code := execute(t, cfg, "motd", "install", "--min-severity", "high"); code != ExitOK {
		t.Fatalf("install --min-severity: %d %s", code, stderr)
	}
	if !strings.Contains(stderr.String(), "Saving the threshold HIGH to "+cfg.NotifyStore.ConfigPath()) || !strings.Contains(stdout.String(), "at or above HIGH") {
		t.Fatalf("install must say what it does:\n%s%s", stderr, stdout)
	}
	c, err := cfg.NotifyStore.LoadConfig()
	if err != nil || c.MOTD == nil || c.MOTD.MinSeverity != report.SeverityHigh {
		t.Fatalf("config: %+v %v", c, err)
	}
	if got := summary(); got != "" {
		t.Fatalf("below the threshold must print nothing: %q", got)
	}

	// Installing again without the flag keeps the saved threshold.
	if code := execute(t, cfg, "motd", "install"); code != ExitOK {
		t.Fatal(stderr)
	}
	if got := summary(); got != "" {
		t.Fatalf("threshold lost: %q", got)
	}

	for _, bad := range []string{"urgent", "info"} {
		stderr.Reset()
		if code := execute(t, cfg, "motd", "install", "--min-severity", bad); code != ExitFailure || !strings.Contains(stderr.String(), "--min-severity") {
			t.Errorf("%s accepted: %d %s", bad, code, stderr)
		}
	}

	// remove also forgets the threshold.
	if code := execute(t, cfg, "motd", "remove"); code != ExitOK {
		t.Fatal(stderr)
	}
	if c, err := cfg.NotifyStore.LoadConfig(); err != nil || c.MOTD != nil {
		t.Fatalf("threshold kept after remove: %+v %v", c, err)
	}
}

func TestMOTDRequiresRoot(t *testing.T) {
	cfg, _, stderr := motdConfig(t)
	cfg.Geteuid = func() int { return 1000 }
	for _, sub := range []string{"install", "remove"} {
		stderr.Reset()
		if code := execute(t, cfg, "motd", sub); code == ExitOK || !strings.Contains(stderr.String(), "root") {
			t.Errorf("%s without root: code=%d stderr=%s", sub, code, stderr)
		}
	}
	if cfg.MOTD.Installed() {
		t.Fatal("installed without root")
	}
}

func TestScanNotifyWritesMOTDOnlyWhenInstalled(t *testing.T) {
	accepted := finding("a", report.SeverityCritical)
	accepted.Resource = "accepted-one"
	cfg, _, stderr := motdConfig(t, finding("a", report.SeverityHigh), accepted)

	if code := execute(t, cfg, "scan", "--notify"); code != ExitOK {
		t.Fatalf("scan: %d %s", code, stderr)
	}
	if _, err := os.Stat(cfg.MOTD.SummaryPath()); err == nil {
		t.Fatal("summary written although the login script is not installed")
	}

	if code := execute(t, cfg, "motd", "install"); code != ExitOK {
		t.Fatal(stderr)
	}
	if code := execute(t, cfg, "accept", "add", "--rule", "a/x", "--resource", "accepted-one",
		"--reason", "test", "--expires", "2027-01-01"); code != ExitOK {
		t.Fatal(stderr)
	}
	if code := execute(t, cfg, "scan", "--notify"); code != ExitOK {
		t.Fatalf("scan: %d %s", code, stderr)
	}
	data, err := os.ReadFile(cfg.MOTD.SummaryPath())
	if err != nil {
		t.Fatal(err)
	}
	if want := "⚔ kusabi: 1 high\n  Run: sudo kusabi scan\n"; string(data) != want {
		t.Fatalf("summary = %q, want %q (accepted findings must not count)", data, want)
	}
	stale, err := os.ReadFile(filepath.Join(cfg.MOTD.StateDir, motd.StaleName))
	if err != nil || !strings.Contains(string(stale), "last scan: 2026-12-03") {
		t.Fatalf("stale notice = %q, %v", stale, err)
	}

	// A plain scan (no --notify) never touches the login summary.
	if err := os.Remove(cfg.MOTD.SummaryPath()); err != nil {
		t.Fatal(err)
	}
	if code := execute(t, cfg, "scan"); code != ExitOK {
		t.Fatal(stderr)
	}
	if _, err := os.Stat(cfg.MOTD.SummaryPath()); err == nil {
		t.Fatal("plain scan wrote the summary")
	}
}
