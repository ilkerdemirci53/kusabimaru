package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
)

const nextRunText = "Fri 2026-12-04 00:31:07 UTC"

type setupEnv struct {
	t        *testing.T
	cfg      Config
	out, err *bytes.Buffer
	sent     []notify.Report
}

// slackProvider is the fake notifier under the name setup asks about.
type slackProvider struct{ fakeNotifierProvider }

func (slackProvider) Name() string { return "slack" }

// newSetupEnv has a root-owned-looking binary (owned by the test user), an
// empty unit directory and update-motd.d, and a fake "slack" notifier.
func newSetupEnv(t *testing.T) *setupEnv {
	t.Helper()
	reg, err := module.NewRegistry(namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityHigh)}})
	if err != nil {
		t.Fatal(err)
	}
	e := &setupEnv{t: t, out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	e.cfg = testConfig(t, reg, e.out, e.err)
	e.cfg.Providers = []notify.Provider{slackProvider{fakeNotifierProvider{sent: &e.sent}}}
	bin := filepath.Join(t.TempDir(), "kusabi")
	// #nosec G306 -- stands in for an installed binary (0755).
	if err := os.WriteFile(bin, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.cfg.Executable = func() (string, error) { return bin, nil }
	for _, dir := range []string{e.cfg.Timer.UnitDir, e.cfg.MOTD.ScriptDir} {
		// #nosec G301 -- mirrors /etc/systemd/system and /etc/update-motd.d (0755).
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *setupEnv) run(stdin string, args ...string) int {
	e.t.Helper()
	e.out.Reset()
	e.err.Reset()
	e.cfg.Stdin = strings.NewReader(stdin)
	return execute(e.t, e.cfg, args...)
}

func (e *setupEnv) interactive() { e.cfg.StdinIsTerminal = func() bool { return true } }

func (e *setupEnv) calls() []string {
	f := e.cfg.Timer.Run.(*fakeSystemctl)
	calls := f.calls
	f.calls = nil
	return calls
}

func (e *setupEnv) unitsInstalled() bool {
	_, err := os.Stat(e.cfg.Timer.ServicePath())
	_, err2 := os.Stat(e.cfg.Timer.TimerPath())
	return err == nil && err2 == nil
}

func (e *setupEnv) slackConfigured() bool {
	names, err := notify.Configured(e.cfg.NotifyStore, e.cfg.Providers)
	return err == nil && slices.Contains(names, "slack")
}

var installCalls = []string{"daemon-reload", "enable --now kusabi.timer", "show kusabi.timer --property=NextElapseUSecRealtime --value"}

func TestInstallTimer(t *testing.T) {
	e := newSetupEnv(t)

	// Without a terminal the change needs --yes.
	if code := e.run("", "install-timer"); code != ExitFailure || !strings.Contains(e.err.String(), "pass --yes") || e.unitsInstalled() {
		t.Fatalf("no confirmation: %d %s", code, e.err)
	}
	// It says what it will do; "n" changes nothing.
	e.interactive()
	if code := e.run("n\n", "install-timer"); code != ExitOK || !strings.Contains(e.out.String(), "Nothing changed.") || e.unitsInstalled() {
		t.Fatalf("declined: %d %s %s", code, e.out, e.err)
	}
	for _, want := range []string{"kusabi will write " + e.cfg.Timer.ServicePath(), "systemctl enable --now kusabi.timer", "Install the daily timer? [y/N]"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("plan lacks %q:\n%s", want, e.err)
		}
	}
	if calls := e.calls(); len(calls) != 0 {
		t.Fatalf("systemctl called without consent: %v", calls)
	}

	if code := e.run("y\n", "install-timer"); code != ExitOK {
		t.Fatalf("install: %d %s", code, e.err)
	}
	if !strings.Contains(e.out.String(), "Daily timer installed. Next run: "+nextRunText+".") {
		t.Errorf("stdout: %s", e.out)
	}
	if calls := e.calls(); !slices.Equal(calls, installCalls) {
		t.Errorf("systemctl calls = %q", calls)
	}
	for _, p := range []string{e.cfg.Timer.ServicePath(), e.cfg.Timer.TimerPath()} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	data, _ := os.ReadFile(e.cfg.Timer.ServicePath())
	bin, _ := e.cfg.Executable()
	if !strings.Contains(string(data), "\nExecStart="+bin+" scan --notify\n") {
		t.Errorf("service:\n%s", data)
	}

	// Same units: nothing to do.
	if code := e.run("", "install-timer"); code != ExitOK || !strings.Contains(e.out.String(), "already installed (next run: "+nextRunText+")") {
		t.Fatalf("already installed: %d %s %s", code, e.out, e.err)
	}
	if calls := e.calls(); slices.Contains(calls, "daemon-reload") {
		t.Errorf("reinstalled identical units: %v", calls)
	}

	// Changed units: the difference is shown before asking.
	// #nosec G306 -- unit files are 0644.
	if err := os.WriteFile(e.cfg.Timer.TimerPath(), []byte("[Timer]\nOnCalendar=hourly\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := e.run("y\n", "install-timer"); code != ExitOK {
		t.Fatalf("update: %d %s", code, e.err)
	}
	for _, want := range []string{"The installed units differ", "--- " + e.cfg.Timer.TimerPath(), "-OnCalendar=hourly", "+OnCalendar=daily", "Replace the installed units?"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("update lacks %q:\n%s", want, e.err)
		}
	}
	if strings.Contains(e.err.String(), "--- "+e.cfg.Timer.ServicePath()) {
		t.Errorf("unchanged service shown as different:\n%s", e.err)
	}
	if calls := e.calls(); !slices.Contains(calls, "restart kusabi.timer") {
		t.Errorf("updated timer not restarted: %v", calls)
	}

	// --remove asks, disables, deletes, reloads.
	if code := e.run("", "install-timer", "--remove", "--yes"); code != ExitOK || !strings.Contains(e.out.String(), "Daily timer removed.") {
		t.Fatalf("remove: %d %s %s", code, e.out, e.err)
	}
	if calls := e.calls(); !slices.Equal(calls, []string{"disable --now kusabi.timer", "daemon-reload"}) {
		t.Errorf("remove calls = %q", calls)
	}
	if e.unitsInstalled() {
		t.Fatal("units still present")
	}
	if code := e.run("", "install-timer", "--remove", "--yes"); code != ExitOK || !strings.Contains(e.out.String(), "not installed; nothing to remove") {
		t.Fatalf("second remove: %d %s", code, e.out)
	}
}

func TestInstallTimerRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(e *setupEnv)
		want  string
	}{
		{name: "not root", setup: func(e *setupEnv) { e.cfg.Geteuid = func() int { return 1000 } }, want: "must be run as root"},
		{name: "unsafe binary path", setup: func(e *setupEnv) {
			e.cfg.Executable = func() (string, error) { return "/opt/my tools/kusabi", nil }
		}, want: "cannot be used in a systemd unit"},
		{name: "binary writable by others", setup: func(e *setupEnv) {
			bin, _ := e.cfg.Executable()
			// #nosec G302 -- deliberately insecure to test the refusal.
			if err := os.Chmod(bin, 0o777); err != nil {
				t.Fatal(err)
			}
		}, want: "writable by group or others"},
		{name: "binary owned by someone else", setup: func(e *setupEnv) { e.cfg.Timer.OwnerUID = int64(os.Getuid()) + 1 }, want: "is not owned by uid"},
		{name: "systemctl fails", setup: func(e *setupEnv) { e.cfg.Timer.Run.(*fakeSystemctl).fail = "enable" }, want: "systemctl enable --now kusabi.timer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newSetupEnv(t)
			tt.setup(e)
			if code := e.run("", "install-timer", "--yes"); code != ExitFailure || !strings.Contains(e.err.String(), tt.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, e.err, tt.want)
			}
		})
	}
}

func TestInstallTimerDryRunChangesNothing(t *testing.T) {
	e := newSetupEnv(t)
	if code := e.run("", "install-timer", "--dry-run"); code != ExitOK || !strings.Contains(e.out.String(), "# Dry run") || e.unitsInstalled() {
		t.Fatalf("dry run: %d %s", code, e.out)
	}
	if code := e.run("", "install-timer", "--dry-run", "--remove"); code != ExitOK || !strings.Contains(e.out.String(), "systemctl disable --now kusabi.timer") {
		t.Fatalf("dry run remove: %d %s", code, e.out)
	}
	if calls := e.calls(); len(calls) != 0 {
		t.Fatalf("systemctl called in a dry run: %v", calls)
	}
}

func TestSetupInteractive(t *testing.T) {
	e := newSetupEnv(t)
	e.interactive()
	// Timer: default (yes). Slack: yes, then the webhook URL. Login summary: default (yes).
	if code := e.run("\ny\n"+fakeHookURL+"\n\n", "setup"); code != ExitOK {
		t.Fatalf("setup: %d\n%s%s", code, e.out, e.err)
	}
	if !e.unitsInstalled() || !e.slackConfigured() || !e.cfg.MOTD.Installed() {
		t.Fatalf("timer=%v slack=%v motd=%v", e.unitsInstalled(), e.slackConfigured(), e.cfg.MOTD.Installed())
	}
	for _, want := range []string{"Install the daily timer? [Y/n]", "Send notifications to Slack? [y/N]", "Show the summary at login? [Y/n]"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("missing question %q:\n%s", want, e.err)
		}
	}
	for _, want := range []string{"Setup complete", "Daily timer     enabled (next run: " + nextRunText + ")",
		"Slack           enabled", "Login summary   installed (MEDIUM and above)"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, e.out)
		}
	}
	if len(e.sent) != 1 || !e.sent[0].Test {
		t.Errorf("Slack test message: %+v", e.sent)
	}
	assertNoHook(t, e)

	// A second run asks nothing: everything is already enabled.
	if code := e.run("", "setup"); code != ExitOK {
		t.Fatalf("second run: %d %s", code, e.err)
	}
	if strings.Contains(e.err.String(), "?") {
		t.Errorf("asked again:\n%s", e.err)
	}
	for _, want := range []string{"Daily timer     already enabled (next run: " + nextRunText + ")", "Slack           already enabled", "Login summary   already enabled"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, e.out)
		}
	}

	// --reconfigure asks again; "n" everywhere changes nothing.
	if code := e.run("n\nn\nn\n", "setup", "--reconfigure"); code != ExitOK {
		t.Fatalf("reconfigure: %d %s", code, e.err)
	}
	if !strings.Contains(e.err.String(), "Send notifications to Slack?") || !e.slackConfigured() || !e.cfg.MOTD.Installed() {
		t.Errorf("reconfigure:\n%s", e.err)
	}
}

func TestSetupDefaultsSkipSlack(t *testing.T) {
	e := newSetupEnv(t)
	e.interactive()
	if code := e.run("\n\n\n", "setup"); code != ExitOK {
		t.Fatalf("setup: %d %s", code, e.err)
	}
	if !e.unitsInstalled() || e.slackConfigured() || !e.cfg.MOTD.Installed() {
		t.Fatalf("timer=%v slack=%v motd=%v", e.unitsInstalled(), e.slackConfigured(), e.cfg.MOTD.Installed())
	}
	if !strings.Contains(e.out.String(), "Slack           skipped (enable later with 'sudo kusabi notify slack')") {
		t.Errorf("summary:\n%s", e.out)
	}
}

func TestSetupNonInteractive(t *testing.T) {
	t.Run("needs flags or --yes", func(t *testing.T) {
		e := newSetupEnv(t)
		if code := e.run("", "setup"); code != ExitFailure || !strings.Contains(e.err.String(), "--yes for the defaults") {
			t.Fatalf("%d %s", code, e.err)
		}
		if code := e.run("", "setup", "--timer"); code != ExitFailure {
			t.Fatalf("missing --motd decision accepted: %d", code)
		}
		if e.unitsInstalled() || e.cfg.MOTD.Installed() {
			t.Fatal("changed something")
		}
	})
	t.Run("--yes takes the defaults", func(t *testing.T) {
		e := newSetupEnv(t)
		if code := e.run("", "setup", "--yes"); code != ExitOK {
			t.Fatalf("%d %s", code, e.err)
		}
		if !e.unitsInstalled() || e.slackConfigured() || !e.cfg.MOTD.Installed() {
			t.Fatalf("timer=%v slack=%v motd=%v", e.unitsInstalled(), e.slackConfigured(), e.cfg.MOTD.Installed())
		}
	})
	t.Run("flags and the webhook from stdin", func(t *testing.T) {
		e := newSetupEnv(t)
		if code := e.run(fakeHookURL+"\n", "setup", "--no-timer", "--no-motd", "--slack-stdin"); code != ExitOK {
			t.Fatalf("%d %s", code, e.err)
		}
		if e.unitsInstalled() || !e.slackConfigured() || e.cfg.MOTD.Installed() {
			t.Fatalf("timer=%v slack=%v motd=%v", e.unitsInstalled(), e.slackConfigured(), e.cfg.MOTD.Installed())
		}
		assertNoHook(t, e)
	})
	t.Run("the webhook is never a flag", func(t *testing.T) {
		e := newSetupEnv(t)
		if code := e.run("", "setup", "--yes", "--slack", fakeHookURL); code != ExitFailure || e.slackConfigured() {
			t.Fatalf("%d %s", code, e.err)
		}
	})
	t.Run("conflicting flags", func(t *testing.T) {
		e := newSetupEnv(t)
		for _, args := range [][]string{{"--timer", "--no-timer"}, {"--motd", "--no-motd"}, {"--remove", "--timer"}} {
			if code := e.run("", append([]string{"setup", "--yes"}, args...)...); code != ExitFailure {
				t.Errorf("%v accepted", args)
			}
		}
	})
	t.Run("requires root", func(t *testing.T) {
		e := newSetupEnv(t)
		e.cfg.Geteuid = func() int { return 1000 }
		for _, args := range [][]string{{"setup", "--yes"}, {"setup", "--remove", "--yes"}} {
			if code := e.run("", args...); code != ExitFailure || !strings.Contains(e.err.String(), "root") {
				t.Errorf("%v: %d %s", args, code, e.err)
			}
		}
	})
}

func TestSetupRemove(t *testing.T) {
	e := newSetupEnv(t)
	if code := e.run(fakeHookURL+"\n", "setup", "--timer", "--motd", "--slack-stdin"); code != ExitOK {
		t.Fatalf("setup: %d %s", code, e.err)
	}
	if code := e.run("", "accept", "add", "--rule", "a/x", "--resource", "res-a", "--reason", "ok", "--expires", "2027-01-01"); code != ExitOK {
		t.Fatalf("accept: %d %s", code, e.err)
	}
	e.calls()

	// It asks first; without a terminal that means --yes.
	if code := e.run("", "setup", "--remove"); code != ExitFailure || !e.unitsInstalled() {
		t.Fatalf("removed without confirmation: %d %s", code, e.err)
	}
	e.interactive()
	if code := e.run("n\n", "setup", "--remove"); code != ExitOK || !e.unitsInstalled() || !strings.Contains(e.out.String(), "Nothing changed.") {
		t.Fatalf("declined: %d %s", code, e.out)
	}
	if code := e.run("y\n", "setup", "--remove"); code != ExitOK {
		t.Fatalf("remove: %d %s", code, e.err)
	}
	if !strings.Contains(e.err.String(), "Accepted risks ("+e.cfg.Accepts.Path()+") are kept.") {
		t.Errorf("plan:\n%s", e.err)
	}
	if e.unitsInstalled() || e.slackConfigured() || e.cfg.MOTD.Installed() {
		t.Fatalf("timer=%v slack=%v motd=%v", e.unitsInstalled(), e.slackConfigured(), e.cfg.MOTD.Installed())
	}
	if calls := e.calls(); !slices.Equal(calls, []string{"disable --now kusabi.timer", "daemon-reload"}) {
		t.Errorf("calls = %q", calls)
	}
	if e.run("", "accept", "list"); !strings.Contains(e.out.String(), "a/x · res-a") {
		t.Fatalf("accept.yaml was touched:\n%s%s", e.out, e.err)
	}
}

func assertNoHook(t *testing.T, e *setupEnv) {
	t.Helper()
	for _, s := range []string{e.out.String(), e.err.String()} {
		if strings.Contains(s, "TOPSECRETTOKEN") {
			t.Fatalf("output leaks the webhook:\n%s", s)
		}
	}
}

func TestTimerUnitsHaveTheHardening(t *testing.T) {
	u, err := timer.NewUnits("/usr/bin/kusabi")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ProtectSystem=strict", "StateDirectory=kusabi", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE"} {
		if !strings.Contains(u.Service, want) {
			t.Errorf("service lacks %s", want)
		}
	}
}
