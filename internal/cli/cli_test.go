package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
)

type fakeModule struct {
	findings []report.Finding
	err      error
}

func (fakeModule) Name() string        { return "fake" }
func (fakeModule) Description() string { return "fake module" }
func (fakeModule) Ready() bool         { return true }
func (m fakeModule) Run(context.Context, *discovery.Env) (module.Result, error) {
	return module.Result{Findings: m.findings}, m.err
}

func run(t *testing.T, m module.Module, discoverErr error, args ...string) (int, string, string) {
	t.Helper()
	code, stdout, stderr, _ := runWithOptions(t, m, discoverErr, args...)
	return code, stdout, stderr
}

func runWithOptions(t *testing.T, m module.Module, discoverErr error, args ...string) (int, string, string, discovery.Options) {
	t.Helper()
	reg, err := module.NewRegistry(m)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	var gotOpts discovery.Options
	cfg := testConfig(t, reg, &stdout, &stderr)
	cfg.Discover = func(_ context.Context, opts discovery.Options) (*discovery.Env, error) {
		gotOpts = opts
		if discoverErr != nil {
			return nil, discoverErr
		}
		return &discovery.Env{FS: fstest.MapFS{}, Warnings: []string{"not root \x1b[31m"}}, nil
	}
	code := execute(t, cfg, args...)
	return code, stdout.String(), stderr.String(), gotOpts
}

// testConfig returns a Config that never touches the real host: a temporary
// notification store owned by the current user, root euid and no stdin.
func testConfig(t *testing.T, reg *module.Registry, stdout, stderr *bytes.Buffer) Config {
	t.Helper()
	base := t.TempDir()
	return Config{
		Registry: reg,
		Build:    BuildInfo{Version: "1.0.0", Commit: "abc123", Date: "2026-01-01"},
		Discover: func(context.Context, discovery.Options) (*discovery.Env, error) {
			return &discovery.Env{FS: fstest.MapFS{}}, nil
		},
		Executable: func() (string, error) { return "/usr/bin/kusabi", nil },
		Getenv:     func(string) string { return "" },
		Geteuid:    func() int { return 0 },
		Hostname:   func() (string, error) { return "vps1", nil },
		Stdin:      strings.NewReader(""),
		Stdout:     stdout,
		Stderr:     stderr,
		NotifyStore: &notify.Store{
			ConfigDir: filepath.Join(base, "etc"),
			StateDir:  filepath.Join(base, "state"),
			OwnerUID:  int64(os.Getuid()),
		},
		Accepts: &accept.Store{Dir: filepath.Join(base, "etc"), OwnerUID: int64(os.Getuid())},
		MOTD: &motd.Store{
			ScriptDir: filepath.Join(base, "update-motd.d"),
			StateDir:  filepath.Join(base, "state"),
			OwnerUID:  int64(os.Getuid()),
		},
		Timer: &timer.Installer{UnitDir: filepath.Join(base, "systemd"), OwnerUID: int64(os.Getuid()), Run: &fakeSystemctl{}},
		Now:   func() time.Time { return testNow },
	}
}

// fakeSystemctl records systemctl calls instead of running them.
type fakeSystemctl struct {
	calls []string
	fail  string
}

func (f *fakeSystemctl) Systemctl(_ context.Context, args ...string) (string, error) {
	call := strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if f.fail != "" && strings.HasPrefix(call, f.fail) {
		return "", errors.New("systemctl " + call + ": exit status 1")
	}
	if strings.HasPrefix(call, "show ") {
		return "Fri 2026-12-04 00:31:07 UTC", nil
	}
	return "", nil
}

func execute(t *testing.T, cfg Config, args ...string) int {
	t.Helper()
	root := NewRootCommand(cfg)
	root.SetArgs(args)
	return Execute(t.Context(), root, cfg.Stderr)
}

func TestDockerSocketFlagIsPassedToDiscovery(t *testing.T) {
	code, _, stderr, opts := runWithOptions(t, fakeModule{}, nil, "fake", "--docker-socket", "/run/user/1000/docker.sock")
	if code != ExitOK || opts.DockerSocket != "/run/user/1000/docker.sock" {
		t.Fatalf("code=%d opts=%+v stderr=%s", code, opts, stderr)
	}
}

func TestExitCodes(t *testing.T) {
	medium := []report.Finding{{Module: "fake", Rule: "fake/x", Severity: report.SeverityMedium, Title: "something"}}
	high := []report.Finding{{Module: "fake", Rule: "fake/y", Severity: report.SeverityHigh, Title: "bad"}}
	tests := []struct {
		name        string
		module      fakeModule
		discoverErr error
		args        []string
		want        int
	}{
		{name: "no findings", module: fakeModule{}, args: []string{"fake"}, want: ExitOK},
		{name: "findings do not fail by default", module: fakeModule{findings: high}, args: []string{"fake"}, want: ExitOK},
		{name: "below threshold", module: fakeModule{findings: medium}, args: []string{"fake", "--fail-on", "high"}, want: ExitOK},
		{name: "at threshold", module: fakeModule{findings: high}, args: []string{"fake", "--fail-on", "high"}, want: ExitFindings},
		{name: "above threshold", module: fakeModule{findings: high}, args: []string{"fake", "--fail-on", "medium"}, want: ExitFindings},
		{name: "explicit none", module: fakeModule{findings: high}, args: []string{"fake", "--fail-on", "none"}, want: ExitOK},
		{name: "bad docker socket", module: fakeModule{}, args: []string{"fake", "--docker-socket", "/run/x;y.sock"}, want: ExitFailure},
		{name: "relative docker socket", module: fakeModule{}, args: []string{"fake", "--docker-socket", "docker.sock"}, want: ExitFailure},
		{name: "module error", module: fakeModule{findings: high, err: errors.New("boom")}, args: []string{"fake"}, want: ExitFailure},
		{name: "discovery error", module: fakeModule{}, discoverErr: errors.New("no"), args: []string{"fake"}, want: ExitFailure},
		{name: "bad output flag", module: fakeModule{}, args: []string{"fake", "-o", "xml"}, want: ExitFailure},
		{name: "bad fail-on flag", module: fakeModule{}, args: []string{"fake", "--fail-on", "urgent"}, want: ExitFailure},
		{name: "unknown command", module: fakeModule{}, args: []string{"nope"}, want: ExitFailure},
		{name: "unexpected argument", module: fakeModule{}, args: []string{"fake", "extra"}, want: ExitFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := run(t, tt.module, tt.discoverErr, tt.args...)
			if code != tt.want {
				t.Fatalf("exit code = %d, want %d (stderr: %s)", code, tt.want, stderr)
			}
		})
	}
}

func TestModuleOutputAndWarnings(t *testing.T) {
	m := fakeModule{findings: []report.Finding{{Module: "fake", Rule: "fake/x", Severity: report.SeverityLow, Title: "t"}}}
	code, stdout, stderr := run(t, m, nil, "fake", "--output", "json")
	if code != ExitOK {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(stdout, `"rule": "fake/x"`) {
		t.Fatalf("stdout: %s", stdout)
	}
	if !strings.Contains(stderr, "! not root") || strings.ContainsRune(stderr, '\x1b') {
		t.Fatalf("stderr: %q", stderr)
	}

	// In the terminal report the warning is a note printed once in stdout.
	code, stdout, stderr = run(t, m, nil, "fake")
	if code != ExitOK || strings.Contains(stderr, "not root") || strings.Count(stdout, "! not root") != 1 || strings.ContainsRune(stdout, '\x1b') {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestModuleErrorStillRendersFindings(t *testing.T) {
	m := fakeModule{findings: []report.Finding{{Module: "fake", Severity: report.SeverityLow, Title: "partial"}}, err: errors.New("docker\x1b[2J down")}
	code, stdout, stderr := run(t, m, nil, "fake")
	if code != ExitFailure || !strings.Contains(stdout, "partial") {
		t.Fatalf("code=%d stdout=%s", code, stdout)
	}
	if !strings.Contains(stderr, "Error: fake: docker[2J down") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := run(t, fakeModule{}, nil, "version")
	if code != ExitOK || stdout != "kusabi 1.0.0 (commit abc123, built 2026-01-01)\n" {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestInstallTimerDryRun(t *testing.T) {
	code, stdout, _ := run(t, fakeModule{}, nil, "install-timer", "--dry-run")
	if code != ExitOK {
		t.Fatalf("code = %d", code)
	}
	for _, want := range []string{"Dry run", "\nExecStart=/usr/bin/kusabi scan --notify\n",
		"Environment=HOME=/root", "ProtectHome=read-only", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		"CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE",
		"StateDirectory=kusabi", "OnCalendar=daily", "NoNewPrivileges=yes"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output missing %q:\n%s", want, stdout)
		}
	}
	if n := strings.Count(stdout, "ExecStart="); n != 1 || strings.Contains(stdout, "ExecStart=-") {
		t.Errorf("want exactly one ExecStart without '-' prefix:\n%s", stdout)
	}
}

func TestVerifyHintsOnlyOnATerminal(t *testing.T) {
	findings := []report.Finding{{Module: "fake", Rule: "fake/x", Severity: report.SeverityHigh, Title: "Redis exposed", Resource: "r",
		Summary: report.Summary{Key: "6379/tcp", Name: "Redis"}, Verify: &report.Probe{Host: "198.51.100.7", Port: 6379, Proto: "tcp"}}}
	tests := []struct {
		name string
		tty  bool
		args []string
		want bool
	}{
		{name: "terminal", tty: true, args: []string{"fake"}, want: true},
		{name: "terminal --details", tty: true, args: []string{"fake", "--details"}, want: true},
		{name: "pipe", args: []string{"fake"}},
		{name: "pipe --details", args: []string{"fake", "--details"}},
		{name: "scan --notify on a terminal", tty: true, args: []string{"scan", "--notify"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := module.NewRegistry(fakeModule{findings: findings})
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			cfg := testConfig(t, reg, &stdout, &stderr)
			cfg.IsTerminal = func(w io.Writer) bool { return tt.tty && w == &stdout }
			cfg.Getenv = func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] }
			if code := execute(t, cfg, tt.args...); code != ExitOK {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			out := stdout.String()
			if !strings.Contains(out, "Redis") {
				t.Fatalf("finding missing:\n%s", out)
			}
			for _, hint := range []string{"Verify from outside", "nmap -Pn", "nc -zv"} {
				if strings.Contains(out, hint) && !tt.want {
					t.Errorf("%q in non-interactive output:\n%s", hint, out)
				}
			}
			if tt.want && !strings.Contains(out, "nmap -Pn -p 6379 198.51.100.7") {
				t.Errorf("terminal output lacks the hint:\n%s", out)
			}
		})
	}
}

func TestBinaryPath(t *testing.T) {
	tests := []struct {
		name string
		exe  func() (string, error)
		want string
	}{
		{"nil", nil, defaultBinaryPath},
		{"error", func() (string, error) { return "", errors.New("x") }, defaultBinaryPath},
		{"normal", func() (string, error) { return "/usr/bin/kusabi", nil }, "/usr/bin/kusabi"},
		{"newline injection", func() (string, error) { return "/tmp/x\nExecStartPre=/bin/sh", nil }, defaultBinaryPath},
		{"space", func() (string, error) { return "/opt/my tools/kusabi", nil }, defaultBinaryPath},
		{"specifier", func() (string, error) { return "/opt/%h/kusabi", nil }, defaultBinaryPath},
		{"relative", func() (string, error) { return "kusabi", nil }, defaultBinaryPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := binaryPath(tt.exe); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestColorEnabled(t *testing.T) {
	var buf bytes.Buffer
	if colorEnabled(&buf, func(string) string { return "" }, isTerminalWriter) {
		t.Error("buffers are not terminals")
	}
}

func TestTableOutputFlagsAndColor(t *testing.T) {
	findings := []report.Finding{
		{Module: "fake", Rule: "fake/x", Severity: report.SeverityHigh, Title: "Redis exposed", Risk: "explained in depth",
			Summary: report.Summary{Key: "6379/tcp", Name: "Redis", Source: "redis-server", Location: "all interfaces", FixTopic: "Databases", Fix: "Bind to localhost"}},
		{Module: "fake", Rule: "fake/y", Severity: report.SeverityInfo, Title: "ingress",
			Summary: report.Summary{Key: "443/tcp", Name: "traefik", Source: "LoadBalancer", Location: "kube-system/traefik"}},
	}
	tests := []struct {
		name      string
		tty       bool
		env       map[string]string
		args      []string
		wantColor bool
		want      []string
		notWant   []string
	}{
		{name: "terminal", tty: true, wantColor: true, want: []string{"kusabi fake · vps1", "+ 1 info (traefik)"}, notWant: []string{"explained in depth"}},
		{name: "NO_COLOR", tty: true, env: map[string]string{"NO_COLOR": "1"}, want: []string{"HIGH (1)"}},
		{name: "TERM=dumb", tty: true, env: map[string]string{"TERM": "dumb"}, want: []string{"HIGH (1)"}},
		{name: "pipe", want: []string{"HIGH (1)"}},
		{name: "--all", args: []string{"--all"}, want: []string{"INFO (1)", "443/tcp"}, notWant: []string{"use --all"}},
		{name: "--details", args: []string{"--details"}, want: []string{"explained in depth"}},
		{name: "-v", args: []string{"-v"}, want: []string{"explained in depth"}},
		{name: "narrow terminal", tty: true, env: map[string]string{"COLUMNS": "40"}, wantColor: true, want: []string{"all int…"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg, err := module.NewRegistry(fakeModule{findings: findings})
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			cfg := testConfig(t, reg, &stdout, &stderr)
			cfg.IsTerminal = func(w io.Writer) bool { return tt.tty && w == &stdout }
			cfg.Getenv = func(k string) string { return tt.env[k] }
			if code := execute(t, cfg, append([]string{"fake"}, tt.args...)...); code != ExitOK {
				t.Fatalf("exit = %d: %s", code, stderr.String())
			}
			out := stdout.String()
			if got := strings.ContainsRune(out, '\x1b'); got != tt.wantColor {
				t.Fatalf("color = %v, want %v:\n%q", got, tt.wantColor, out)
			}
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q:\n%s", w, out)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q:\n%s", w, out)
				}
			}
		})
	}
}
