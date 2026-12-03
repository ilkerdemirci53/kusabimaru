package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

type fakeModule struct {
	findings []report.Finding
	err      error
}

func (fakeModule) Name() string        { return "fake" }
func (fakeModule) Description() string { return "fake module" }
func (m fakeModule) Run(context.Context, *discovery.Env) ([]report.Finding, error) {
	return m.findings, m.err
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
	}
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
	if !strings.Contains(stderr, "Warning: not root") || strings.ContainsRune(stderr, '\x1b') {
		t.Fatalf("stderr: %q", stderr)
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

func TestInstallTimerIsDryRun(t *testing.T) {
	code, stdout, _ := run(t, fakeModule{}, nil, "install-timer")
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
