package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const fakeHookURL = "https://hooks.example.invalid/services/T1/B1/TOPSECRETTOKEN"

type namedModule struct {
	name     string
	notReady bool
	findings []report.Finding
	err      error
	panics   bool
	ran      *int
}

func (m namedModule) Name() string        { return m.name }
func (m namedModule) Description() string { return m.name }
func (m namedModule) Ready() bool         { return !m.notReady }
func (m namedModule) Run(context.Context, *discovery.Env) (module.Result, error) {
	if m.ran != nil {
		*m.ran++
	}
	if m.panics {
		panic("boom")
	}
	return module.Result{Findings: m.findings}, m.err
}

func finding(module string, sev report.Severity) report.Finding {
	return report.Finding{Module: module, Rule: module + "/x", Severity: sev, Title: module + " finding", Resource: "res-" + module}
}

func TestScan(t *testing.T) {
	tests := []struct {
		name     string
		mods     []module.Module
		args     []string
		want     int
		wantOut  []string
		wantRuns int
	}{
		{
			name:     "all clean",
			mods:     []module.Module{namedModule{name: "a"}, namedModule{name: "b"}},
			want:     ExitOK,
			wantRuns: 2,
		},
		{
			name: "findings combined, default fail-on none",
			mods: []module.Module{
				namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityHigh)}},
				namedModule{name: "b", findings: []report.Finding{finding("b", report.SeverityLow)}},
			},
			want: ExitOK, wantOut: []string{"a finding", "b finding", "2 findings"}, wantRuns: 2,
		},
		{
			name: "fail-on reached",
			mods: []module.Module{
				namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityHigh)}},
				namedModule{name: "b"},
			},
			args: []string{"--fail-on", "high"}, want: ExitFindings, wantRuns: 2,
		},
		{
			name: "module error wins over findings and others still run",
			mods: []module.Module{
				namedModule{name: "a", err: errors.New("docker down"), findings: []report.Finding{finding("a", report.SeverityLow)}},
				namedModule{name: "b", findings: []report.Finding{finding("b", report.SeverityCritical)}},
			},
			args: []string{"--fail-on", "high"}, want: ExitFailure, wantOut: []string{"a finding", "b finding"}, wantRuns: 2,
		},
		{
			name: "panicking module is contained",
			mods: []module.Module{
				namedModule{name: "a", panics: true},
				namedModule{name: "b", findings: []report.Finding{finding("b", report.SeverityLow)}},
			},
			want: ExitFailure, wantOut: []string{"b finding"}, wantRuns: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runs := 0
			var mods []module.Module
			for _, m := range tt.mods {
				nm := m.(namedModule)
				nm.ran = &runs
				mods = append(mods, nm)
			}
			reg, err := module.NewRegistry(mods...)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := execute(t, testConfig(t, reg, &stdout, &stderr), append([]string{"scan"}, tt.args...)...)
			if code != tt.want {
				t.Fatalf("exit = %d, want %d\nstderr: %s", code, tt.want, stderr.String())
			}
			if runs != tt.wantRuns {
				t.Fatalf("modules run = %d, want %d", runs, tt.wantRuns)
			}
			for _, s := range tt.wantOut {
				if !strings.Contains(stdout.String(), s) {
					t.Errorf("stdout missing %q:\n%s", s, stdout.String())
				}
			}
		})
	}
}

// fakeNotifierProvider is a notify.Provider that records messages instead of
// sending them. Its errors contain the secret to prove redaction.
type fakeNotifierProvider struct {
	sent *[]notify.Report
	fail bool
}

func (fakeNotifierProvider) Name() string        { return "fake" }
func (fakeNotifierProvider) Description() string { return "Fake notifier" }
func (fakeNotifierProvider) Fields() []notify.Field {
	return []notify.Field{{Key: "url", Prompt: "Webhook URL", Secret: true}}
}

func (p fakeNotifierProvider) New(s notify.Settings, _ *http.Client) (notify.Notifier, error) {
	if !strings.HasPrefix(s["url"], "https://") {
		return nil, fmt.Errorf("invalid url %s", s["url"])
	}
	return fakeNotifier{p: p, url: s["url"]}, nil
}

type fakeNotifier struct {
	p   fakeNotifierProvider
	url string
}

func (fakeNotifier) Name() string { return "fake" }
func (n fakeNotifier) Send(_ context.Context, r notify.Report) error {
	if n.p.fail {
		return fmt.Errorf("post %s: 403", n.url)
	}
	*n.p.sent = append(*n.p.sent, r)
	return nil
}

type notifyHarness struct {
	cfg            Config
	sent           []notify.Report
	stdout, stderr bytes.Buffer
}

func newNotifyHarness(t *testing.T, mods ...module.Module) *notifyHarness {
	t.Helper()
	if len(mods) == 0 {
		mods = []module.Module{namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityHigh)}}}
	}
	reg, err := module.NewRegistry(mods...)
	if err != nil {
		t.Fatal(err)
	}
	h := &notifyHarness{}
	h.cfg = testConfig(t, reg, &h.stdout, &h.stderr)
	h.cfg.Providers = []notify.Provider{fakeNotifierProvider{sent: &h.sent}}
	return h
}

func (h *notifyHarness) run(t *testing.T, args ...string) int {
	t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	return execute(t, h.cfg, args...)
}

func (h *notifyHarness) assertNoSecret(t *testing.T) {
	t.Helper()
	for _, out := range []string{h.stdout.String(), h.stderr.String()} {
		if strings.Contains(out, fakeHookURL) || strings.Contains(out, "TOPSECRETTOKEN") {
			t.Fatalf("output leaks the secret:\n%s", out)
		}
	}
}

func TestNotifySetupStatusRemove(t *testing.T) {
	h := newNotifyHarness(t)

	if code := h.run(t, "notify", "status"); code != ExitOK || !strings.Contains(h.stdout.String(), "fake: not configured") {
		t.Fatalf("status before setup: %d %q", code, h.stdout.String())
	}

	h.cfg.Stdin = strings.NewReader(fakeHookURL + "\n")
	if code := h.run(t, "notify", "fake"); code != ExitOK {
		t.Fatalf("setup failed: %s", h.stderr.String())
	}
	h.assertNoSecret(t)
	if len(h.sent) != 1 || !h.sent[0].Test || h.sent[0].Hostname != "vps1" {
		t.Fatalf("expected one test message, got %+v", h.sent)
	}
	if !strings.Contains(h.stderr.String(), "send a test message") {
		t.Errorf("setup should explain what it does: %s", h.stderr.String())
	}

	if code := h.run(t, "notify", "status"); code != ExitOK || !strings.Contains(h.stdout.String(), "fake: configured") {
		t.Fatalf("status after setup: %d %q", code, h.stdout.String())
	}
	h.assertNoSecret(t)

	if code := h.run(t, "notify", "fake", "--remove"); code != ExitOK || !strings.Contains(h.stdout.String(), "removed") {
		t.Fatalf("remove: %d %q", code, h.stdout.String())
	}
	if code := h.run(t, "notify", "status"); code != ExitOK || !strings.Contains(h.stdout.String(), "fake: not configured") {
		t.Fatalf("status after remove: %q", h.stdout.String())
	}
}

func TestNotifySetupFailures(t *testing.T) {
	tests := []struct {
		name   string
		stdin  string
		euid   int
		fail   bool
		errMsg string
	}{
		{name: "requires root", stdin: fakeHookURL + "\n", euid: 1000, errMsg: "must be run as root"},
		{name: "empty input", stdin: "\n", errMsg: "no value entered"},
		{name: "no input", stdin: "", errMsg: "reading url"},
		{name: "invalid value is redacted", stdin: "ftp://TOPSECRETTOKEN\n", errMsg: "[redacted]"},
		{name: "failed test message saves nothing", stdin: fakeHookURL + "\n", fail: true, errMsg: "nothing was saved"},
		{name: "overlong input", stdin: "https://" + strings.Repeat("a", 5000) + "\n", errMsg: "too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newNotifyHarness(t)
			h.cfg.Providers = []notify.Provider{fakeNotifierProvider{sent: &h.sent, fail: tt.fail}}
			h.cfg.Stdin = strings.NewReader(tt.stdin)
			h.cfg.Geteuid = func() int { return tt.euid }
			code := h.run(t, "notify", "fake")
			if code != ExitFailure || !strings.Contains(h.stderr.String(), tt.errMsg) {
				t.Fatalf("exit=%d stderr=%q, want %q", code, h.stderr.String(), tt.errMsg)
			}
			h.assertNoSecret(t)
			if cfg, err := h.cfg.NotifyStore.LoadConfig(); err == nil && len(cfg.Notifiers) != 0 {
				t.Fatal("nothing must be saved on failure")
			}
		})
	}
}

func TestNotifyCommandsRequireRoot(t *testing.T) {
	for _, args := range [][]string{{"notify", "status"}, {"notify", "fake", "--remove"}} {
		h := newNotifyHarness(t)
		h.cfg.Geteuid = func() int { return 1000 }
		if code := h.run(t, args...); code != ExitFailure || !strings.Contains(h.stderr.String(), "root") {
			t.Errorf("%v: exit=%d stderr=%q", args, code, h.stderr.String())
		}
	}
}

func TestNotifySecretIsNotAFlag(t *testing.T) {
	h := newNotifyHarness(t)
	if code := h.run(t, "notify", "fake", "--url", fakeHookURL); code != ExitFailure {
		t.Fatalf("exit = %d", code)
	}
	if code := h.run(t, "notify", "fake", fakeHookURL); code != ExitFailure {
		t.Fatalf("positional secret accepted, exit = %d", code)
	}
	if len(h.sent) != 0 {
		t.Fatal("nothing must be sent")
	}
}

func TestScanNotify(t *testing.T) {
	h := newNotifyHarness(t)

	// Not configured: --notify changes nothing and prints nothing.
	if code := h.run(t, "scan", "--notify"); code != ExitOK || strings.Contains(h.stderr.String(), "notify") {
		t.Fatalf("exit=%d stderr=%q", code, h.stderr.String())
	}
	if len(h.sent) != 0 {
		t.Fatal("sent without config")
	}

	h.cfg.Stdin = strings.NewReader(fakeHookURL + "\n")
	if code := h.run(t, "notify", "fake"); code != ExitOK {
		t.Fatal(h.stderr.String())
	}
	h.sent = h.sent[:0]

	if code := h.run(t, "scan", "--notify", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("exit = %d", code)
	}
	if len(h.sent) != 1 || len(h.sent[0].New) != 1 || h.sent[0].Hostname != "vps1" {
		t.Fatalf("sent = %+v", h.sent)
	}
	// One line per notifier for the journal, nothing else.
	if h.stderr.String() != "fake: sent (1 new, 0 resolved)\n" {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
	// Same findings again: no new message.
	if h.run(t, "scan", "--notify"); len(h.sent) != 1 {
		t.Fatalf("duplicate notification, sent = %d", len(h.sent))
	}
	if h.stderr.String() != "fake: nothing new\n" {
		t.Fatalf("stderr = %q", h.stderr.String())
	}
	// Without --notify nothing is sent or logged.
	if h.run(t, "scan"); len(h.sent) != 1 || h.stderr.Len() != 0 {
		t.Fatalf("sent without --notify: %q", h.stderr.String())
	}
	// Threshold above the finding: no message.
	if h.run(t, "scan", "--notify", "--notify-on", "critical"); len(h.sent) != 1 {
		t.Fatal("sent below --notify-on")
	}
	if code := h.run(t, "scan", "--notify", "--notify-on", "urgent"); code != ExitFailure {
		t.Fatalf("invalid --notify-on accepted: %d", code)
	}
}

func TestScanNotifyFailureKeepsExitCode(t *testing.T) {
	h := newNotifyHarness(t)
	h.cfg.Stdin = strings.NewReader(fakeHookURL + "\n")
	if code := h.run(t, "notify", "fake"); code != ExitOK {
		t.Fatal(h.stderr.String())
	}
	h.cfg.Providers = []notify.Provider{fakeNotifierProvider{sent: &h.sent, fail: true}}

	if code := h.run(t, "scan", "--notify"); code != ExitOK {
		t.Fatalf("notification failure changed exit code to %d", code)
	}
	if h.stderr.String() != "fake: failed (post [redacted]: 403)\n" {
		t.Fatalf("expected one log line, got %q", h.stderr.String())
	}
	h.assertNoSecret(t)

	if code := h.run(t, "scan", "--notify", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("exit = %d, want %d", code, ExitFindings)
	}
}

func TestScanSkipsModulesThatAreNotReady(t *testing.T) {
	runs := 0
	placeholder := namedModule{name: "eol", notReady: true, ran: &runs,
		findings: []report.Finding{module.NotImplemented("eol")}}
	ready := namedModule{name: "a", findings: []report.Finding{finding("a", report.SeverityLow)}}
	reg, err := module.NewRegistry(ready, placeholder)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cfg := testConfig(t, reg, &stdout, &stderr)

	if code := execute(t, cfg, "scan", "--all"); code != ExitOK {
		t.Fatalf("exit = %d: %s", code, stderr.String())
	}
	out := stdout.String()
	if runs != 0 || strings.Contains(out, "not implemented") || strings.Contains(out, "── eol") {
		t.Fatalf("placeholder shown in scan:\n%s", out)
	}
	for _, want := range []string{"kusabi scan · vps1", "── a ", "a finding"} {
		if !strings.Contains(out, want) {
			t.Errorf("scan output missing %q:\n%s", want, out)
		}
	}

	stdout.Reset()
	if code := execute(t, cfg, "eol"); code != ExitOK || !strings.Contains(stdout.String(), "The eol module is not implemented yet") {
		t.Fatalf("own command must still explain the placeholder: %d\n%s", code, stdout.String())
	}
	if strings.Contains(stdout.String(), "── ") {
		t.Fatal("single module output has no section header")
	}
}
