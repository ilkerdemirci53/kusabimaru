package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

var testNow = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func acceptFindings() []report.Finding {
	return []report.Finding{
		{Module: "fake", Rule: "fake/bypass", Severity: report.SeverityHigh, Title: "Docker exposes 5432/tcp", Resource: "container db 0.0.0.0:5432->5432/tcp",
			Summary: report.Summary{Key: "5432/tcp", Name: "PostgreSQL", Source: "container db", Location: "all interfaces"}},
	}
}

type acceptEnv struct {
	t   *testing.T
	cfg Config
	out *bytes.Buffer
	err *bytes.Buffer
}

func newAcceptEnv(t *testing.T, findings []report.Finding) *acceptEnv {
	t.Helper()
	reg, err := module.NewRegistry(fakeModule{findings: findings})
	if err != nil {
		t.Fatal(err)
	}
	e := &acceptEnv{t: t, out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	e.cfg = testConfig(t, reg, e.out, e.err)
	return e
}

func (e *acceptEnv) run(args ...string) int {
	e.t.Helper()
	e.out.Reset()
	e.err.Reset()
	return execute(e.t, e.cfg, args...)
}

func TestAcceptFlow(t *testing.T) {
	e := newAcceptEnv(t, acceptFindings())
	resource := "container db 0.0.0.0:5432->5432/tcp"

	if code := e.run("fake", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("open finding: exit %d", code)
	}
	if code := e.run("accept", "list"); code != ExitOK || !strings.Contains(e.out.String(), "No accepted risks") {
		t.Fatalf("empty list: %d %s %s", code, e.out, e.err)
	}

	code := e.run("accept", "add", "--rule", "fake/bypass", "--resource", resource,
		"--reason", "Only reachable via VPN IP (Hetzner Cloud Firewall)", "--expires", "2027-06-01")
	if code != ExitOK {
		t.Fatalf("add: %d %s", code, e.err)
	}
	if !strings.Contains(e.err.String(), "Adding fake/bypass · "+resource) {
		t.Errorf("add must say what it does: %s", e.err)
	}

	if code := e.run("fake", "--fail-on", "high"); code != ExitOK {
		t.Fatalf("accepted finding must not fail: exit %d", code)
	}
	for _, want := range []string{"No open findings (1 accepted)", "Accepted (1)", "fake/bypass · " + resource + " — Only reachable via VPN IP"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("missing %q:\n%s", want, e.out)
		}
	}
	if code := e.run("fake", "-o", "json"); code != ExitOK || !strings.Contains(e.out.String(), `"accepted"`) {
		t.Fatalf("json: %d %s", code, e.out)
	}

	if code := e.run("accept", "list"); code != ExitOK || !strings.Contains(e.out.String(), "active         until 2027-06-01  fake/bypass · "+resource) {
		t.Fatalf("list: %d\n%s%s", code, e.out, e.err)
	}

	if code := e.run("accept", "remove", "--rule", "fake/bypass", "--resource", resource); code != ExitOK || !strings.Contains(e.out.String(), "Removed") {
		t.Fatalf("remove: %d %s %s", code, e.out, e.err)
	}
	if code := e.run("fake", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("removed acceptance: exit %d", code)
	}
}

func TestAcceptStatuses(t *testing.T) {
	e := newAcceptEnv(t, acceptFindings())
	add := func(resource, expires string) {
		t.Helper()
		if code := e.run("accept", "add", "--rule", "fake/bypass", "--resource", resource, "--reason", "ok", "--expires", expires); code != ExitOK {
			t.Fatalf("add %s: %s", resource, e.err)
		}
	}
	add("container db 0.0.0.0:5432->5432/tcp", "2026-12-20")
	add("container gone", "2027-06-01")

	if code := e.run("fake"); code != ExitOK {
		t.Fatal(e.err.String())
	}
	flat := strings.Join(strings.Fields(e.out.String()), " ")
	for _, want := range []string{"expires on 2026-12-20 (in 17 days)", "Stale acceptance: fake/bypass · container gone"} {
		if !strings.Contains(flat, want) {
			t.Errorf("missing note %q:\n%s", want, e.out)
		}
	}
	if code := e.run("accept", "list"); code != ExitOK {
		t.Fatal(e.err.String())
	}
	for _, want := range []string{"expiring soon  until 2026-12-20", "stale          until 2027-06-01  fake/bypass · container gone"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("list lacks %q:\n%s", want, e.out)
		}
	}

	// A month later the first acceptance has expired.
	e.cfg.Now = func() time.Time { return testNow.AddDate(0, 1, 0) }
	if code := e.run("fake", "--fail-on", "high"); code != ExitFindings {
		t.Fatalf("expired acceptance must fail again: %d", code)
	}
	if !strings.Contains(strings.Join(strings.Fields(e.out.String()), " "), "expired on 2026-12-20") {
		t.Errorf("missing expiry note:\n%s", e.out)
	}
	if e.run("fake", "-o", "json"); !strings.Contains(e.out.String(), "(acceptance expired 2026-12-20)") {
		t.Errorf("title must say the acceptance expired:\n%s", e.out)
	}
}

func TestAcceptAddValidates(t *testing.T) {
	e := newAcceptEnv(t, nil)
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "too far ahead", args: []string{"--rule", "fake/x", "--resource", "r", "--reason", "ok", "--expires", "2028-01-01"}, want: "more than one year ahead"},
		{name: "in the past", args: []string{"--rule", "fake/x", "--resource", "r", "--reason", "ok", "--expires", "2026-01-01"}, want: "in the past"},
		{name: "missing reason", args: []string{"--rule", "fake/x", "--resource", "r", "--expires", "2027-01-01"}, want: "reason"},
		{name: "bad rule", args: []string{"--rule", "x", "--resource", "r", "--reason", "ok", "--expires", "2027-01-01"}, want: "invalid rule"},
		{name: "control characters", args: []string{"--rule", "fake/x", "--resource", "r\x1b[2J", "--reason", "ok", "--expires", "2027-01-01"}, want: "invalid resource"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code := e.run(append([]string{"accept", "add"}, tt.args...)...); code != ExitFailure || !strings.Contains(e.err.String(), tt.want) {
				t.Fatalf("exit %d, stderr %q, want %q", code, e.err, tt.want)
			}
			if strings.ContainsRune(e.err.String(), '\x1b') {
				t.Fatalf("stderr echoes control characters: %q", e.err)
			}
		})
	}
	if code := e.run("accept", "list"); code != ExitOK || !strings.Contains(e.out.String(), "No accepted risks") {
		t.Fatalf("nothing may be written: %s", e.out)
	}
}

func TestAcceptRequiresRoot(t *testing.T) {
	e := newAcceptEnv(t, nil)
	e.cfg.Geteuid = func() int { return 1000 }
	for _, args := range [][]string{
		{"accept", "list"},
		{"accept", "add", "--rule", "fake/x", "--resource", "r", "--reason", "ok", "--expires", "2027-01-01"},
		{"accept", "remove", "--rule", "fake/x", "--resource", "r"},
	} {
		if code := e.run(args...); code != ExitFailure || !strings.Contains(e.err.String(), "must be run as root") {
			t.Errorf("%v: exit %d, stderr %s", args, code, e.err)
		}
	}
}
