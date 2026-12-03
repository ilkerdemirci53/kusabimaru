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
	for _, want := range []string{"No open findings (1 accepted)",
		"Accepted (1)\n  5432/tcp   PostgreSQL   container db   all interfaces\n    accepted until 2027-06-01 · Only reachable via VPN IP"} {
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
		// --force: "container gone" matches no finding on purpose.
		if code := e.run("accept", "add", "--rule", "fake/bypass", "--resource", resource, "--reason", "ok", "--expires", expires, "--force"); code != ExitOK {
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

func TestAcceptAddChecksTheFinding(t *testing.T) {
	findings := append(acceptFindings(),
		report.Finding{Module: "fake", Rule: "fake/bypass", Severity: report.SeverityHigh, Title: "Redis", Resource: "container cache 0.0.0.0:6379->6379/tcp"},
		report.Finding{Module: "fake", Rule: "fake/other", Severity: report.SeverityLow, Title: "x", Resource: "container db 0.0.0.0:5433->5432/tcp"})
	e := newAcceptEnv(t, findings)
	args := func(extra ...string) []string {
		return append([]string{"accept", "add", "--reason", "ok", "--expires", "2027-01-01"}, extra...)
	}

	// A typo: nothing is saved and the closest IDs of the same rule are shown.
	code := e.run(args("--rule", "fake/bypass", "--resource", "container db 0.0.0.0:5432->5433/tcp")...)
	if code != ExitFailure {
		t.Fatalf("no match accepted: %d", code)
	}
	stderr := e.err.String()
	for _, want := range []string{
		"Error: fake/bypass · container db 0.0.0.0:5432->5433/tcp matches no current finding; nothing was saved.",
		"Closest IDs of the same rule:\n  fake/bypass · container db 0.0.0.0:5432->5432/tcp\n  fake/bypass · container cache 0.0.0.0:6379->6379/tcp\n",
		"--force",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("missing %q in:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "fake/other") {
		t.Errorf("IDs of other rules are not close:\n%s", stderr)
	}
	if e.run("accept", "list"); !strings.Contains(e.out.String(), "No accepted risks") {
		t.Fatalf("saved without a match:\n%s", e.out)
	}

	// No finding of that rule at all, or no such module.
	if code := e.run(args("--rule", "fake/missing", "--resource", "x")...); code != ExitFailure || !strings.Contains(e.err.String(), "reports no fake/missing finding right now") {
		t.Fatalf("unknown rule: %d %s", code, e.err)
	}
	if code := e.run(args("--rule", "nope/x", "--resource", "x")...); code != ExitFailure || !strings.Contains(e.err.String(), `there is no module "nope"`) {
		t.Fatalf("unknown module: %d %s", code, e.err)
	}

	// --force adds it anyway, e.g. for a container that is not running yet.
	if code := e.run(args("--rule", "fake/bypass", "--resource", "container later", "--force")...); code != ExitOK {
		t.Fatalf("--force: %d %s", code, e.err)
	}
	// An exact match is added.
	if code := e.run(args("--rule", "fake/bypass", "--resource", "container cache 0.0.0.0:6379->6379/tcp")...); code != ExitOK {
		t.Fatalf("exact match: %d %s", code, e.err)
	}
}

func TestAcceptAddByID(t *testing.T) {
	e := newAcceptEnv(t, acceptFindings())
	id := "fake/bypass · container db 0.0.0.0:5432->5432/tcp"
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{name: "with --rule", args: []string{"--id", id, "--rule", "fake/bypass"}, code: ExitFailure, want: "--id cannot be combined"},
		{name: "with --resource", args: []string{"--id", id, "--resource", "x"}, code: ExitFailure, want: "--id cannot be combined"},
		{name: "no separator", args: []string{"--id", "fake/bypass container db"}, code: ExitFailure, want: "invalid ID"},
		{name: "empty resource", args: []string{"--id", "fake/bypass · "}, code: ExitFailure, want: "invalid ID"},
		{name: "copied with the label", args: []string{"--id", "    ID     " + id}, code: ExitOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code := e.run(append([]string{"accept", "add", "--reason", "ok", "--expires", "2027-01-01"}, tt.args...)...)
			if code != tt.code || !strings.Contains(e.err.String(), tt.want) {
				t.Fatalf("exit %d, stderr %q, want %d %q", code, e.err, tt.code, tt.want)
			}
		})
	}
	if code := e.run("accept", "list"); code != ExitOK || !strings.Contains(e.out.String(), "until 2027-01-01  "+id) {
		t.Fatalf("list: %s", e.out)
	}
	if code := e.run("accept", "remove", "--id", id); code != ExitOK {
		t.Fatalf("remove --id: %d %s", code, e.err)
	}
}

func TestAcceptAddInteractive(t *testing.T) {
	findings := append(acceptFindings(),
		report.Finding{Module: "fake", Rule: "fake/ssh", Severity: report.SeverityLow, Title: "SSH", Resource: "host 0.0.0.0:22",
			Summary: report.Summary{Key: "22/tcp", Name: "SSH", Source: "sshd", Location: "all interfaces"}},
		report.Finding{Module: "fake", Rule: "fake/web", Severity: report.SeverityMedium, Title: "Web", Resource: "host 0.0.0.0:8080"})
	e := newAcceptEnv(t, findings)

	// Without a terminal, no flags is an error, not a prompt.
	if code := e.run("accept", "add"); code != ExitFailure || !strings.Contains(e.err.String(), "--id") {
		t.Fatalf("non-interactive: %d %s", code, e.err)
	}

	e.cfg.StdinIsTerminal = func() bool { return true }
	// "9" is out of range and asked again; empty expiry takes the default.
	e.cfg.Stdin = strings.NewReader("9\n3\nKey-only auth\n\ny\n")
	if code := e.run("accept", "add"); code != ExitOK {
		t.Fatalf("interactive: %d\n%s%s", code, e.out, e.err)
	}
	out := e.out.String()
	for _, want := range []string{
		"  1  HIGH      5432/tcp  PostgreSQL · container db · all interfaces\n     fake/bypass · container db 0.0.0.0:5432->5432/tcp\n",
		"  2  MEDIUM    Web\n     fake/web · host 0.0.0.0:8080\n",
		"  3  LOW       22/tcp  SSH · sshd · all interfaces\n",
		"Accepted until 2027-03-03.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, want := range []string{"Enter a number from 1 to 3.", "Expires (YYYY-MM-DD, at most one year ahead) [2027-03-03]",
		"Accept   fake/ssh · host 0.0.0.0:22\nUntil    2027-03-03\nReason   Key-only auth\n", "[y/N]"} {
		if !strings.Contains(e.err.String(), want) {
			t.Errorf("missing %q in stderr:\n%s", want, e.err)
		}
	}

	// The accepted finding is no longer offered; answering "n" saves nothing.
	e.cfg.Stdin = strings.NewReader("1\nVPN only\n2027-02-01\nn\n")
	if code := e.run("accept", "add"); code != ExitOK || !strings.Contains(e.out.String(), "Nothing changed.") {
		t.Fatalf("declined: %d %s %s", code, e.out, e.err)
	}
	if strings.Contains(e.out.String(), "fake/ssh") {
		t.Errorf("accepted finding offered again:\n%s", e.out)
	}
	if e.run("accept", "list"); strings.Contains(e.out.String(), "fake/bypass") {
		t.Fatalf("declined acceptance was saved:\n%s", e.out)
	}

	// Invalid answers end with an error and save nothing.
	e.cfg.Stdin = strings.NewReader("1\n\n")
	if code := e.run("accept", "add"); code != ExitFailure || !strings.Contains(e.err.String(), "reason is required") {
		t.Fatalf("empty reason: %d %s", code, e.err)
	}
	e.cfg.Stdin = strings.NewReader("x\n0\n-1\n")
	if code := e.run("accept", "add"); code != ExitFailure || !strings.Contains(e.err.String(), "no valid finding number") {
		t.Fatalf("bad numbers: %d %s", code, e.err)
	}
}

func TestAcceptRemoveChecksFirst(t *testing.T) {
	e := newAcceptEnv(t, acceptFindings())
	if code := e.run("accept", "remove", "--rule", "fake/bypass", "--resource", "nope"); code != ExitFailure {
		t.Fatalf("exit %d", code)
	}
	if e.err.String() != "No accepted risk matches fake/bypass · nope.\n" || e.out.Len() != 0 {
		t.Fatalf("stdout %q, stderr %q", e.out, e.err)
	}
	if code := e.run("accept", "remove"); code != ExitFailure || !strings.Contains(e.err.String(), "--id or with --rule and --resource") {
		t.Fatalf("no flags: %d %s", code, e.err)
	}

	resource := "container db 0.0.0.0:5432->5432/tcp"
	if code := e.run("accept", "add", "--rule", "fake/bypass", "--resource", resource, "--reason", "ok", "--expires", "2027-01-01"); code != ExitOK {
		t.Fatal(e.err.String())
	}
	if code := e.run("accept", "remove", "--rule", "fake/bypass", "--resource", resource); code != ExitOK {
		t.Fatalf("remove: %d %s", code, e.err)
	}
	if !strings.Contains(e.out.String(), "Removed fake/bypass · "+resource+" from ") || strings.Contains(e.err.String(), "No accepted risk") {
		t.Fatalf("stdout %q, stderr %q", e.out, e.err)
	}
}

func TestEditDistanceAndClosest(t *testing.T) {
	if d := editDistance("kitten", "sitting"); d != 3 {
		t.Fatalf("distance = %d", d)
	}
	got := closest("container db 5432", []string{"host 22", "container dc 5432", "container db 5433", "x"}, 2)
	if len(got) != 2 || got[0] != "container dc 5432" || got[1] != "container db 5433" {
		t.Fatalf("closest = %v", got)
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
