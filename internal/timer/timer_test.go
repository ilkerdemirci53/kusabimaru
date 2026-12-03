package timer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type fakeRunner struct {
	calls []string
	out   string
	err   error
}

func (f *fakeRunner) Systemctl(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	return f.out, f.err
}

func testInstaller(t *testing.T) (*Installer, *fakeRunner) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "system")
	// #nosec G301 -- mirrors /etc/systemd/system (0755).
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{}
	return &Installer{UnitDir: dir, OwnerUID: int64(os.Getuid()), Run: r}, r
}

func TestNewUnitsRejectsUnsafePaths(t *testing.T) {
	for _, p := range []string{"", "kusabi", "/opt/my tools/kusabi", "/tmp/x\nExecStartPre=/bin/sh", "/opt/%h/kusabi", "/opt/../bin/kusabi", "/opt//kusabi", "/opt/kusabi/"} {
		if _, err := NewUnits(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
	u, err := NewUnits("/usr/local/bin/kusabi")
	if err != nil || !strings.Contains(u.Service, "\nExecStart=/usr/local/bin/kusabi scan --notify\n") || !strings.Contains(u.Timer, "OnCalendar=daily") {
		t.Fatalf("units: %v\n%s", err, u.Service)
	}
}

func TestInstallUpdateRemove(t *testing.T) {
	in, r := testInstaller(t)
	want, err := NewUnits("/usr/local/bin/kusabi")
	if err != nil {
		t.Fatal(err)
	}
	if _, state, err := in.Installed(want); err != nil || state != Absent {
		t.Fatalf("state = %v, %v", state, err)
	}
	if err := in.Install(t.Context(), want, false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.calls, []string{"daemon-reload", "enable --now kusabi.timer"}) {
		t.Fatalf("calls = %q", r.calls)
	}
	if _, state, _ := in.Installed(want); state != Same {
		t.Fatalf("state after install = %v", state)
	}
	other, _ := NewUnits("/usr/bin/kusabi")
	if cur, state, _ := in.Installed(other); state != Different || cur != want {
		t.Fatalf("state = %v", state)
	}

	r.calls = nil
	if err := in.Install(t.Context(), other, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.calls, []string{"daemon-reload", "enable --now kusabi.timer", "restart kusabi.timer"}) {
		t.Fatalf("update calls = %q", r.calls)
	}

	// A failing disable (unit never loaded) still removes the files.
	r.calls, r.err = nil, errors.New("Unit kusabi.timer not loaded")
	err = in.Remove(t.Context())
	if err == nil || !slices.Equal(r.calls, []string{"disable --now kusabi.timer", "daemon-reload"}) {
		t.Fatalf("remove: %v %q", err, r.calls)
	}
	if _, state, _ := in.Installed(want); state != Absent {
		t.Fatal("units still present")
	}
}

func TestInstalledRefusesSymlinksAndHugeFiles(t *testing.T) {
	in, _ := testInstaller(t)
	if err := os.Symlink("/etc/passwd", in.ServicePath()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Installed(Units{}); err == nil {
		t.Error("symlinked unit accepted")
	}
	in, _ = testInstaller(t)
	if err := os.WriteFile(in.TimerPath(), make([]byte, maxUnitBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Installed(Units{}); err == nil {
		t.Error("oversized unit accepted")
	}
}

func TestInstallRefusesAnInsecureUnitDir(t *testing.T) {
	in, r := testInstaller(t)
	// #nosec G302 -- deliberately insecure to test the refusal.
	if err := os.Chmod(in.UnitDir, 0o777); err != nil {
		t.Fatal(err)
	}
	u, _ := NewUnits("/usr/bin/kusabi")
	if err := in.Install(t.Context(), u, false); err == nil || len(r.calls) != 0 {
		t.Fatalf("err = %v, calls = %q", err, r.calls)
	}
}

func TestNextRun(t *testing.T) {
	tests := []struct {
		out  string
		err  error
		want string
	}{
		{"Fri 2026-12-04 00:31:07 UTC\n", nil, "Fri 2026-12-04 00:31:07 UTC"},
		{"n/a", nil, ""},
		{"", nil, ""},
		{"Fri 2026-12-04", errors.New("exit 1"), ""},
		{strings.Repeat("x", 100), nil, ""},
		{"Fri \x1b[2J2026", nil, "Fri [2J2026"},
	}
	for _, tt := range tests {
		in, r := testInstaller(t)
		r.out, r.err = tt.out, tt.err
		if got := in.NextRun(t.Context()); got != tt.want {
			t.Errorf("NextRun(%q) = %q, want %q", tt.out, got, tt.want)
		}
	}
}

func TestDiff(t *testing.T) {
	got := Diff("a\nb\nc\n", "a\nB\nc\nd\n")
	if got != "+B\n-b\n+d\n" {
		t.Fatalf("diff = %q", got)
	}
	if Diff("same\n", "same\n") != "" {
		t.Fatal("equal texts differ")
	}
	if strings.Contains(Diff("x\x1b[2J\n", ""), "\x1b") {
		t.Fatal("diff not sanitized")
	}
}

func TestCheckBinary(t *testing.T) {
	in, _ := testInstaller(t)
	bin := filepath.Join(t.TempDir(), "kusabi")
	// #nosec G306 -- an executable, owner-only.
	if err := os.WriteFile(bin, []byte("x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := in.CheckBinary(bin); err != nil {
		t.Fatal(err)
	}
	// #nosec G302 -- deliberately insecure to test the refusal.
	if err := os.Chmod(filepath.Dir(bin), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := in.CheckBinary(bin); err == nil {
		t.Error("binary in a world-writable directory accepted")
	}
	if err := in.CheckBinary(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing binary accepted")
	}
}

func TestLimitedBuffer(t *testing.T) {
	var b limitedBuffer
	n, err := b.Write(make([]byte, maxOutputBytes+100))
	if err != nil || n != maxOutputBytes+100 || b.Len() != maxOutputBytes {
		t.Fatalf("n=%d len=%d err=%v", n, b.Len(), err)
	}
}
