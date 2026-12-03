package kernel

import (
	"bytes"
	"context"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/*.golden")

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func daysAgo(d int) time.Time { return now.Add(-time.Duration(d) * 24 * time.Hour) }

// host builds a filesystem with the given running kernel and installed
// kernels (release → days since installation).
func host(running string, installed map[string]int) fstest.MapFS {
	fsys := fstest.MapFS{"boot/config-6.8.0-45-generic": {Data: []byte("x")}, "boot/vmlinuz": {Data: []byte("link")}}
	if running != "" {
		fsys[osReleasePath] = &fstest.MapFile{Data: []byte(running + "\n")}
	}
	for r, d := range installed {
		fsys["boot/vmlinuz-"+r] = &fstest.MapFile{Data: []byte("x"), ModTime: daysAgo(d)}
	}
	return fsys
}

func withFlag(fsys fstest.MapFS, days int, pkgs ...string) fstest.MapFS {
	fsys[rebootFlagPath] = &fstest.MapFile{Data: []byte("*** System restart required ***\n"), ModTime: daysAgo(days)}
	if pkgs != nil {
		fsys[rebootPkgsPath] = &fstest.MapFile{Data: []byte(strings.Join(pkgs, "\n") + "\n")}
	}
	return fsys
}

func withLivepatch(fsys fstest.MapFS, patches map[string]string) fstest.MapFS {
	for p, enabled := range patches {
		fsys[livepatchDir+"/"+p+"/enabled"] = &fstest.MapFile{Data: []byte(enabled + "\n")}
	}
	return fsys
}

func run(t *testing.T, env *discovery.Env) ([]report.Finding, []string, string) {
	t.Helper()
	m := New()
	m.Now = func() time.Time { return now }
	res, err := m.Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	return res.Findings, res.Notes, res.OK
}

func TestRun(t *testing.T) {
	type want struct {
		finding  bool
		severity report.Severity
		source   string
		location string
		why      []string
		notWhy   []string
		notes    []string
		ok       string
	}
	tests := []struct {
		name string
		fsys fstest.MapFS
		want want
	}{
		{name: "up to date",
			fsys: host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 30, "6.8.0-31-generic": 90}),
			want: want{ok: OKMessage}},
		{name: "newer kernel installed recently",
			fsys: host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 2, "6.8.0-31-generic": 90}),
			want: want{finding: true, severity: report.SeverityMedium, source: "kernel 6.8.0-31 → 6.8.0-45", location: "waiting 2 days",
				why: []string{"runs kernel 6.8.0-31-generic, but 6.8.0-45-generic is installed"}}},
		{name: "reboot flag age wins over the kernel file",
			fsys: withFlag(host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 2}), 19),
			want: want{finding: true, severity: report.SeverityHigh, location: "waiting 19 days"}},
		{name: "exactly seven days is high",
			fsys: host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 7}),
			want: want{finding: true, severity: report.SeverityHigh, location: "waiting 7 days"}},
		{name: "packages only",
			fsys: withFlag(host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 30}), 0, "libc6", "dbus", "libc6"),
			want: want{finding: true, severity: report.SeverityMedium, source: "pending updates", location: "waiting <1 day",
				why: []string{"newest installed, but updated packages asked for a reboot", "Packages waiting for the reboot: libc6, dbus."}}},
		{name: "package list is capped and junk dropped",
			fsys: withFlag(host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 1}), 1,
				"p01", "p02", "p03", "p04", "p05", "\x1b[31mevil", "p06", "p07", "p08", "p09", "p10", "p11", "p12"),
			want: want{finding: true, why: []string{"p01, p02, p03, p04, p05, p06, p07, p08, p09, p10 (+2 more)."}, notWhy: []string{"evil"}}},
		{name: "numeric ordering (100 > 99)",
			fsys: host("6.8.0-99-generic", map[string]int{"6.8.0-100-generic": 1, "6.8.0-99-generic": 20}),
			want: want{finding: true, source: "kernel 6.8.0-99 → 6.8.0-100"}},
		{name: "other flavors are not the next boot",
			fsys: host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 3, "6.11.0-9-lowlatency": 1}),
			want: want{ok: OKMessage}},
		{name: "running kernel newer than installed ones",
			fsys: host("6.8.0-50-generic", map[string]int{"6.8.0-45-generic": 3}),
			want: want{ok: OKMessage}},
		{name: "livepatch lowers severity",
			fsys: withLivepatch(host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 30}), map[string]string{"lkp_Ubuntu_6_8_0_31_generic_120": "1"}),
			want: want{finding: true, severity: report.SeverityMedium, why: []string{"Canonical Livepatch is active"}}},
		{name: "kpatch lowers severity",
			fsys: withLivepatch(host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 1}), map[string]string{"kpatch_cve_fix": "1"}),
			want: want{finding: true, severity: report.SeverityLow, why: []string{"kpatch is active"}}},
		{name: "disabled live patch is ignored",
			fsys: withLivepatch(host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 30}), map[string]string{"kpatch_old": "0"}),
			want: want{finding: true, severity: report.SeverityHigh, notWhy: []string{"active"}}},
		{name: "no /proc",
			fsys: host("", map[string]int{"6.8.0-45-generic": 3}),
			want: want{notes: []string{"Can't read the running kernel version; kernel versions were not compared."},
				ok: "No reboot pending (no kernel version to compare)"}},
		{name: "garbage version",
			fsys: host("6.8.0-45-generic; rm -rf /", map[string]int{"6.8.0-45-generic": 3}),
			want: want{notes: []string{"The running kernel version has an unknown format; kernel versions were not compared."},
				ok: "No reboot pending (no kernel version to compare)"}},
		{name: "empty /boot (containers, WSL)",
			fsys: host("6.6.87.2-microsoft-standard-WSL2", nil),
			want: want{notes: []string{"No installed kernel found in /boot; kernel versions were not compared."},
				ok: "No reboot pending (no kernel version to compare)"}},
		{name: "flag without /proc still reports",
			fsys: withFlag(host("", nil), 8),
			want: want{finding: true, severity: report.SeverityHigh, source: "pending updates", location: "waiting 8 days",
				notes: []string{"Can't read the running kernel version; kernel versions were not compared."}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, notes, ok := run(t, &discovery.Env{FS: tt.fsys})
			if !slices.Equal(notes, tt.want.notes) {
				t.Errorf("notes = %q, want %q", notes, tt.want.notes)
			}
			if !tt.want.finding {
				if len(findings) != 0 {
					t.Fatalf("unexpected finding: %+v", findings[0])
				}
				if ok != tt.want.ok {
					t.Errorf("OK = %q, want %q", ok, tt.want.ok)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("findings = %d, want 1", len(findings))
			}
			f := findings[0]
			if f.Rule != RuleRebootRequired || f.Resource != "host" || f.Title != "A reboot is required to apply installed updates" {
				t.Errorf("identity changed: %q %q %q", f.Rule, f.Resource, f.Title)
			}
			if tt.want.severity != 0 && f.Severity != tt.want.severity {
				t.Errorf("severity = %s, want %s", f.Severity, tt.want.severity)
			}
			if tt.want.source != "" && f.Summary.Source != tt.want.source {
				t.Errorf("source = %q, want %q", f.Summary.Source, tt.want.source)
			}
			if tt.want.location != "" && f.Summary.Location != tt.want.location {
				t.Errorf("location = %q, want %q", f.Summary.Location, tt.want.location)
			}
			for _, w := range tt.want.why {
				if !strings.Contains(f.Why, w) {
					t.Errorf("why %q lacks %q", f.Why, w)
				}
			}
			for _, w := range tt.want.notWhy {
				if strings.Contains(f.Why, w) {
					t.Errorf("why %q contains %q", f.Why, w)
				}
			}
		})
	}
}

func TestOversizedFilesAreRejected(t *testing.T) {
	fsys := withFlag(host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 3}), 3)
	fsys[rebootPkgsPath] = &fstest.MapFile{Data: bytes.Repeat([]byte("libc6\n"), maxPkgsFileBytes)}
	fsys[osReleasePath] = &fstest.MapFile{Data: bytes.Repeat([]byte("6"), maxSmallFileBytes+1)}
	findings, notes, _ := run(t, &discovery.Env{FS: fsys})
	if len(findings) != 1 || strings.Contains(findings[0].Why, "libc6") {
		t.Fatalf("findings = %+v", findings)
	}
	want := []string{
		"Can't read the running kernel version; kernel versions were not compared.",
		"Can't read the list of packages waiting for a reboot.",
	}
	if !slices.Equal(notes, want) {
		t.Fatalf("notes = %q", notes)
	}
}

func TestFixHints(t *testing.T) {
	fsys := host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 1})
	findings, _, _ := run(t, &discovery.Env{FS: fsys})
	if fix := findings[0].Remediation; fix != "Reboot during a maintenance window: sudo reboot." {
		t.Fatalf("plain fix = %q", fix)
	}
	fsys["etc/rancher/k3s/k3s.yaml"] = &fstest.MapFile{Data: []byte("x")}
	findings, _, _ = run(t, &discovery.Env{FS: fsys, Docker: fakeDocker{}})
	fix := findings[0].Remediation
	for _, w := range []string{"sudo reboot", "kubectl drain", "kubectl uncordon", "restart policy"} {
		if !strings.Contains(fix, w) {
			t.Errorf("fix %q lacks %q", fix, w)
		}
	}
}

type fakeDocker struct{}

func (fakeDocker) Containers(_ context.Context) ([]discovery.Container, error) { return nil, nil }

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"6.8.0-45-generic", "6.8.0-31-generic", 1},
		{"6.8.0-100-generic", "6.8.0-99-generic", 1},
		{"6.8.0-45-generic", "6.8.0-45-generic", 0},
		{"6.1.0-26-amd64", "6.1.0-28-amd64", -1},
		{"6.11.0-9-generic", "6.8.0-45-generic", 1},
		{"5.15.0-1050-aws", "5.15.0-1049-aws", 1},
		{"6.8.0~rc1", "6.8.0", -1},
		{"6.8.0", "6.8.0a", -1},
		{"6.8.0a", "6.8.0+", -1},
		{"1.00000000000000000000000002", "1.1", 1},
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.want {
			t.Errorf("compare(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := compareVersions(tt.b, tt.a); got != -tt.want {
			t.Errorf("compare(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func TestValidRelease(t *testing.T) {
	for r, want := range map[string]bool{
		"6.8.0-45-generic":              true,
		"6.1.0-26-cloud-amd64":          true,
		"5.15.0-1050-aws":               true,
		"6.8":                           true,
		"":                              false,
		"6":                             false,
		"6.8.0 -45":                     false,
		"6.8.0-45-generic\n":            false,
		"../../etc/passwd":              false,
		strings.Repeat("6.", 100) + "0": false,
	} {
		if validRelease(r) != want {
			t.Errorf("validRelease(%q) = %v", r, !want)
		}
	}
}

func TestGolden(t *testing.T) {
	fsys := withFlag(host("6.8.0-31-generic", map[string]int{"6.8.0-45-generic": 25, "6.8.0-31-generic": 120}), 19,
		"linux-image-6.8.0-45-generic", "linux-base", "libc6", "dbus", "systemd", "openssl", "libssl3t64",
		"udev", "linux-firmware", "containerd", "runc", "docker-ce")
	findings, notes, ok := run(t, &discovery.Env{FS: fsys, Docker: fakeDocker{}})
	upToDate, _, upOK := run(t, &discovery.Env{FS: host("6.8.0-45-generic", map[string]int{"6.8.0-45-generic": 3})})
	tests := []struct {
		file string
		sec  report.Section
		opts report.Options
	}{
		{"pending.golden", report.Section{Module: name, Findings: findings, Notes: notes, OK: ok}, report.Options{Width: 100}},
		{"pending_details.golden", report.Section{Module: name, Findings: findings, Notes: notes, OK: ok}, report.Options{Width: 100, Details: true}},
		{"uptodate.golden", report.Section{Module: name, Findings: upToDate, OK: upOK}, report.Options{Width: 100}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			var buf bytes.Buffer
			r := report.Report{Command: "kernel", Host: "vps1", Sections: []report.Section{tt.sec}}
			if err := report.Render(&buf, report.FormatTable, r, tt.opts); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", tt.file)
			if *updateGolden {
				if err := os.MkdirAll("testdata", 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := fs.ReadFile(os.DirFS("testdata"), tt.file)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/modules/kernel -run TestGolden -update)", err)
			}
			if !bytes.Equal(buf.Bytes(), want) {
				t.Fatalf("output differs from %s:\n--- got\n%s\n--- want\n%s", path, buf.String(), want)
			}
		})
	}
}
