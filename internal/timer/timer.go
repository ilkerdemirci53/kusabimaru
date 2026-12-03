// Package timer installs and removes the systemd service and timer that run
// "kusabi scan --notify" daily. systemctl is the only external command; it is
// run by absolute path with fixed arguments.
package timer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/securefile"
)

// Locations and names.
const (
	DefaultUnitDir = "/etc/systemd/system"
	UnitName       = "kusabi"
	ServiceFile    = UnitName + ".service"
	TimerFile      = UnitName + ".timer"
	SystemctlPath  = "/usr/bin/systemctl"

	maxUnitBytes   = 64 << 10
	maxOutputBytes = 16 << 10
	maxNextRunLen  = 64
)

// SafeBinaryPath keeps the binary path from injecting directives (newlines,
// spaces, specifiers) into the service file.
var SafeBinaryPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// ValidBinaryPath reports whether path may be written into ExecStart=.
func ValidBinaryPath(path string) bool {
	return SafeBinaryPath.MatchString(path) && !strings.Contains(path, "..") && filepath.Clean(path) == path
}

// Units are the contents of the service and the timer.
type Units struct {
	Service string
	Timer   string
}

// NewUnits returns the units for the binary at bin, which must pass
// ValidBinaryPath.
//
// Findings reach the user through deduplicated notifications, so the service
// only fails (exit 2) when the scan itself breaks; that is what OnFailure= and
// monitoring should alert on. Hardening notes, each needed by a check:
//   - HOME=/root: system services get no $HOME, without it ~/.kube/config is
//     never considered.
//   - ProtectHome=read-only, not "yes": /root/.kube/config must stay readable.
//   - CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE: reading /proc/<pid>/fd of other
//     users' processes (ptrace read access) to name listening processes.
//   - AF_UNIX (Docker socket), AF_INET/AF_INET6 (Kubernetes API, Slack, DNS).
//   - ProtectSystem=strict still allows connecting to the Docker socket and
//     reading /etc (k3s.yaml, UFW rules); StateDirectory= makes
//     /var/lib/kusabi writable for notification state and the login
//     summary (kusabi motd), the only paths the timer writes.
func NewUnits(bin string) (Units, error) {
	if !ValidBinaryPath(bin) {
		return Units{}, fmt.Errorf("unsafe binary path %q for a systemd unit", report.Sanitize(bin))
	}
	service := fmt.Sprintf(`[Unit]
Description=kusabimaru periodic server checks
Documentation=https://github.com/ilkerdemirci53/kusabimaru
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart=%s scan --notify
Environment=HOME=/root
StateDirectory=kusabi
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE
`, bin)

	timer := `[Unit]
Description=Run kusabimaru checks daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
`
	return Units{Service: service, Timer: timer}, nil
}

// Runner runs systemctl with the given arguments and returns its output.
type Runner interface {
	Systemctl(ctx context.Context, args ...string) (string, error)
}

// legacySystemctlPath is systemctl on Debian systems without merged /usr.
const legacySystemctlPath = "/bin/systemctl"

// ExecRunner runs systemctl by its fixed absolute path. Callers only pass
// fixed argument lists.
type ExecRunner struct{}

// Systemctl implements Runner.
func (ExecRunner) Systemctl(ctx context.Context, args ...string) (string, error) {
	path := SystemctlPath
	if _, err := os.Stat(path); err != nil {
		path = legacySystemctlPath
	}
	// #nosec G204 -- one of two fixed absolute paths; the arguments are constants of this package.
	cmd := exec.CommandContext(ctx, path, args...)
	var out limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	err := cmd.Run()
	text := strings.TrimSpace(report.Sanitize(out.String()))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, text)
		}
		return text, fmt.Errorf("systemctl %s: %w", strings.Join(args, " "), err)
	}
	return text, nil
}

// limitedBuffer keeps the first maxOutputBytes of command output.
type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxOutputBytes - b.Len(); room > 0 {
		b.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// State is how the installed units compare with the wanted ones.
type State int

// Unit states.
const (
	Absent State = iota
	Same
	Different
)

// Installer writes the units into UnitDir and drives systemctl.
type Installer struct {
	UnitDir  string
	OwnerUID int64
	Run      Runner
}

// Default returns the installer for /etc/systemd/system.
func Default() *Installer {
	return &Installer{UnitDir: DefaultUnitDir, OwnerUID: 0, Run: ExecRunner{}}
}

// ServicePath and TimerPath are the unit file locations.
func (in *Installer) ServicePath() string { return filepath.Join(in.UnitDir, ServiceFile) }

// TimerPath is the timer unit location.
func (in *Installer) TimerPath() string { return filepath.Join(in.UnitDir, TimerFile) }

// Installed returns the current units (empty when missing) and how they
// compare with want.
func (in *Installer) Installed(want Units) (Units, State, error) {
	var cur Units
	found := 0
	for _, f := range []struct {
		path string
		dst  *string
	}{{in.ServicePath(), &cur.Service}, {in.TimerPath(), &cur.Timer}} {
		data, err := readUnit(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Units{}, Absent, err
		}
		*f.dst = data
		found++
	}
	switch {
	case found == 0:
		return cur, Absent, nil
	case cur == want:
		return cur, Same, nil
	default:
		return cur, Different, nil
	}
}

func readUnit(path string) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxUnitBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxUnitBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", path, maxUnitBytes)
	}
	return string(data), nil
}

// CheckBinary refuses a binary that someone other than OwnerUID could
// replace: the timer runs it as root every day.
func (in *Installer) CheckBinary(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if uid, ok := securefile.Owner(fi); !ok || uid != in.OwnerUID {
			return fmt.Errorf("%s is not owned by uid %d: the timer would run a binary others can replace; install kusabi to /usr/local/bin first", p, in.OwnerUID)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is writable by group or others: the timer would run a binary others can replace", p)
		}
	}
	return nil
}

// Install writes both units (0644, atomically) and enables the timer. An
// update of existing units restarts the timer so the new schedule applies.
func (in *Installer) Install(ctx context.Context, u Units, update bool) error {
	dir := securefile.Dir{Path: in.UnitDir, OwnerUID: in.OwnerUID}
	if err := dir.WriteAtomic(ServiceFile, []byte(u.Service), 0o644); err != nil {
		return err
	}
	if err := dir.WriteAtomic(TimerFile, []byte(u.Timer), 0o644); err != nil {
		return err
	}
	if _, err := in.Run.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if _, err := in.Run.Systemctl(ctx, "enable", "--now", TimerFile); err != nil {
		return err
	}
	if update {
		if _, err := in.Run.Systemctl(ctx, "restart", TimerFile); err != nil {
			return err
		}
	}
	return nil
}

// Remove disables the timer, deletes both units and reloads systemd. A
// failing disable (e.g. the unit was never loaded) does not stop the removal;
// it is returned together with any later error.
func (in *Installer) Remove(ctx context.Context) error {
	var errs []error
	if _, err := in.Run.Systemctl(ctx, "disable", "--now", TimerFile); err != nil {
		errs = append(errs, err)
	}
	for _, p := range []string{in.TimerPath(), in.ServicePath()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if _, err := in.Run.Systemctl(ctx, "daemon-reload"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// NextRun is systemd's next elapse time of the timer, or "" if unknown.
func (in *Installer) NextRun(ctx context.Context) string {
	out, err := in.Run.Systemctl(ctx, "show", TimerFile, "--property=NextElapseUSecRealtime", "--value")
	out = strings.TrimSpace(report.Sanitize(out))
	if err != nil || out == "" || out == "n/a" || len(out) > maxNextRunLen {
		return ""
	}
	return out
}

// Diff is a minimal line diff of old and new ("-" removed, "+" added).
func Diff(oldText, newText string) string {
	a, b := strings.Split(oldText, "\n"), strings.Split(newText, "\n")
	// lcs[i][j] is the length of the longest common subsequence of a[i:], b[j:].
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j < len(b) && (i == len(a) || lcs[i][j+1] >= lcs[i+1][j]):
			out.WriteString("+" + report.Sanitize(b[j]) + "\n")
			j++
		default:
			out.WriteString("-" + report.Sanitize(a[i]) + "\n")
			i++
		}
	}
	return out.String()
}
