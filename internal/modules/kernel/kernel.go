// Package kernel reports a pending reboot: a newer kernel installed than the
// one running, or packages that asked for a restart. It only reads files.
package kernel

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const name = "kernel"

// RuleRebootRequired is the rule ID of the pending reboot finding.
const RuleRebootRequired = "kernel/reboot-required"

// Paths relative to the host root.
const (
	osReleasePath     = "proc/sys/kernel/osrelease"
	bootDir           = "boot"
	rebootFlagPath    = "var/run/reboot-required"
	rebootPkgsPath    = "var/run/reboot-required.pkgs"
	livepatchDir      = "sys/kernel/livepatch"
	k3sConfigDir      = "etc/rancher/k3s"
	maxSmallFileBytes = 4096
	maxPkgsFileBytes  = 64 << 10
	maxBootEntries    = 1024
	maxListedPackages = 10
	// HighAfter is how long a reboot may wait before it is rated high.
	HighAfter = 7 * 24 * time.Hour
)

// OKMessage is shown when no reboot is pending.
const OKMessage = "Running the latest installed kernel"

// Module implements module.Module.
type Module struct {
	// Now is the clock used to compute how long a reboot has been pending.
	Now func() time.Time
}

// New returns the kernel module.
func New() *Module { return &Module{Now: time.Now} }

// Name implements module.Module.
func (*Module) Name() string { return name }

// Description implements module.Module.
func (*Module) Description() string {
	return "Check whether a reboot is pending to run the latest installed kernel and updates"
}

// Ready implements module.Module.
func (*Module) Ready() bool { return true }

type state struct {
	running  string
	newest   string // newest installed kernel of the running flavor
	newestAt time.Time
	flagAt   time.Time // zero when /var/run/reboot-required is absent
	packages []string
	patches  []string // enabled live patches
	notes    []string
}

// Run implements module.Module.
func (m *Module) Run(_ context.Context, env *discovery.Env) (module.Result, error) {
	st := inspect(env.FS)
	f, ok := st.finding(m.Now(), hints(env))
	res := module.Result{Notes: st.notes, OK: OKMessage}
	if ok {
		res.Findings = []report.Finding{f}
	} else if st.newest == "" || st.running == "" {
		res.OK = "No reboot pending (no kernel version to compare)"
	}
	return res, nil
}

func inspect(fsys fs.FS) state {
	var st state
	running, err := readSmall(fsys, osReleasePath)
	switch {
	case err != nil:
		st.notes = append(st.notes, "Can't read the running kernel version; kernel versions were not compared.")
	case !validRelease(running):
		st.notes = append(st.notes, "The running kernel version has an unknown format; kernel versions were not compared.")
	default:
		st.running = running
	}
	if st.running != "" {
		newest, at, err := newestInstalled(fsys, flavor(st.running))
		switch {
		case err != nil:
			st.notes = append(st.notes, "Can't list installed kernels in /boot; kernel versions were not compared.")
		case newest == "":
			st.notes = append(st.notes, "No installed kernel found in /boot; kernel versions were not compared.")
		default:
			st.newest, st.newestAt = newest, at
		}
	}

	if fi, err := fs.Stat(fsys, rebootFlagPath); err == nil && fi.Mode().IsRegular() {
		st.flagAt = fi.ModTime()
		pkgs, err := readPackages(fsys)
		if err != nil {
			st.notes = append(st.notes, "Can't read the list of packages waiting for a reboot.")
		}
		st.packages = pkgs
	}
	st.patches = livePatches(fsys)
	return st
}

// newestInstalled returns the newest /boot/vmlinuz-<release> of the given
// flavor, or of any flavor if none matches.
func newestInstalled(fsys fs.FS, want string) (string, time.Time, error) {
	entries, err := fs.ReadDir(fsys, bootDir)
	if err != nil {
		return "", time.Time{}, err
	}
	if len(entries) > maxBootEntries {
		return "", time.Time{}, errors.New("too many files in /boot")
	}
	var best, bestAny string
	var bestAt, bestAnyAt time.Time
	for _, e := range entries {
		release, ok := strings.CutPrefix(e.Name(), "vmlinuz-")
		if !ok || !validRelease(release) || e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if bestAny == "" || compareVersions(release, bestAny) > 0 {
			bestAny, bestAnyAt = release, info.ModTime()
		}
		if flavor(release) == want && (best == "" || compareVersions(release, best) > 0) {
			best, bestAt = release, info.ModTime()
		}
	}
	if best == "" {
		return bestAny, bestAnyAt, nil
	}
	return best, bestAt, nil
}

// packagePattern is a Debian package name; other lines are ignored.
var packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)

func readPackages(fsys fs.FS) ([]string, error) {
	data, err := readLimited(fsys, rebootPkgsPath, maxPkgsFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if packagePattern.MatchString(p) && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// livePatches lists enabled patches under /sys/kernel/livepatch (Canonical
// Livepatch and kpatch both use it).
func livePatches(fsys fs.FS) []string {
	entries, err := fs.ReadDir(fsys, livepatchDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if len(out) == maxBootEntries {
			break
		}
		enabled, err := readSmall(fsys, livepatchDir+"/"+e.Name()+"/enabled")
		if err == nil && enabled == "1" {
			out = append(out, e.Name())
		}
	}
	return out
}

func patchKind(patches []string) string {
	kind := "Kernel live patching"
	for _, p := range patches {
		switch {
		case strings.HasPrefix(p, "lkp_"):
			return "Canonical Livepatch"
		case strings.HasPrefix(p, "kpatch"):
			kind = "kpatch"
		}
	}
	return kind
}

// hint is the environment-specific advice for the reboot.
type hint struct{ kubernetes, docker bool }

func hints(env *discovery.Env) hint {
	h := hint{docker: env.Docker != nil, kubernetes: env.Kubernetes != nil}
	if fi, err := fs.Stat(env.FS, k3sConfigDir); err == nil && fi.IsDir() {
		h.kubernetes = true
	}
	return h
}

func (st state) finding(now time.Time, h hint) (report.Finding, bool) {
	kernelPending := st.running != "" && st.newest != "" && compareVersions(st.newest, st.running) > 0
	if !kernelPending && st.flagAt.IsZero() {
		return report.Finding{}, false
	}

	since := st.flagAt
	if since.IsZero() {
		since = st.newestAt
	}
	var age time.Duration
	if !since.IsZero() {
		age = max(now.Sub(since), 0)
	}
	sev := report.SeverityMedium
	if age >= HighAfter {
		sev = report.SeverityHigh
	}

	var why []string
	source := "pending updates"
	if kernelPending {
		source = "kernel " + short(st.running) + " → " + short(st.newest)
		why = append(why, fmt.Sprintf("This host runs kernel %s, but %s is installed and will only be used after a reboot.", st.running, st.newest))
	} else if st.running != "" {
		why = append(why, fmt.Sprintf("The running kernel %s is the newest installed, but updated packages asked for a reboot.", st.running))
	}
	if !since.IsZero() {
		why = append(why, "The reboot has been pending for "+duration(age)+".")
	}
	if len(st.packages) > 0 {
		why = append(why, "Packages waiting for the reboot: "+listPackages(st.packages)+".")
	}
	if len(st.patches) > 0 {
		sev--
		why = append(why, patchKind(st.patches)+" is active, so some kernel security fixes are already applied without a reboot and the severity is one level lower. Live patches don't cover every fix, and updated libraries still need a restart.")
	}

	fix := "Reboot during a maintenance window: sudo reboot."
	if h.kubernetes {
		fix += " This is a Kubernetes node: drain it first (kubectl drain <node> --ignore-daemonsets --delete-emptydir-data) and uncordon it afterwards (kubectl uncordon <node>)."
	}
	if h.docker {
		fix += " Check that your containers have a restart policy (restart: unless-stopped or always) so they come back after the reboot."
	}

	return report.Finding{
		Module:      name,
		Rule:        RuleRebootRequired,
		Severity:    sev,
		Title:       "A reboot is required to apply installed updates",
		Risk:        "Kernel and core library updates, security fixes included, only take effect after a reboot; until then the host keeps running the old, possibly vulnerable code.",
		Why:         strings.Join(why, " "),
		Resource:    "host",
		Remediation: fix,
		Summary: report.Summary{
			Key:      "reboot",
			Name:     "Reboot required",
			Source:   source,
			Location: "waiting " + duration(age),
			FixTopic: "Reboot",
			Fix:      "Reboot during a maintenance window",
		},
	}, true
}

func listPackages(pkgs []string) string {
	if len(pkgs) <= maxListedPackages {
		return strings.Join(pkgs, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(pkgs[:maxListedPackages], ", "), len(pkgs)-maxListedPackages)
}

// duration is a coarse, human-readable age: "<1 day", "1 day", "19 days".
func duration(d time.Duration) string {
	days := int(d / (24 * time.Hour))
	switch days {
	case 0:
		return "<1 day"
	case 1:
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}

func readSmall(fsys fs.FS, path string) (string, error) {
	data, err := readLimited(fsys, path, maxSmallFileBytes)
	return strings.TrimSpace(string(data)), err
}

// readLimited reads a file but refuses anything larger than limit.
func readLimited(fsys fs.FS, path string, limit int64) ([]byte, error) {
	f, err := fsys.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, limit)
	}
	return data, nil
}
