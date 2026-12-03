package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
)

const defaultBinaryPath = "/usr/local/bin/kusabi"

func newInstallTimerCommand(cfg Config) *cobra.Command {
	var dryRun, yes, remove bool
	cmd := &cobra.Command{
		Use:   "install-timer",
		Short: "Install the systemd timer that runs 'kusabi scan --notify' daily",
		Long: "Writes " + timer.ServiceFile + " and " + timer.TimerFile + " to " + timer.DefaultUnitDir + " (mode 0644) and runs\n" +
			"'systemctl daemon-reload' and 'systemctl enable --now " + timer.TimerFile + "'. It shows what it will do and asks first\n" +
			"(--yes skips the question); --dry-run only prints the units. Existing units that differ are shown as a diff.\n" +
			"Use --remove to disable the timer and delete the units.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			switch {
			case dryRun && remove:
				_, err := fmt.Fprintf(out, "# Dry run: nothing has been changed.\n# kusabi would run 'systemctl disable --now %s', delete %s and %s\n# and run 'systemctl daemon-reload'.\n",
					timer.TimerFile, filepath.Join(cfg.unitDir(), timer.ServiceFile), filepath.Join(cfg.unitDir(), timer.TimerFile))
				return err
			case dryRun:
				return writeTimerPlan(out, cfg.unitDir(), binaryPath(cfg.Executable))
			case remove:
				_, err := removeTimer(cmd.Context(), cfg, yes)
				return err
			}
			return installTimer(cmd.Context(), cfg, yes)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&dryRun, "dry-run", false, "only print the units and commands; change nothing")
	f.BoolVar(&yes, "yes", false, "do not ask for confirmation")
	f.BoolVar(&remove, "remove", false, "disable the timer and delete the units")
	return cmd
}

func (cfg Config) timer() (*timer.Installer, error) {
	if cfg.Timer == nil {
		return nil, errors.New("systemd timers are not available")
	}
	return cfg.Timer, nil
}

func (cfg Config) unitDir() string {
	if cfg.Timer == nil {
		return timer.DefaultUnitDir
	}
	return cfg.Timer.UnitDir
}

// binaryPath is the binary shown in the dry run; unusable paths fall back to
// the default install location.
func binaryPath(executable func() (string, error)) string {
	if executable == nil {
		return defaultBinaryPath
	}
	p, err := executable()
	if err != nil {
		return defaultBinaryPath
	}
	if p = filepath.Clean(p); !timer.ValidBinaryPath(p) {
		return defaultBinaryPath
	}
	return p
}

// installedBinary is the running binary, which the timer will execute. Unlike
// the dry run it never falls back to another path.
func installedBinary(cfg Config) (string, error) {
	if cfg.Executable == nil {
		return "", errors.New("cannot determine the kusabi binary")
	}
	p, err := cfg.Executable()
	if err != nil {
		return "", fmt.Errorf("cannot determine the kusabi binary: %w", err)
	}
	if p = filepath.Clean(p); !timer.ValidBinaryPath(p) {
		return "", fmt.Errorf("the binary path %q cannot be used in a systemd unit (only letters, digits and . _ - /); install kusabi to %s",
			report.Sanitize(p), defaultBinaryPath)
	}
	return p, nil
}

// timerPlan is what installing the timer would change.
type timerPlan struct {
	in    *timer.Installer
	units timer.Units
	state timer.State
	// text describes the change (diff of differing units, files, commands).
	text string
}

// planTimer checks the binary and compares the wanted units with the
// installed ones. It changes nothing.
func planTimer(cfg Config) (timerPlan, error) {
	in, err := cfg.timer()
	if err != nil {
		return timerPlan{}, err
	}
	if err := requireRoot(cfg, "writes "+in.ServicePath()+" and "+in.TimerPath()); err != nil {
		return timerPlan{}, err
	}
	bin, err := installedBinary(cfg)
	if err != nil {
		return timerPlan{}, err
	}
	if err := in.CheckBinary(bin); err != nil {
		return timerPlan{}, err
	}
	units, err := timer.NewUnits(bin)
	if err != nil {
		return timerPlan{}, err
	}
	cur, state, err := in.Installed(units)
	if err != nil {
		return timerPlan{}, err
	}

	var b strings.Builder
	if state == timer.Different {
		b.WriteString("The installed units differ from what this kusabi would write:\n")
		for _, f := range []struct{ path, old, new string }{
			{in.ServicePath(), cur.Service, units.Service},
			{in.TimerPath(), cur.Timer, units.Timer},
		} {
			if f.old != f.new {
				fmt.Fprintf(&b, "--- %s\n%s", f.path, timer.Diff(f.old, f.new))
			}
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "kusabi will write %s and %s (mode 0644) and run:\n  systemctl daemon-reload\n  systemctl enable --now %s\n",
		in.ServicePath(), in.TimerPath(), timer.TimerFile)
	if state == timer.Different {
		fmt.Fprintf(&b, "  systemctl restart %s\n", timer.TimerFile)
	}
	fmt.Fprintf(&b, "The service runs '%s scan --notify' daily as root with systemd hardening\n"+
		"(full units: kusabi install-timer --dry-run).\n", bin)
	return timerPlan{in: in, units: units, state: state, text: b.String()}, nil
}

// apply installs the planned units and returns a one-line status.
func (p timerPlan) apply(ctx context.Context, cfg Config) (string, error) {
	if err := p.in.Install(ctx, p.units, p.state == timer.Different); err != nil {
		return "", err
	}
	next := nextRun(ctx, p.in)
	out := cfg.Stdout
	_, err := fmt.Fprintln(out, cfg.style(out).Success("Daily timer installed.")+" Next run: "+next+".")
	return "enabled (next run: " + next + ")", err
}

// installTimer installs or updates the units after confirmation.
func installTimer(ctx context.Context, cfg Config, yes bool) error {
	plan, err := planTimer(cfg)
	if err != nil {
		return err
	}
	out := cfg.Stdout
	if plan.state == timer.Same {
		_, err := fmt.Fprintln(out, "The daily timer is already installed (next run: "+nextRun(ctx, plan.in)+").")
		return err
	}
	_, _ = io.WriteString(cfg.Stderr, plan.text)
	question := "Install the daily timer?"
	if plan.state == timer.Different {
		question = "Replace the installed units?"
	}
	ok, err := cfg.confirmAction(question, yes)
	if err != nil {
		return err
	}
	if !ok {
		_, err := fmt.Fprintln(out, "Nothing changed.")
		return err
	}
	_, err = plan.apply(ctx, cfg)
	return err
}

func nextRun(ctx context.Context, in *timer.Installer) string {
	if next := in.NextRun(ctx); next != "" {
		return next
	}
	return "unknown, see systemctl list-timers " + timer.TimerFile
}

// removeTimer disables the timer and deletes the units after confirmation.
func removeTimer(ctx context.Context, cfg Config, yes bool) (string, error) {
	in, err := cfg.timer()
	if err != nil {
		return "", err
	}
	if err := requireRoot(cfg, "removes "+in.ServicePath()+" and "+in.TimerPath()); err != nil {
		return "", err
	}
	out := cfg.Stdout
	if _, state, err := in.Installed(timer.Units{}); err != nil {
		return "", err
	} else if state == timer.Absent {
		_, err := fmt.Fprintln(out, "The daily timer is not installed; nothing to remove.")
		return "not installed", err
	}
	_, _ = fmt.Fprintf(cfg.Stderr, "kusabi will run 'systemctl disable --now %s', delete %s and %s and run 'systemctl daemon-reload'.\n",
		timer.TimerFile, in.ServicePath(), in.TimerPath())
	ok, err := cfg.confirmAction("Remove the daily timer?", yes)
	if err != nil {
		return "", err
	}
	if !ok {
		_, err := fmt.Fprintln(out, "Nothing changed.")
		return "not changed", err
	}
	if err := in.Remove(ctx); err != nil {
		return "", err
	}
	_, err = fmt.Fprintln(out, cfg.style(out).Success("Daily timer removed."))
	return "removed", err
}

// writeTimerPlan prints the units without changing anything.
func writeTimerPlan(w io.Writer, dir, bin string) error {
	units, err := timer.NewUnits(bin)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, `# Dry run: nothing has been written to disk.
# kusabi would install the following files (mode 0644) and run:
#   systemctl daemon-reload && systemctl enable --now %[1]s

# %[2]s
%[3]s
# %[4]s
%[5]s
# Optional: to receive notifications from the timer, run e.g. 'sudo kusabi notify slack'.
`, timer.TimerFile, filepath.Join(dir, timer.ServiceFile), units.Service, filepath.Join(dir, timer.TimerFile), units.Timer)
	return err
}
