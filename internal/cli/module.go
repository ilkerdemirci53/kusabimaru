package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newModuleCommand(m module.Module, cfg Config, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   m.Name(),
		Short: m.Description(),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runModules(cmd.Context(), m.Name(), []module.Module{m}, cfg, flags, nil)
		},
	}
}

// runModules runs mods one after another against a single discovery and
// renders one combined report. A failing or panicking module does not stop
// the others. Exit code: 2 if any module failed, else 1 if a finding reaches
// --fail-on, else 0. Notification problems never change the exit code.
func runModules(ctx context.Context, command string, mods []module.Module, cfg Config, flags *globalFlags, notifyOpts *notifyOptions) error {
	format, err := report.ParseFormat(flags.output)
	if err != nil {
		return err
	}
	threshold, failEnabled, err := parseFailOn(flags.failOn)
	if err != nil {
		return err
	}
	if flags.dockerSocket != "" {
		if err := discovery.ValidateSocketPath(flags.dockerSocket); err != nil {
			return fmt.Errorf("--docker-socket: %w", err)
		}
	}

	run, err := collect(ctx, cfg, flags, mods)
	if err != nil {
		return err
	}
	rep := report.Report{Command: command, Host: cfg.hostname(), ShowSections: command == "scan", Sections: run.sections}
	notes := slices.Concat(run.warnings, cfg.applyAcceptances(rep.Sections, run.complete))
	// In the terminal report warnings are notes printed once; machine-readable
	// output must stay clean, so they go to stderr instead.
	if format == report.FormatTable {
		rep.Notes = notes
	} else {
		cfg.warn(notes...)
	}
	runErrs := run.errs
	findings := rep.Findings()

	opts := report.Options{
		Color:       format == report.FormatTable && colorEnabled(cfg.Stdout, cfg.Getenv, cfg.isTerminal),
		ToolVersion: cfg.Build.Version,
		Width:       cfg.width(cfg.Stdout),
		// A placeholder module run on its own must still say it is not implemented.
		ShowAll: flags.all || (len(mods) == 1 && !mods[0].Ready()),
		Details: flags.details,
		// Reachability hints are for a person at a terminal, not for logs
		// such as the timer's journal.
		HideVerify: notifyOpts != nil || !cfg.isTerminal(cfg.Stdout),
	}
	if err := report.Render(cfg.Stdout, format, rep, opts); err != nil {
		return fmt.Errorf("render: %w", err)
	}

	if notifyOpts != nil {
		sendNotifications(ctx, cfg, findings, notifyOpts.threshold, len(runErrs) == 0)
		writeMOTD(cfg, findings)
	}

	if len(runErrs) > 0 {
		return &ExitError{Code: ExitFailure, Err: errors.Join(runErrs...)}
	}
	if failEnabled && report.AnyAtLeast(findings, threshold) {
		return &ExitError{Code: ExitFindings}
	}
	return nil
}

// moduleRun is the raw outcome of running modules.
type moduleRun struct {
	sections []report.Section
	// complete holds the modules that ran without error.
	complete map[string]bool
	warnings []string
	errs     []error
}

// collect runs mods one after another against a single discovery.
func collect(ctx context.Context, cfg Config, flags *globalFlags, mods []module.Module) (moduleRun, error) {
	env, err := cfg.Discover(ctx, discovery.Options{DockerSocket: flags.dockerSocket})
	if err != nil {
		return moduleRun{}, fmt.Errorf("discovery: %w", err)
	}
	defer func() { _ = env.Close() }()

	run := moduleRun{complete: map[string]bool{}, warnings: env.Warnings}
	for _, m := range mods {
		res, err := runOne(ctx, m, env)
		// Cloned: acceptances are applied in place and must not leak into
		// data the module keeps.
		run.sections = append(run.sections, report.Section{Module: m.Name(), Findings: slices.Clone(res.Findings), Notes: res.Notes, VerifyNotes: res.VerifyNotes, OK: res.OK})
		if err != nil {
			run.errs = append(run.errs, fmt.Errorf("%s: %w", m.Name(), err))
		} else {
			run.complete[m.Name()] = true
		}
	}
	return run, nil
}

// applyAcceptances marks accepted findings in place and returns notes about
// the accepted risks. Problems with the file never hide findings: without a
// usable file every finding stays open.
func (cfg Config) applyAcceptances(sections []report.Section, complete map[string]bool) []string {
	if cfg.Accepts == nil {
		return nil
	}
	now := cfg.now()
	entries, warnings, err := cfg.Accepts.Load(now)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return []string{"Not running as root: accepted risks in " + cfg.Accepts.Path() + " are not applied."}
	case err != nil:
		return []string{fmt.Sprintf("Accepted risks are not applied: %v", err)}
	}
	return append(warnings, accept.Apply(sections, entries, func(m string) bool { return complete[m] }, now)...)
}

func (cfg Config) now() time.Time {
	if cfg.Now != nil {
		return cfg.Now()
	}
	return time.Now()
}

// runOne turns a module panic into an error so one buggy module cannot take
// down a whole scan.
func runOne(ctx context.Context, m module.Module, env *discovery.Env) (res module.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			res, err = module.Result{}, fmt.Errorf("module panicked: %v", r)
		}
	}()
	return m.Run(ctx, env)
}

func parseFailOn(value string) (report.Severity, bool, error) {
	if strings.EqualFold(value, "none") {
		return 0, false, nil
	}
	s, err := report.ParseSeverity(value)
	if err != nil {
		return 0, false, fmt.Errorf("--fail-on: %w", err)
	}
	return s, true, nil
}

// colorEnabled follows https://no-color.org and only colors terminals.
func colorEnabled(w io.Writer, getenv func(string) string, isTerminal func(io.Writer) bool) bool {
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return false
	}
	return isTerminal(w)
}

// style returns the shared palette, colored only if w is a color terminal.
func (cfg Config) style(w io.Writer) report.Style {
	return report.NewStyle(colorEnabled(w, cfg.Getenv, cfg.isTerminal))
}

// warn prints one "! message" line per warning to stderr.
func (cfg Config) warn(msgs ...string) {
	st := cfg.style(cfg.Stderr)
	for _, m := range msgs {
		_, _ = fmt.Fprintln(cfg.Stderr, st.Warning(report.Sanitize(m)))
	}
}

func (cfg Config) hostname() string {
	if cfg.Hostname == nil {
		return ""
	}
	h, err := cfg.Hostname()
	if err != nil {
		return ""
	}
	return h
}

const maxWidth = 500

// width is the terminal width of w, then $COLUMNS, then 0 (the renderer's
// default).
func (cfg Config) width(w io.Writer) int {
	if cfg.TerminalWidth != nil {
		return cfg.TerminalWidth(w)
	}
	if f, ok := w.(*os.File); ok && cfg.isTerminal(w) {
		// #nosec G115 -- file descriptors fit in an int.
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			return min(cols, maxWidth)
		}
	}
	if cols, err := strconv.Atoi(cfg.Getenv("COLUMNS")); err == nil && cols > 0 {
		return min(cols, maxWidth)
	}
	return 0
}
