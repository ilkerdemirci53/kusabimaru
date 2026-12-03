package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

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
			return runModules(cmd.Context(), []module.Module{m}, cfg, flags, nil)
		},
	}
}

// runModules runs mods one after another against a single discovery and
// renders one combined report. A failing or panicking module does not stop
// the others. Exit code: 2 if any module failed, else 1 if a finding reaches
// --fail-on, else 0. Notification problems never change the exit code.
func runModules(ctx context.Context, mods []module.Module, cfg Config, flags *globalFlags, notifyOpts *notifyOptions) error {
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

	env, err := cfg.Discover(ctx, discovery.Options{DockerSocket: flags.dockerSocket})
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	defer func() { _ = env.Close() }()
	for _, w := range env.Warnings {
		_, _ = fmt.Fprintln(cfg.Stderr, "Warning:", report.Sanitize(w))
	}

	var findings []report.Finding
	var runErrs []error
	for _, m := range mods {
		fs, err := runOne(ctx, m, env)
		findings = append(findings, fs...)
		if err != nil {
			runErrs = append(runErrs, fmt.Errorf("%s: %w", m.Name(), err))
		}
	}
	report.Sort(findings)

	opts := report.Options{
		Color:       format == report.FormatTable && colorEnabled(cfg.Stdout, cfg.Getenv),
		ToolVersion: cfg.Build.Version,
	}
	if err := report.Render(cfg.Stdout, format, findings, opts); err != nil {
		return fmt.Errorf("render: %w", err)
	}

	if notifyOpts != nil {
		sendNotifications(ctx, cfg, findings, notifyOpts.threshold, len(runErrs) == 0)
	}

	if len(runErrs) > 0 {
		return &ExitError{Code: ExitFailure, Err: errors.Join(runErrs...)}
	}
	if failEnabled && report.AnyAtLeast(findings, threshold) {
		return &ExitError{Code: ExitFindings}
	}
	return nil
}

// runOne turns a module panic into an error so one buggy module cannot take
// down a whole scan.
func runOne(ctx context.Context, m module.Module, env *discovery.Env) (findings []report.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			findings, err = nil, fmt.Errorf("module panicked: %v", r)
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
func colorEnabled(w io.Writer, getenv func(string) string) bool {
	if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
