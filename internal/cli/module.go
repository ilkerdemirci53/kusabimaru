package cli

import (
	"context"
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
			return runModule(cmd.Context(), m, cfg, flags)
		},
	}
}

func runModule(ctx context.Context, m module.Module, cfg Config, flags *globalFlags) error {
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

	findings, runErr := m.Run(ctx, env)
	report.Sort(findings)
	opts := report.Options{
		Color:       format == report.FormatTable && colorEnabled(cfg.Stdout, cfg.Getenv),
		ToolVersion: cfg.Build.Version,
	}
	if err := report.Render(cfg.Stdout, format, findings, opts); err != nil {
		return fmt.Errorf("render: %w", err)
	}

	if runErr != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("%s: %w", m.Name(), runErr)}
	}
	if failEnabled && report.AnyAtLeast(findings, threshold) {
		return &ExitError{Code: ExitFindings}
	}
	return nil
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
