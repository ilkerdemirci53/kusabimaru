package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newVersionCommand(cfg Config, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information and whether a newer release exists",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b := cfg.Build
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "kusabi %s (commit %s, built %s)\n",
				report.Sanitize(b.Version), report.Sanitize(b.Commit), report.Sanitize(b.Date)); err != nil {
				return err
			}
			// Unlike other commands, version waits for the (2s-bounded) check.
			// Any failure is silent and never changes the exit code.
			if !updateCheckAllowed(cmd, cfg, flags) {
				return nil
			}
			if r, err := cfg.Updates.Check(cmd.Context()); err == nil {
				color := colorEnabled(cfg.Stderr, cfg.Getenv, cfg.isTerminal)
				if r.Newer {
					writeUpdateNotice(cfg.Stderr, r, color)
				} else {
					writeUpToDate(cfg.Stderr, r, color)
				}
			}
			return nil
		},
	}
}
