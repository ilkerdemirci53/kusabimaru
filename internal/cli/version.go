package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newVersionCommand(cfg Config) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b := cfg.Build
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "kusabi %s (commit %s, built %s)\n",
				report.Sanitize(b.Version), report.Sanitize(b.Commit), report.Sanitize(b.Date))
			return err
		},
	}
}
