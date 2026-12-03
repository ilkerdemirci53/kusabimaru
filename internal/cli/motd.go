package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newMOTDCommand(cfg Config) *cobra.Command {
	store := cfg.MOTD
	if store == nil {
		store = motd.DefaultStore()
	}
	cmd := &cobra.Command{
		Use:   "motd",
		Short: "Show a short kusabi summary at SSH login (optional, off by default)",
		Long: "Adds a login (MOTD) summary such as:\n\n" +
			"  ⚔ kusabi: 2 critical, 5 high · reboot required (kernel 6.8.0-45, waiting 19 days)\n" +
			"    Run: sudo kusabi scan\n\n" +
			"Nothing is scanned at login: 'kusabi scan --notify' (the daily timer) writes the summary to\n" +
			store.SummaryPath() + " and " + store.ScriptPath() + " only prints it. Accepted findings are not counted;\n" +
			"nothing is shown when there are no findings, and a notice is shown if the summary is older than 48 hours.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "install",
		Short: "Install the login script " + store.ScriptPath(),
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfg.MOTD == nil {
				return errors.New("login summaries are not available")
			}
			if err := requireRoot(cfg, "writes "+store.ScriptPath()); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cfg.Stderr,
				"Writing %s (mode 0755). At login it prints %s, which 'kusabi scan --notify' updates.\n",
				store.ScriptPath(), store.SummaryPath())
			if err := store.Install(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			_, err := fmt.Fprintln(out, cfg.style(out).Success("Installed.")+
				" The summary appears after the next 'kusabi scan --notify' (e.g. the daily timer, see 'kusabi install-timer').")
			return err
		},
	}, &cobra.Command{
		Use:   "remove",
		Short: "Remove the login script and the stored summary",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfg.MOTD == nil {
				return errors.New("login summaries are not available")
			}
			if err := requireRoot(cfg, "removes "+store.ScriptPath()); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cfg.Stderr, "Removing %s and the summary in %s.\n", store.ScriptPath(), store.StateDir)
			existed, err := store.Remove()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			msg := cfg.style(out).Success("Removed; nothing is shown at login any more.")
			if !existed {
				msg = "The login script was not installed; nothing to remove."
			}
			_, err = fmt.Fprintln(out, msg)
			return err
		},
	})
	return cmd
}

// writeMOTD refreshes the login summary if the login script is installed.
// Failures are warnings only: they never change the scan result.
func writeMOTD(cfg Config, findings []report.Finding) {
	if cfg.MOTD == nil || !cfg.MOTD.Installed() {
		return
	}
	if err := cfg.MOTD.Write(findings, cfg.now()); err != nil {
		cfg.warn("motd: " + err.Error())
	}
}
