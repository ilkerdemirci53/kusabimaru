package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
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
			store.SummaryPath() + " and " + store.ScriptPath() + " only prints it. It counts open findings at or above\n" +
			"--min-severity (default " + motd.DefaultMinSeverity.String() + "); accepted findings are not counted, nothing is shown when\n" +
			"no finding reaches the threshold, and a notice is shown if the summary is older than 48 hours.",
		Args: cobra.NoArgs,
	}
	var minSeverity string
	install := &cobra.Command{
		Use:   "install",
		Short: "Install the login script " + store.ScriptPath(),
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := installMOTD(cfg, minSeverity)
			return err
		},
	}
	install.Flags().StringVar(&minSeverity, "min-severity", "",
		"lowest severity counted in the summary: low, medium, high or critical (default "+motd.DefaultMinSeverity.String()+", saved in the config)")
	cmd.AddCommand(install, &cobra.Command{
		Use:   "remove",
		Short: "Remove the login script and the stored summary",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := removeMOTD(cfg)
			return err
		},
	})
	return cmd
}

func parseMOTDSeverity(value string) (report.Severity, error) {
	sev, err := report.ParseSeverity(value)
	if err != nil {
		return 0, fmt.Errorf("--min-severity: %w", err)
	}
	if sev == report.SeverityInfo {
		return 0, errors.New("--min-severity: info findings are never counted; use low or higher")
	}
	return sev, nil
}

// installMOTD installs the login script and, if minSeverity is set, saves
// the threshold. It returns a one-line status for summaries.
func installMOTD(cfg Config, minSeverity string) (string, error) {
	store := cfg.MOTD
	if store == nil {
		return "", errors.New("login summaries are not available")
	}
	var sev report.Severity
	if minSeverity != "" {
		var err error
		if sev, err = parseMOTDSeverity(minSeverity); err != nil {
			return "", err
		}
	}
	if err := requireRoot(cfg, "writes "+store.ScriptPath()); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(cfg.Stderr,
		"Writing %s (mode 0755). At login it prints %s, which 'kusabi scan --notify' updates.\n",
		store.ScriptPath(), store.SummaryPath())
	if minSeverity != "" {
		_, _ = fmt.Fprintf(cfg.Stderr, "Saving the threshold %s to %s.\n", strings.ToUpper(sev.String()), cfg.NotifyStore.ConfigPath())
		if err := notify.SetMOTD(cfg.NotifyStore, &notify.MOTDSettings{MinSeverity: sev}); err != nil {
			return "", err
		}
	}
	if err := store.Install(); err != nil {
		return "", err
	}
	threshold := strings.ToUpper(motdThreshold(cfg).String())
	out := cfg.Stdout
	_, err := fmt.Fprintln(out, cfg.style(out).Success("Installed.")+
		" The summary counts findings at or above "+threshold+" and appears after the next 'kusabi scan --notify'"+
		" (e.g. the daily timer, see 'kusabi install-timer').")
	return "installed (" + threshold + " and above)", err
}

// removeMOTD removes the login script, the summary and the saved threshold.
func removeMOTD(cfg Config) (string, error) {
	store := cfg.MOTD
	if store == nil {
		return "", errors.New("login summaries are not available")
	}
	if err := requireRoot(cfg, "removes "+store.ScriptPath()); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(cfg.Stderr, "Removing %s and the summary in %s.\n", store.ScriptPath(), store.StateDir)
	existed, err := store.Remove()
	if err != nil {
		return "", err
	}
	if err := notify.SetMOTD(cfg.NotifyStore, nil); err != nil {
		return "", err
	}
	out := cfg.Stdout
	if !existed {
		_, err = fmt.Fprintln(out, "The login script was not installed; nothing to remove.")
		return "not installed", err
	}
	_, err = fmt.Fprintln(out, cfg.style(out).Success("Removed; nothing is shown at login any more."))
	return "removed", err
}

// motdThreshold is the saved threshold, or the default when none is saved
// or the config cannot be read.
func motdThreshold(cfg Config) report.Severity {
	if cfg.NotifyStore == nil {
		return motd.DefaultMinSeverity
	}
	c, err := cfg.NotifyStore.LoadConfig()
	if err != nil || c.MOTD == nil || c.MOTD.MinSeverity == report.SeverityInfo {
		return motd.DefaultMinSeverity
	}
	return c.MOTD.MinSeverity
}

// writeMOTD refreshes the login summary if the login script is installed.
// Failures are warnings only: they never change the scan result.
func writeMOTD(cfg Config, findings []report.Finding) {
	if cfg.MOTD == nil || !cfg.MOTD.Installed() {
		return
	}
	if err := cfg.MOTD.Write(findings, motdThreshold(cfg), cfg.now()); err != nil {
		cfg.warn("motd: " + err.Error())
	}
}
