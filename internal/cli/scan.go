package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

type notifyOptions struct {
	threshold report.Severity
}

func newScanCommand(cfg Config, flags *globalFlags) *cobra.Command {
	var notifyEnabled bool
	var notifyOn string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run every module and print one combined report",
		Long: "Runs every implemented module in turn and prints one combined report.\n" +
			"A module that fails or reports findings does not stop the others.\n" +
			"Exit code: 2 if any module failed, otherwise 1 if a finding reaches --fail-on, otherwise 0.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var opts *notifyOptions
			if notifyEnabled {
				sev, err := report.ParseSeverity(notifyOn)
				if err != nil {
					return fmt.Errorf("--notify-on: %w", err)
				}
				opts = &notifyOptions{threshold: sev}
			}
			var ready []module.Module
			for _, m := range cfg.Registry.All() {
				if m.Ready() {
					ready = append(ready, m)
				}
			}
			return runModules(cmd.Context(), "scan", ready, cfg, flags, opts)
		},
	}
	cmd.Flags().BoolVar(&notifyEnabled, "notify", false,
		"send new and resolved findings to the notifiers configured with 'kusabi notify' (does nothing if none are)")
	cmd.Flags().StringVar(&notifyOn, "notify-on", "high",
		"minimum severity that triggers a notification: info, low, medium, high or critical")
	return cmd
}

// sendNotifications logs one line per configured notifier to stderr (the
// journal, under the timer) and otherwise only prints warnings: a
// notification failure must not change the scan result.
func sendNotifications(ctx context.Context, cfg Config, findings []report.Finding, threshold report.Severity, complete bool) {
	host := "unknown-host"
	if cfg.Hostname != nil {
		if h, err := cfg.Hostname(); err == nil && h != "" {
			host = h
		}
	}
	outcomes, warnings := notify.Dispatch(ctx, cfg.NotifyStore, cfg.Providers, cfg.HTTPClient, notify.DispatchOptions{
		Findings:  findings,
		Threshold: threshold,
		Complete:  complete,
		Hostname:  host,
	})
	for _, o := range outcomes {
		_, _ = fmt.Fprintln(cfg.Stderr, report.Sanitize(o.String()))
	}
	for _, w := range warnings {
		cfg.warn("notify: " + w.Error())
	}
}
