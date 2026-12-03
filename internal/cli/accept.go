package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func newAcceptCommand(cfg Config, flags *globalFlags) *cobra.Command {
	path := accept.DefaultDir + "/" + accept.FileName
	if cfg.Accepts != nil {
		path = cfg.Accepts.Path()
	}
	cmd := &cobra.Command{
		Use:   "accept",
		Short: "Manage accepted risks (findings you decided to live with until a date)",
		Long: "Accepted risks are stored in " + path + " (mode 0600, root only).\n" +
			"An accepted finding is listed under \"Accepted\" instead of with the open findings, does not count for\n" +
			"--fail-on and is not sent as a notification. When the acceptance expires the finding is reported again.\n" +
			"Copy the rule and resource from the ID line of 'kusabi <module> --details'.",
		Args: cobra.NoArgs,
	}
	cmd.AddCommand(newAcceptListCommand(cfg, flags), newAcceptAddCommand(cfg), newAcceptRemoveCommand(cfg))
	return cmd
}

func (cfg Config) acceptStore() (*accept.Store, error) {
	if cfg.Accepts == nil {
		return nil, errors.New("accepted risks are not available")
	}
	return cfg.Accepts, nil
}

func newAcceptListCommand(cfg Config, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show every accepted risk and its status (active, expiring soon, expired, stale)",
		Long: "Shows every accepted risk. To tell which ones are stale (match no finding any more), every module is run\n" +
			"once; nothing is printed from that run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			if err := requireRoot(cfg, "reads the root-only file "+store.Path()); err != nil {
				return err
			}
			now := cfg.now()
			entries, warnings, err := store.Load(now)
			if err != nil {
				return err
			}
			cfg.warn(warnings...)
			out := cmd.OutOrStdout()
			if len(entries) == 0 {
				_, err := fmt.Fprintf(out, "No accepted risks in %s.\n", store.Path())
				return err
			}

			var ready []module.Module
			for _, m := range cfg.Registry.All() {
				if m.Ready() {
					ready = append(ready, m)
				}
			}
			run, err := collect(cmd.Context(), cfg, flags, ready)
			if err != nil {
				return err
			}
			for _, e := range run.errs {
				cfg.warn(fmt.Sprintf("%v (its acceptances are not checked for staleness)", e))
			}
			var findings []report.Finding
			for _, s := range run.sections {
				findings = append(findings, s.Findings...)
			}
			statuses := accept.Evaluate(entries, findings, func(m string) bool { return run.complete[m] }, now)
			return printAcceptances(out, cfg.style(out), entries, statuses)
		},
	}
}

func printAcceptances(w io.Writer, st report.Style, entries []accept.Entry, statuses []accept.Status) error {
	const statusWidth = 15
	for i, e := range entries {
		label := statuses[i].String()
		pad := fmt.Sprintf("%-*s", statusWidth, label)[len(label):]
		var styled string
		switch statuses[i] {
		case accept.Active:
			styled = st.Good(label)
		case accept.ExpiringSoon, accept.Stale:
			styled = st.Highlight(label)
		default:
			styled = st.Bad(label)
		}
		line := fmt.Sprintf("%s%suntil %s  %s\n%*s%s\n", styled, pad, e.Expires, report.Sanitize(e.ID()), statusWidth, "", report.Sanitize(e.Reason))
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

func newAcceptAddCommand(cfg Config) *cobra.Command {
	var rule, resource, reason, expires string
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Accept a finding until a date (at most one year ahead)",
		Example: `  sudo kusabi accept add --rule ports/docker-ufw-bypass \
    --resource "container db 0.0.0.0:5432->5432/tcp" \
    --reason "Only reachable via VPN IP (Hetzner Cloud Firewall)" --expires 2027-06-01`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			if err := requireRoot(cfg, "writes "+store.Path()); err != nil {
				return err
			}
			now := cfg.now()
			e, err := accept.Validate(rule, resource, reason, expires, now)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cfg.Stderr,
				"Adding %s to %s until %s.\n"+
					"Until then the finding is listed under \"Accepted\", does not count for --fail-on and is not notified.\n",
				report.Sanitize(e.ID()), store.Path(), e.Expires)
			if err := store.Add(e, now); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), cfg.style(cmd.OutOrStdout()).Success("Accepted until "+e.Expires+"."))
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&rule, "rule", "", "rule of the finding, e.g. ports/docker-ufw-bypass")
	f.StringVar(&resource, "resource", "", "resource of the finding, exactly as on its ID line")
	f.StringVar(&reason, "reason", "", "why the risk is acceptable")
	f.StringVar(&expires, "expires", "", "last day of the acceptance, YYYY-MM-DD (at most one year ahead)")
	for _, name := range []string{"rule", "resource", "reason", "expires"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

func newAcceptRemoveCommand(cfg Config) *cobra.Command {
	var rule, resource string
	cmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove an accepted risk",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := cfg.acceptStore()
			if err != nil {
				return err
			}
			if err := requireRoot(cfg, "writes "+store.Path()); err != nil {
				return err
			}
			id := report.Sanitize(rule + " · " + resource)
			_, _ = fmt.Fprintf(cfg.Stderr, "Removing %s from %s.\n", id, store.Path())
			removed, err := store.Remove(rule, resource)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			msg := cfg.style(out).Success("Removed; the finding is reported again.")
			if !removed {
				msg = "No accepted risk matches " + id + "; nothing changed."
			}
			_, err = fmt.Fprintln(out, msg)
			return err
		},
	}
	cmd.Flags().StringVar(&rule, "rule", "", "rule of the accepted finding")
	cmd.Flags().StringVar(&resource, "resource", "", "resource of the accepted finding")
	_ = cmd.MarkFlagRequired("rule")
	_ = cmd.MarkFlagRequired("resource")
	return cmd
}
