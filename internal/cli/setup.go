package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
)

const setupSlack = "slack"

type setupOptions struct {
	timer, noTimer, motd, noMOTD bool
	yes, slackStdin, reconfigure bool
	remove                       bool
}

func newSetupCommand(cfg Config) *cobra.Command {
	var o setupOptions
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Enable daily checks, notifications and the login summary, step by step",
		Long: "Asks, in turn, whether to install the daily systemd timer (default yes), send notifications to Slack\n" +
			"(default no) and show a summary at SSH login (default yes), then shows what was done and when the\n" +
			"timer runs next. Components that are already enabled are skipped (--reconfigure asks again).\n\n" +
			"Without a terminal choose with --timer/--no-timer and --motd/--no-motd, or take the defaults with --yes.\n" +
			"The Slack webhook URL is only read from stdin (--slack-stdin), never from a flag.\n" +
			"--remove removes the timer, the login summary and the notification settings; accepted risks are kept.",
		Example: `  sudo kusabi setup
  echo "$WEBHOOK_URL" | sudo kusabi setup --timer --motd --slack-stdin
  sudo kusabi setup --remove`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.remove {
				return runSetupRemove(cmd.Context(), cfg, o)
			}
			return runSetup(cmd.Context(), cfg, o)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&o.timer, "timer", false, "install the daily timer without asking")
	f.BoolVar(&o.noTimer, "no-timer", false, "do not install the daily timer")
	f.BoolVar(&o.motd, "motd", false, "install the login summary without asking")
	f.BoolVar(&o.noMOTD, "no-motd", false, "do not install the login summary")
	f.BoolVar(&o.slackStdin, "slack-stdin", false, "configure Slack with the webhook URL read from stdin")
	f.BoolVar(&o.yes, "yes", false, "take the default for every question that is not answered by a flag")
	f.BoolVar(&o.reconfigure, "reconfigure", false, "ask again about components that are already enabled")
	f.BoolVar(&o.remove, "remove", false, "remove the timer, the login summary and the notification settings")
	cmd.MarkFlagsMutuallyExclusive("timer", "no-timer")
	cmd.MarkFlagsMutuallyExclusive("motd", "no-motd")
	for _, other := range []string{"timer", "no-timer", "motd", "no-motd", "slack-stdin", "reconfigure"} {
		cmd.MarkFlagsMutuallyExclusive("remove", other)
	}
	return cmd
}

// setupStep is one line of the final summary.
type setupStep struct{ name, status string }

// decide answers one question from a flag, the terminal or the default
// (--yes).
func (cfg Config) decide(on, off bool, question string, def bool, o setupOptions, interactive bool) (bool, error) {
	switch {
	case on:
		return true, nil
	case off:
		return false, nil
	case interactive:
		return cfg.prompter().confirm(question, def)
	case o.yes:
		return def, nil
	}
	return false, errors.New("stdin is not a terminal: choose with flags or pass --yes for the defaults")
}

func runSetup(ctx context.Context, cfg Config, o setupOptions) error {
	if err := requireRoot(cfg, "installs systemd units and the login script and writes "+cfg.NotifyStore.ConfigPath()); err != nil {
		return err
	}
	// With --slack-stdin, stdin carries the webhook URL, not answers.
	interactive := cfg.stdinIsTerminal() && !o.slackStdin
	undecided := !o.timer && !o.noTimer || !o.motd && !o.noMOTD
	if !interactive && !o.yes && undecided {
		return errors.New("stdin is not a terminal: pass --timer or --no-timer and --motd or --no-motd, or --yes for the defaults")
	}
	var steps []setupStep
	out := cfg.Stdout

	// 1. Daily timer.
	plan, err := planTimer(cfg)
	if err != nil {
		return err
	}
	if plan.state == timer.Same && !o.reconfigure {
		steps = append(steps, setupStep{"Daily timer", "already enabled (next run: " + nextRun(ctx, plan.in) + ")"})
		_, _ = fmt.Fprintln(out, "Daily timer: already enabled.")
	} else {
		_, _ = fmt.Fprintln(cfg.Stderr, "\nDaily checks: a systemd timer runs 'kusabi scan --notify' once a day.")
		_, _ = io.WriteString(cfg.Stderr, plan.text)
		want, err := cfg.decide(o.timer, o.noTimer, "Install the daily timer?", true, o, interactive)
		if err != nil {
			return err
		}
		status := "skipped (enable later with 'sudo kusabi install-timer')"
		switch plan.state {
		case timer.Same:
			status = "already enabled (next run: " + nextRun(ctx, plan.in) + ")"
		case timer.Different:
			status = "kept the existing units"
		}
		if want {
			if status, err = plan.apply(ctx, cfg); err != nil {
				return err
			}
		}
		steps = append(steps, setupStep{"Daily timer", status})
	}

	// 2. Slack notifications.
	if i := slices.IndexFunc(cfg.Providers, func(p notify.Provider) bool { return p.Name() == setupSlack }); i >= 0 {
		p := cfg.Providers[i]
		configured, err := notify.Configured(cfg.NotifyStore, cfg.Providers)
		if err != nil {
			return err
		}
		if slices.Contains(configured, setupSlack) && !o.reconfigure && !o.slackStdin {
			steps = append(steps, setupStep{"Slack", "already enabled"})
			_, _ = fmt.Fprintln(out, "Slack notifications: already enabled.")
		} else {
			_, _ = fmt.Fprintln(cfg.Stderr, "\nNotifications: new and resolved findings (HIGH and above) are sent to a Slack incoming webhook.")
			// Without a terminal Slack is only set up with --slack-stdin.
			want := o.slackStdin
			if interactive {
				if want, err = cfg.prompter().confirm("Send notifications to Slack?", false); err != nil {
					return err
				}
			}
			status := "skipped (enable later with 'sudo kusabi notify slack')"
			if slices.Contains(configured, setupSlack) {
				status = "already enabled"
			}
			if want {
				if err := setupNotifier(ctx, cfg, p); err != nil {
					return err
				}
				status = "enabled"
			}
			steps = append(steps, setupStep{"Slack", status})
		}
	}

	// 3. Login summary.
	if cfg.MOTD != nil {
		if cfg.MOTD.Installed() && !o.reconfigure {
			steps = append(steps, setupStep{"Login summary", "already enabled"})
			_, _ = fmt.Fprintln(out, "Login summary: already enabled.")
		} else {
			_, _ = fmt.Fprintf(cfg.Stderr, "\nLogin summary: at SSH login, show a two-line summary of open findings (%s and above)\n"+
				"written by the daily scan; nothing is scanned at login.\n", strings.ToUpper(motdThreshold(cfg).String()))
			want, err := cfg.decide(o.motd, o.noMOTD, "Show the summary at login?", true, o, interactive)
			if err != nil {
				return err
			}
			status := "skipped (enable later with 'sudo kusabi motd install')"
			if cfg.MOTD.Installed() {
				status = "already enabled"
			}
			if want {
				if status, err = installMOTD(cfg, ""); err != nil {
					return err
				}
			}
			steps = append(steps, setupStep{"Login summary", status})
		}
	}
	return printSteps(cfg, "Setup complete", steps)
}

func printSteps(cfg Config, title string, steps []setupStep) error {
	out := cfg.Stdout
	var b strings.Builder
	fmt.Fprintf(&b, "\n%s\n", cfg.style(out).Bold(title))
	for _, s := range steps {
		fmt.Fprintf(&b, "  %-15s %s\n", s.name, s.status)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// runSetupRemove undoes setup: timer, login summary and notifiers. Accepted
// risks stay: they are decisions, not setup.
func runSetupRemove(ctx context.Context, cfg Config, o setupOptions) error {
	if err := requireRoot(cfg, "removes systemd units and the login script and writes "+cfg.NotifyStore.ConfigPath()); err != nil {
		return err
	}
	in, err := cfg.timer()
	if err != nil {
		return err
	}
	store := cfg.MOTD
	if store == nil {
		return errors.New("login summaries are not available")
	}
	_, _ = fmt.Fprintf(cfg.Stderr,
		"kusabi will remove the daily timer (%s, %s), the login summary (%s and the summary in %s)\n"+
			"and every notifier from %s. Accepted risks (%s) are kept.\n",
		in.ServicePath(), in.TimerPath(), store.ScriptPath(), store.StateDir,
		cfg.NotifyStore.ConfigPath(), cfg.acceptPath())
	ok, err := cfg.confirmAction("Remove kusabi's timer, login summary and notifications?", o.yes)
	if err != nil {
		return err
	}
	if !ok {
		_, err := fmt.Fprintln(cfg.Stdout, "Nothing changed.")
		return err
	}
	var steps []setupStep
	status, err := removeTimer(ctx, cfg, true)
	if err != nil {
		return err
	}
	steps = append(steps, setupStep{"Daily timer", status})
	if status, err = removeMOTD(cfg); err != nil {
		return err
	}
	steps = append(steps, setupStep{"Login summary", status})
	configured, err := notify.Configured(cfg.NotifyStore, cfg.Providers)
	if err != nil {
		return err
	}
	for _, p := range cfg.Providers {
		status := "not configured"
		if slices.Contains(configured, p.Name()) {
			if err := removeNotifier(cfg, p); err != nil {
				return err
			}
			status = "removed"
		}
		steps = append(steps, setupStep{p.Name(), status})
	}
	return printSteps(cfg, "Removed", steps)
}

func (cfg Config) acceptPath() string {
	if cfg.Accepts == nil {
		return accept.DefaultStore().Path()
	}
	return cfg.Accepts.Path()
}
