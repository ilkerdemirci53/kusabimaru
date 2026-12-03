package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
)

const maxSecretBytes = 4096

func newNotifyCommand(cfg Config) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "notify",
		Short: "Configure optional notifications for 'kusabi scan --notify'",
		Long: "Notifications are optional. Configure a service with 'kusabi notify <service>' (requires root);\n" +
			"secrets are asked interactively and stored in " + cfg.NotifyStore.ConfigPath() + " (mode 0600).",
		Args: cobra.NoArgs,
	}
	for _, p := range cfg.Providers {
		cmd.AddCommand(newNotifyProviderCommand(cfg, p))
	}
	cmd.AddCommand(newNotifyStatusCommand(cfg))
	return cmd
}

func newNotifyProviderCommand(cfg Config, p notify.Provider) *cobra.Command {
	var remove bool
	cmd := &cobra.Command{
		Use:   p.Name(),
		Short: p.Description(),
		Long: p.Description() + ".\n" +
			"Asks for the settings interactively (or reads one line per setting from stdin), sends a test message\n" +
			"and saves the settings only if it was delivered. Secrets are never accepted as flags or arguments.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if remove {
				return removeNotifier(cfg, p)
			}
			return setupNotifier(cmd.Context(), cfg, p)
		},
	}
	cmd.Flags().BoolVar(&remove, "remove", false, "remove this notifier from the config")
	return cmd
}

func newNotifyStatusCommand(cfg Config) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show which notifiers are configured (never shows secrets)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := requireRoot(cfg, "reads the root-only file "+cfg.NotifyStore.ConfigPath()); err != nil {
				return err
			}
			configured, err := notify.Configured(cfg.NotifyStore, cfg.Providers)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			for _, p := range cfg.Providers {
				st := cfg.style(out)
				state := st.Dim("not configured")
				if slices.Contains(configured, p.Name()) {
					state = st.Good("configured")
				}
				if _, err := fmt.Fprintf(out, "%s: %s\n", p.Name(), state); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

// setupNotifier asks for a provider's settings, sends a test message and
// saves them. It is the single entry point for configuring notifications, so
// install-timer can offer the same flow later.
func setupNotifier(ctx context.Context, cfg Config, p notify.Provider) error {
	path := cfg.NotifyStore.ConfigPath()
	if err := requireRoot(cfg, "writes "+path); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cfg.Stderr,
		"Configuring %s notifications. kusabi will send a test message and, only if it is delivered,\n"+
			"save the settings to %s (mode 0600, readable by root only).\n", p.Name(), path)

	settings, err := promptSettings(p, cfg.Stdin, cfg.Stderr)
	if err != nil {
		return err
	}
	host, err := cfg.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	if err := notify.Configure(ctx, cfg.NotifyStore, p, settings, cfg.HTTPClient, host); err != nil {
		return fmt.Errorf("%s: %w", p.Name(), err)
	}
	done := cfg.style(cfg.Stdout).Success(fmt.Sprintf("Test message delivered and %s saved to %s.", p.Name(), path))
	_, err = fmt.Fprintf(cfg.Stdout, "%s\nRun 'kusabi scan --notify' (the systemd timer does) to send notifications.\n", done)
	return err
}

func removeNotifier(cfg Config, p notify.Provider) error {
	path := cfg.NotifyStore.ConfigPath()
	if err := requireRoot(cfg, "writes "+path); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(cfg.Stderr, "Removing %s notifications from %s.\n", p.Name(), path)
	removed, err := notify.Remove(cfg.NotifyStore, p.Name())
	if err != nil {
		return err
	}
	msg := cfg.style(cfg.Stdout).Success(p.Name() + " removed.")
	if !removed {
		msg = p.Name() + " was not configured; nothing changed."
	}
	_, err = fmt.Fprintln(cfg.Stdout, msg)
	return err
}

func requireRoot(cfg Config, why string) error {
	if cfg.Geteuid() == 0 {
		return nil
	}
	return fmt.Errorf("this command %s and must be run as root (use sudo)", why)
}

// promptSettings reads every field of p. Secrets are read without echo on a
// terminal; otherwise one line per field is read from in.
func promptSettings(p notify.Provider, in io.Reader, prompt io.Writer) (notify.Settings, error) {
	reader := bufio.NewReader(io.LimitReader(in, int64(maxSecretBytes*len(p.Fields())+len(p.Fields()))))
	settings := notify.Settings{}
	for _, f := range p.Fields() {
		_, _ = fmt.Fprintf(prompt, "%s: ", f.Prompt)
		value, err := readValue(in, reader, f.Secret)
		_, _ = fmt.Fprintln(prompt)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", f.Key, err)
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("no value entered for %s", f.Key)
		}
		settings[f.Key] = value
	}
	return settings, nil
}

func readValue(in io.Reader, reader *bufio.Reader, secret bool) (string, error) {
	if f, ok := in.(*os.File); ok && secret {
		fd := int(f.Fd()) // #nosec G115 -- file descriptors always fit in int
		if term.IsTerminal(fd) {
			b, err := term.ReadPassword(fd)
			return string(b), err
		}
	}
	line, err := reader.ReadString('\n')
	if errors.Is(err, io.EOF) && line != "" {
		err = nil
	}
	if err != nil {
		return "", err
	}
	if len(line) > maxSecretBytes {
		return "", errors.New("value is too long")
	}
	return line, nil
}
