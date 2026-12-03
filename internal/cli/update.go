package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/update"
)

type updateStateKey struct{}

// updateState carries a background update check from PersistentPreRunE to
// Execute, which prints the result after the command finished.
type updateState struct {
	pending <-chan update.Result
	out     io.Writer
	color   bool
}

func withUpdateState(ctx context.Context) (context.Context, *updateState) {
	st := &updateState{}
	return context.WithValue(ctx, updateStateKey{}, st), st
}

// flush shows the result only if it is already available: the update check
// must never delay a command.
func (s *updateState) flush() {
	if s == nil || s.pending == nil {
		return
	}
	select {
	case r, ok := <-s.pending:
		if ok && r.Newer {
			writeUpdateNotice(s.out, r, s.color)
		}
	default:
	}
}

// updateCheckAllowed implements the opt-outs: dev builds, KUSABI_NO_UPDATE_CHECK,
// CI, machine-readable output, the timer (scan --notify), shell completion
// and non-terminal stderr.
func updateCheckAllowed(cmd *cobra.Command, cfg Config, flags *globalFlags) bool {
	if cfg.Updates == nil || !cfg.Updates.Enabled() {
		return false
	}
	if optedOut(cfg.Getenv("KUSABI_NO_UPDATE_CHECK")) || cfg.Getenv("CI") != "" {
		return false
	}
	if !strings.EqualFold(flags.output, string(report.FormatTable)) {
		return false
	}
	if f := cmd.Flags().Lookup("notify"); f != nil && f.Value.String() == "true" {
		return false
	}
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "help", "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return false
		}
	}
	return cfg.isTerminal(cfg.Stderr)
}

func optedOut(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no":
		return false
	}
	return true
}

func startUpdateCheck(cmd *cobra.Command, cfg Config, flags *globalFlags) {
	st, _ := cmd.Context().Value(updateStateKey{}).(*updateState)
	if st == nil || cmd.Name() == "version" || !updateCheckAllowed(cmd, cfg, flags) {
		return
	}
	st.out = cfg.Stderr
	st.color = colorEnabled(cfg.Stderr, cfg.Getenv, cfg.isTerminal)
	st.pending = cfg.Updates.Start(cmd.Context())
}

// writeUpdateNotice prints to stderr only; every part except the validated
// tags comes from fixed templates.
func writeUpdateNotice(w io.Writer, r update.Result, color bool) {
	p := painter(color)
	current, latest := report.Sanitize(r.Current), report.Sanitize(r.Latest)
	_, _ = fmt.Fprintf(w, "\n%s %s %s %s\n   Update: %s\n   Release notes: %s\n",
		p.paint(ansiYellow, "⚔  A new version of kusabi is available:"),
		p.paint(ansiYellow, current), p.paint(ansiYellow, "→"), p.paint(ansiGreen, latest),
		update.InstallCommand, update.ReleaseNotesURL(latest))
}

func writeUpToDate(w io.Writer, r update.Result, color bool) {
	_, _ = fmt.Fprintf(w, "%s (latest release: %s)\n",
		painter(color).paint(ansiGreen, "✓ kusabi is up to date"), report.Sanitize(r.Latest))
}

const (
	ansiReset  = "\x1b[0m"
	ansiYellow = "\x1b[1;33m"
	ansiGreen  = "\x1b[1;32m"
)

type painter bool

func (p painter) paint(code, s string) string {
	if !p {
		return s
	}
	return code + s + ansiReset
}

func (cfg Config) isTerminal(w io.Writer) bool {
	if cfg.IsTerminal != nil {
		return cfg.IsTerminal(w)
	}
	return isTerminalWriter(w)
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
