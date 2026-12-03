// Package cli builds the kusabi command tree. Module subcommands are generated
// from the module registry.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
	"github.com/ilkerdemirci53/kusabimaru/internal/update"
)

// Process exit codes.
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitFailure  = 2
)

// BuildInfo is injected at build time through ldflags.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Config holds every dependency of the CLI so it can be tested without
// touching the real host.
type Config struct {
	Registry   *module.Registry
	Build      BuildInfo
	Discover   func(context.Context, discovery.Options) (*discovery.Env, error)
	Executable func() (string, error)
	Getenv     func(string) string
	Geteuid    func() int
	Hostname   func() (string, error)
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer

	// Notifications (optional feature).
	Providers   []notify.Provider
	NotifyStore *notify.Store
	HTTPClient  *http.Client

	// Accepts holds accepted risks; nil disables them.
	Accepts *accept.Store
	// MOTD is the optional login summary; nil disables it.
	MOTD *motd.Store
	// Timer installs the systemd units; nil disables install-timer.
	Timer *timer.Installer
	// Now is the clock (tests); nil means time.Now.
	Now func() time.Time

	// Updates is nil when update checks are impossible (no cache directory).
	Updates *update.Checker
	// IsTerminal and TerminalWidth override terminal detection in tests.
	IsTerminal    func(io.Writer) bool
	TerminalWidth func(io.Writer) int
	// StdinIsTerminal overrides the check whether prompts can be answered.
	StdinIsTerminal func() bool
}

// ExitError makes a command exit with Code. Err, if set, is printed.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

type globalFlags struct {
	output       string
	failOn       string
	dockerSocket string
	all          bool
	details      bool
}

// NewRootCommand returns the kusabi root command.
func NewRootCommand(cfg Config) *cobra.Command {
	flags := &globalFlags{}
	root := &cobra.Command{
		Use:   "kusabi",
		Short: "A small blade for keeping your servers in check",
		Long: "kusabi inspects an Ubuntu/Debian host, its Docker containers and Kubernetes workloads and reports what needs attention.\n" +
			"It is read-only: it never changes the system.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			startUpdateCheck(cmd, cfg, flags)
		},
	}
	root.SetOut(cfg.Stdout)
	root.SetErr(cfg.Stderr)

	pf := root.PersistentFlags()
	pf.StringVarP(&flags.output, "output", "o", string(report.FormatTable), "output format: table, json or sarif")
	pf.StringVar(&flags.failOn, "fail-on", "none",
		"exit with code 1 if a finding has at least this severity: info, low, medium, high, critical or none")
	pf.StringVar(&flags.dockerSocket, "docker-socket", "",
		"Docker daemon unix socket (default "+discovery.DefaultDockerSocket+"; rootless Docker: /run/user/<uid>/docker.sock)")
	pf.BoolVar(&flags.all, "all", false, "also show info findings in table output")
	pf.BoolVarP(&flags.details, "details", "v", false, "show the full explanation of every finding in table output")

	for _, m := range cfg.Registry.All() {
		root.AddCommand(newModuleCommand(m, cfg, flags))
	}
	root.AddCommand(
		newScanCommand(cfg, flags),
		newNotifyCommand(cfg),
		newAcceptCommand(cfg, flags),
		newMOTDCommand(cfg),
		newVersionCommand(cfg, flags),
		newInstallTimerCommand(cfg),
		newSetupCommand(cfg),
	)
	return root
}

// Execute runs the command tree and maps the result to an exit code. A
// finished update check is reported afterwards; it never affects the code.
func Execute(ctx context.Context, root *cobra.Command, stderr io.Writer) int {
	ctx, updates := withUpdateState(ctx)
	err := root.ExecuteContext(ctx)
	code := ExitOK
	if err != nil {
		code = ExitFailure
		var exitErr *ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.Code
			err = exitErr.Err
		}
		if err != nil {
			printError(stderr, err)
		}
	}
	updates.flush()
	return code
}

func printError(w io.Writer, err error) {
	st := report.NewStyle(colorEnabled(w, os.Getenv, isTerminalWriter))
	for _, line := range strings.Split(err.Error(), "\n") {
		_, _ = fmt.Fprintln(w, st.Bad("Error:"), report.Sanitize(line))
	}
}
