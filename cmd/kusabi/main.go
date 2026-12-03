// Command kusabi is a read-only DevOps toolkit for Ubuntu/Debian servers.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/cli"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules"
	"github.com/ilkerdemirci53/kusabimaru/internal/motd"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify/providers"
	"github.com/ilkerdemirci53/kusabimaru/internal/timer"
	"github.com/ilkerdemirci53/kusabimaru/internal/update"
)

// Set through -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	registry, err := modules.Registry()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "Error:", err)
		return cli.ExitFailure
	}
	notifiers := providers.All()
	if err := notify.CheckProviders(notifiers); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "Error:", err)
		return cli.ExitFailure
	}

	root := cli.NewRootCommand(cli.Config{
		Registry:    registry,
		Build:       cli.BuildInfo{Version: version, Commit: commit, Date: date},
		Discover:    discovery.Discover,
		Executable:  os.Executable,
		Getenv:      os.Getenv,
		Geteuid:     os.Geteuid,
		Hostname:    os.Hostname,
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		Providers:   notifiers,
		NotifyStore: notify.DefaultStore(),
		Accepts:     accept.DefaultStore(),
		MOTD:        motd.DefaultStore(),
		Timer:       timer.Default(),
		HTTPClient:  notify.NewHTTPClient(),
		Updates:     updateChecker(),
	})
	return cli.Execute(ctx, root, os.Stderr)
}

// updateChecker returns nil when there is no user cache directory: without a
// cache the once-a-day limit cannot be honoured, so no check is made.
func updateChecker() *update.Checker {
	dir, err := os.UserCacheDir()
	if err != nil {
		return nil
	}
	return update.NewChecker(version, filepath.Join(dir, "kusabi", "update.json"))
}
