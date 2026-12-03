// Command kusabi is a read-only DevOps toolkit for Ubuntu/Debian servers.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ilkerdemirci53/kusabimaru/internal/cli"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/notify/providers"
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
		HTTPClient:  notify.NewHTTPClient(),
	})
	return cli.Execute(ctx, root, os.Stderr)
}
