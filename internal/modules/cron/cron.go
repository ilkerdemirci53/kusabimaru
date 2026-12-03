// Package cron will watch host crontabs, systemd timers, container crons and
// Kubernetes CronJobs for missed or failed runs. It is a placeholder for now;
// see TODO.md.
package cron

import (
	"context"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const name = "cron"

// Module implements module.Module.
type Module struct{}

// New returns the cron module.
func New() *Module { return &Module{} }

// Name implements module.Module.
func (*Module) Name() string { return name }

// Description implements module.Module.
func (*Module) Description() string {
	return "Watch crontabs, systemd timers, container crons and CronJobs (not implemented yet)"
}

// Ready implements module.Module: not implemented yet, so kusabi scan skips it.
func (*Module) Ready() bool { return false }

// Run implements module.Module.
func (*Module) Run(context.Context, *discovery.Env) (module.Result, error) {
	return module.Result{Findings: []report.Finding{module.NotImplemented(name)}}, nil
}
