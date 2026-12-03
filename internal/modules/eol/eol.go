// Package eol will detect end-of-life operating systems, base images and
// runtimes. It is a placeholder for now; see TODO.md.
package eol

import (
	"context"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const name = "eol"

// Module implements module.Module.
type Module struct{}

// New returns the eol module.
func New() *Module { return &Module{} }

// Name implements module.Module.
func (*Module) Name() string { return name }

// Description implements module.Module.
func (*Module) Description() string {
	return "Detect end-of-life OS, base images and runtimes (not implemented yet)"
}

// Run implements module.Module.
func (*Module) Run(context.Context, *discovery.Env) ([]report.Finding, error) {
	return []report.Finding{module.NotImplemented(name)}, nil
}
