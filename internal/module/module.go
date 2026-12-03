// Package module defines the contract every kusabi module implements and the
// registry the CLI builds its subcommands from.
package module

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// Module is a single check. Its Name becomes the CLI subcommand.
type Module interface {
	Name() string
	Description() string
	// Ready is false for placeholders: kusabi scan skips them, while their
	// own command still explains that they are not implemented.
	Ready() bool
	Run(ctx context.Context, env *discovery.Env) (Result, error)
}

// Result is what a module run produces.
type Result struct {
	Findings []report.Finding
	// Notes apply to many findings at once (e.g. "no host firewall") and are
	// printed once instead of in every finding.
	Notes []string
	// VerifyNotes are printed under the "Verify from outside" commands, e.g.
	// addresses that were not used as the target on purpose.
	VerifyNotes []string
	// OK is printed when there are no findings, e.g. "No exposed ports found".
	OK string
}

// validName keeps module names safe to use as CLI commands and in generated
// systemd unit files.
var validName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func isReserved(name string) bool {
	switch name {
	case "help", "completion", "version", "install-timer", "scan", "notify", "accept", "motd", "setup":
		return true
	}
	return false
}

// Registry is an ordered, immutable set of modules with unique names.
type Registry struct {
	modules []Module
	byName  map[string]Module
}

// NewRegistry validates and registers mods in the given order.
func NewRegistry(mods ...Module) (*Registry, error) {
	r := &Registry{byName: make(map[string]Module, len(mods))}
	for _, m := range mods {
		if m == nil {
			return nil, errors.New("module registry: nil module")
		}
		name := m.Name()
		switch {
		case !validName.MatchString(name):
			return nil, fmt.Errorf("module registry: invalid module name %q", name)
		case isReserved(name):
			return nil, fmt.Errorf("module registry: module name %q is reserved", name)
		case r.byName[name] != nil:
			return nil, fmt.Errorf("module registry: duplicate module %q", name)
		}
		r.modules = append(r.modules, m)
		r.byName[name] = m
	}
	return r, nil
}

// All returns the modules in registration order.
func (r *Registry) All() []Module {
	return append([]Module(nil), r.modules...)
}

// Get looks up a module by name.
func (r *Registry) Get(name string) (Module, bool) {
	m, ok := r.byName[name]
	return m, ok
}

// NotImplemented is the placeholder finding returned by modules that are
// registered but not built yet.
func NotImplemented(name string) report.Finding {
	return report.Finding{
		Module:   name,
		Rule:     name + "/not-implemented",
		Severity: report.SeverityInfo,
		Title:    fmt.Sprintf("The %s module is not implemented yet", name),
		Why:      "This module is registered so its command exists, but no checks run yet. See TODO.md for the plan.",
	}
}
