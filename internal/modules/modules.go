// Package modules wires every built-in module into a registry.
package modules

import (
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules/cron"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules/eol"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules/kernel"
	"github.com/ilkerdemirci53/kusabimaru/internal/modules/ports"
)

// Registry returns all built-in modules. To add a module, append one line
// here; its CLI subcommand is generated automatically.
func Registry() (*module.Registry, error) {
	return module.NewRegistry(
		ports.New(),
		kernel.New(),
		eol.New(),
		cron.New(),
	)
}
