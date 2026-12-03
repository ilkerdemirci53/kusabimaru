// Package ports finds network ports exposed beyond localhost by host
// processes, Docker containers and Kubernetes services, and detects Docker
// bypassing UFW.
package ports

import (
	"context"
	"errors"
	"fmt"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/firewall"
	"github.com/ilkerdemirci53/kusabimaru/internal/module"
)

const name = "ports"

// Module implements module.Module.
type Module struct{}

// New returns the ports module.
func New() *Module { return &Module{} }

// Name implements module.Module.
func (*Module) Name() string { return name }

// Description implements module.Module.
func (*Module) Description() string {
	return "Find publicly exposed ports on the host, containers and Kubernetes services, and catch Docker bypassing UFW"
}

// Ready implements module.Module.
func (*Module) Ready() bool { return true }

// Run implements module.Module. Each source is inspected independently: a
// failing source is reported in the returned error while findings from the
// others are still returned.
func (*Module) Run(ctx context.Context, env *discovery.Env) (module.Result, error) {
	var errs []error

	fw, err := firewall.LoadUFW(env.FS)
	if err != nil {
		errs = append(errs, err)
		fw = &firewall.UFW{Enabled: true}
	}

	var containers []discovery.Container
	if env.Docker != nil {
		if containers, err = env.Docker.Containers(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	var services []discovery.Service
	var ingresses []discovery.Ingress
	if env.Kubernetes != nil {
		if services, err = env.Kubernetes.Services(ctx); err != nil {
			errs = append(errs, err)
		}
		if ingresses, err = env.Kubernetes.Ingresses(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	listeners, err := readListeners(env.FS)
	if err != nil {
		errs = append(errs, fmt.Errorf("host sockets: %w", err))
	}
	if len(listeners) > 0 {
		wanted := make(map[uint64]bool, len(listeners))
		for _, l := range listeners {
			wanted[l.Inode] = true
		}
		names := processNames(ctx, env.FS, wanted)
		for i := range listeners {
			listeners[i].Process = names[listeners[i].Inode]
		}
	}

	routes := readDefaultRoutes(env.FS)
	findings, notes := analyze(input{
		firewall:   fw,
		isRoot:     env.IsRoot,
		listeners:  listeners,
		containers: containers,
		services:   services,
		ingresses:  ingresses,
		hostAddrs:  env.Addrs,
		routes:     routes,
	})
	return module.Result{
		Findings:    findings,
		Notes:       notes,
		VerifyNotes: chooseTarget(env.Addrs, routes).notes(),
		OK:          okMessage,
	}, errors.Join(errs...)
}
