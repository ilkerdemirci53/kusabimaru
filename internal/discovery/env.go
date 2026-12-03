// Package discovery detects what is available on the host (privileges, Docker,
// Kubernetes) and exposes it to modules through small interfaces, so modules
// never depend on SDK types and can be tested with fakes.
package discovery

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
)

// Env is everything a module may inspect. Optional backends are nil when the
// host does not have them.
type Env struct {
	// IsRoot reports whether kusabi runs with effective uid 0.
	IsRoot bool
	// FS is the host filesystem rooted at "/" (paths like "proc/net/tcp").
	FS fs.FS
	// Docker is nil when no Docker daemon is reachable.
	Docker Docker
	// Kubernetes is nil when no usable kubeconfig was found.
	Kubernetes Kubernetes
	// Warnings are non-fatal notes for the user, such as missing privileges.
	Warnings []string

	closers []func() error
}

// Close releases client connections.
func (e *Env) Close() error {
	var errs []error
	for _, c := range e.closers {
		errs = append(errs, c())
	}
	e.closers = nil
	return errors.Join(errs...)
}

// Docker is the read-only view of a Docker daemon.
type Docker interface {
	// Containers lists running containers.
	Containers(ctx context.Context) ([]Container, error)
}

// Container is a running container.
type Container struct {
	ID    string
	Name  string
	Image string
	Ports []PublishedPort
}

// PublishedPort is a container port published on the host.
type PublishedPort struct {
	// HostIP is invalid (zero) when Docker reports no address, meaning all
	// interfaces.
	HostIP        netip.Addr
	HostPort      uint16
	ContainerPort uint16
	// Protocol is "tcp", "udp" or "sctp".
	Protocol string
}

// Kubernetes is the read-only view of a Kubernetes cluster.
type Kubernetes interface {
	Services(ctx context.Context) ([]Service, error)
	Ingresses(ctx context.Context) ([]Ingress, error)
}

// Service is a Kubernetes Service.
type Service struct {
	Namespace string
	Name      string
	// Type is ClusterIP, NodePort, LoadBalancer or ExternalName.
	Type  string
	Ports []ServicePort
	// ExternalIPs lists load balancer ingress addresses and spec.externalIPs.
	ExternalIPs []string
}

// ServicePort is a single port of a Service.
type ServicePort struct {
	Name     string
	Protocol string
	Port     int32
	NodePort int32
}

// Ingress is a Kubernetes Ingress.
type Ingress struct {
	Namespace string
	Name      string
	Hosts     []string
	TLS       bool
}

// Discover inspects the real host. Docker and Kubernetes are skipped quietly
// when absent; problems worth knowing about end up in Env.Warnings.
func Discover(ctx context.Context) (*Env, error) {
	env := &Env{
		IsRoot: os.Geteuid() == 0,
		FS:     os.DirFS("/"),
	}
	if !env.IsRoot {
		env.Warnings = append(env.Warnings, nonRootWarning)
	}

	switch d, closeFn, err := detectDocker(ctx); {
	case err != nil:
		env.Warnings = append(env.Warnings, "skipping Docker: "+err.Error())
	case d != nil:
		env.Docker = d
		env.closers = append(env.closers, closeFn)
	}

	home, _ := os.UserHomeDir()
	k, warn := detectKubernetes(ctx, kubeconfigCandidates(os.Getenv, home))
	if k != nil {
		env.Kubernetes = k
	}
	if warn != "" {
		env.Warnings = append(env.Warnings, warn)
	}
	return env, nil
}

const nonRootWarning = "not running as root, results may be incomplete: " +
	"process names of listening sockets, UFW rules (/etc/ufw/user*.rules), " +
	"the Docker socket and root-only kubeconfigs (k3s, microk8s) may be unreadable. " +
	"Run with sudo for a full report."
