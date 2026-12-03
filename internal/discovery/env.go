// Package discovery detects what is available on the host (privileges, Docker,
// Kubernetes) and exposes it to modules through small interfaces, so modules
// never depend on SDK types and can be tested with fakes.
package discovery

import (
	"context"
	"errors"
	"io/fs"
	"net"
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
	// Addrs are the addresses of the host's network interfaces in the order
	// the kernel lists them, read locally (never from an external "what is my
	// IP" service).
	Addrs []IfaceAddr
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
	// HealthCheckNodePort is spec.healthCheckNodePort (LoadBalancer services
	// with externalTrafficPolicy Local), 0 if unset.
	HealthCheckNodePort int32
}

// ServicePort is a single port of a Service.
type ServicePort struct {
	Name     string
	Protocol string
	Port     int32
	NodePort int32
	// TargetPort is the numeric spec.ports[].targetPort, 0 when it is a name
	// (then TargetPortName is set).
	TargetPort     int32
	TargetPortName string
}

// Ingress is a Kubernetes Ingress.
type Ingress struct {
	Namespace string
	Name      string
	Hosts     []string
	TLS       bool
}

// Options tunes discovery.
type Options struct {
	// DockerSocket is the Docker daemon's unix socket. Empty means
	// DefaultDockerSocket. Set it for rootless Docker, e.g.
	// /run/user/1000/docker.sock.
	DockerSocket string
}

// Discover inspects the real host. Docker and Kubernetes are skipped quietly
// when absent; problems worth knowing about end up in Env.Warnings.
func Discover(ctx context.Context, opts Options) (*Env, error) {
	socket := opts.DockerSocket
	if socket == "" {
		socket = DefaultDockerSocket
	}
	if err := ValidateSocketPath(socket); err != nil {
		return nil, err
	}

	env := &Env{
		IsRoot: os.Geteuid() == 0,
		FS:     os.DirFS("/"),
		Addrs:  interfaceAddrs(),
	}
	if !env.IsRoot {
		env.Warnings = append(env.Warnings, nonRootWarning)
	}

	// The default socket is skipped silently when absent; a socket the user
	// asked for explicitly is worth a warning.
	d, closeFn, err := detectDocker(ctx, socket)
	switch {
	case err != nil && opts.DockerSocket != "":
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

// IfaceAddr is one address of a network interface.
type IfaceAddr struct {
	// Interface is the interface name, e.g. "eth0" or "lo".
	Interface string
	// Loopback is set for loopback interfaces, where failover setups often
	// configure a floating IP.
	Loopback bool
	Addr     netip.Addr
}

// interfaceAddrs lists interface addresses; failure just means none are
// known, which only affects hints.
func interfaceAddrs() []IfaceAddr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []IfaceAddr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out = append(out, IfaceAddr{Interface: iface.Name, Loopback: iface.Flags&net.FlagLoopback != 0, Addr: p.Addr().Unmap()})
			}
		}
	}
	return out
}

const nonRootWarning = "Not running as root: process names and UFW rules may be missing. Use sudo for a full report."
