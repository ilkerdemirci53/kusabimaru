package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// DefaultDockerSocket is the rootful Docker daemon socket.
const DefaultDockerSocket = "/var/run/docker.sock"

const (
	dockerPingTimeout = 3 * time.Second
	dockerTimeout     = 15 * time.Second
	maxDockerBody     = 32 << 20
	maxContainers     = 5000
)

// safeSocketPath keeps the path usable verbatim inside a unix:// URL.
var safeSocketPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// ValidateSocketPath checks a user-supplied Docker socket path. It must be an
// absolute, clean path of plain characters.
func ValidateSocketPath(p string) error {
	if !safeSocketPath.MatchString(p) || filepath.Clean(p) != p || strings.Contains(p, "..") {
		return fmt.Errorf("invalid Docker socket path %q: must be a clean absolute path of letters, digits, '.', '_', '-' and '/'", p)
	}
	return nil
}

type dockerClient struct {
	api *client.Client
}

// detectDocker connects to the daemon on the given unix socket only;
// DOCKER_HOST and friends are ignored on purpose. It returns an error
// explaining why Docker is unusable; callers decide whether to show it.
func detectDocker(ctx context.Context, socket string) (*dockerClient, func() error, error) {
	if err := ValidateSocketPath(socket); err != nil {
		return nil, nil, err
	}
	fi, err := os.Stat(socket)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil, fmt.Errorf("%s does not exist", socket)
	case err != nil:
		return nil, nil, fmt.Errorf("%s: %w", socket, err)
	case fi.Mode()&os.ModeSocket == 0:
		return nil, nil, fmt.Errorf("%s is not a unix socket", socket)
	}

	base := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns:    2,
		IdleConnTimeout: 30 * time.Second,
	}
	// WithHost sets the request URL fields; the custom HTTP client that follows
	// replaces its transport with the guarded one dialing the same socket.
	api, err := client.New(
		client.WithHost("unix://"+socket),
		client.WithHTTPClient(&http.Client{Transport: guardedTransport{next: base, maxBody: maxDockerBody}}),
		client.WithTimeout(dockerTimeout),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("docker client: %w", err)
	}
	closeFn := func() error {
		base.CloseIdleConnections()
		return api.Close()
	}

	pingCtx, cancel := context.WithTimeout(ctx, dockerPingTimeout)
	defer cancel()
	if _, err := api.Ping(pingCtx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		_ = closeFn()
		return nil, nil, fmt.Errorf("daemon at %s is not reachable (permission denied or not running)", socket)
	}
	return &dockerClient{api: api}, closeFn, nil
}

func (d *dockerClient) Containers(ctx context.Context) ([]Container, error) {
	ctx, cancel := context.WithTimeout(ctx, dockerTimeout)
	defer cancel()

	res, err := d.api.ContainerList(ctx, client.ContainerListOptions{})
	if err != nil {
		return nil, fmt.Errorf("docker: list containers: %w", err)
	}
	if len(res.Items) > maxContainers {
		return nil, fmt.Errorf("docker: %d containers exceeds the limit of %d", len(res.Items), maxContainers)
	}

	out := make([]Container, 0, len(res.Items))
	for _, s := range res.Items {
		c := Container{ID: s.ID, Image: s.Image}
		if len(s.Names) > 0 {
			c.Name = strings.TrimPrefix(s.Names[0], "/")
		}
		for _, p := range s.Ports {
			if p.PublicPort == 0 {
				continue
			}
			c.Ports = append(c.Ports, PublishedPort{
				HostIP:        p.IP,
				HostPort:      p.PublicPort,
				ContainerPort: p.PrivatePort,
				Protocol:      strings.ToLower(p.Type),
			})
		}
		out = append(out, c)
	}
	return out, nil
}
