package discovery

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

const (
	dockerSocket      = "/var/run/docker.sock"
	dockerPingTimeout = 3 * time.Second
	dockerTimeout     = 15 * time.Second
	maxContainers     = 5000
)

type dockerClient struct {
	api *client.Client
}

// detectDocker connects to the local daemon over its unix socket only;
// DOCKER_HOST and friends are ignored on purpose. A nil client means Docker is
// absent or not accessible.
func detectDocker(ctx context.Context) (*dockerClient, func() error, error) {
	fi, err := os.Stat(dockerSocket)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil, nil, nil
	}

	api, err := client.New(
		client.WithHost("unix://"+dockerSocket),
		client.WithTimeout(dockerTimeout),
		client.WithHTTPRequestHook(func(r *http.Request) error { return requireReadOnly(r.Method) }),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("docker client: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, dockerPingTimeout)
	defer cancel()
	if _, err := api.Ping(pingCtx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		_ = api.Close()
		return nil, nil, nil
	}
	return &dockerClient{api: api}, api.Close, nil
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
