package ports

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const allowSSH = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"

func webContainer(ips ...string) discovery.Container {
	c := discovery.Container{ID: "0123456789abcdef0123", Name: "web", Image: "nginx:1.27"}
	for _, ip := range ips {
		var addr netip.Addr
		if ip != "" {
			addr = netip.MustParseAddr(ip)
		}
		c.Ports = append(c.Ports, discovery.PublishedPort{HostIP: addr, HostPort: 8080, ContainerPort: 80, Protocol: "tcp"})
	}
	return c
}

func summarize(findings []report.Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Severity.String() + " " + f.Rule + " " + f.Resource
	}
	return out
}

func TestRun(t *testing.T) {
	tests := []struct {
		name    string
		env     func(t *testing.T) *discovery.Env
		want    []string
		wantErr error
	}{
		{
			name: "plain host without firewall, docker or kubernetes",
			env: func(t *testing.T) *discovery.Env {
				return &discovery.Env{FS: fixtureFS(t)}
			},
			want: []string{
				"medium ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"medium ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"medium ports/host-listener host 0.0.0.0:68 (dhclient)",
				"medium ports/host-listener host 0.0.0.0:8080,[::]:8080 (docker-proxy)",
			},
		},
		{
			name: "docker bypasses ufw and the docker-proxy listener is merged into the container finding",
			env: func(t *testing.T) *discovery.Env {
				return &discovery.Env{
					FS:     withUFW(fixtureFS(t), true, "DROP", allowSSH),
					Docker: fakeDocker{containers: []discovery.Container{webContainer("0.0.0.0", "::")}},
				}
			},
			want: []string{
				"high ports/docker-ufw-bypass container web 0.0.0.0:8080,[::]:8080->80/tcp",
				"low ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"info ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"info ports/host-listener host 0.0.0.0:68 (dhclient)",
			},
		},
		{
			name: "docker port explicitly allowed by ufw",
			env: func(t *testing.T) *discovery.Env {
				rules := allowSSH + "### tuple ### allow tcp 8000:8100 0.0.0.0/0 any 0.0.0.0/0 in\n"
				return &discovery.Env{
					FS:     withUFW(fixtureFS(t), true, "DROP", rules),
					Docker: fakeDocker{containers: []discovery.Container{webContainer("")}},
				}
			},
			want: []string{
				"low ports/docker-published container web *:8080->80/tcp",
				"low ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"info ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"info ports/host-listener host 0.0.0.0:68 (dhclient)",
			},
		},
		{
			name: "ufw installed but disabled",
			env: func(t *testing.T) *discovery.Env {
				return &discovery.Env{
					FS:     withUFW(fixtureFS(t), false, "DROP", ""),
					Docker: fakeDocker{containers: []discovery.Container{webContainer("0.0.0.0")}},
				}
			},
			want: []string{
				"medium ports/docker-published container web 0.0.0.0:8080->80/tcp",
				"medium ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"medium ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"medium ports/host-listener host 0.0.0.0:68 (dhclient)",
			},
		},
		{
			name: "ufw rules unreadable without root",
			env: func(t *testing.T) *discovery.Env {
				fsys := withUFW(fixtureFS(t), true, "DROP", allowSSH)
				return &discovery.Env{
					FS:     denyFS{FS: fsys, denied: map[string]bool{"etc/ufw/user.rules": true}},
					Docker: fakeDocker{containers: []discovery.Container{webContainer("0.0.0.0")}},
				}
			},
			want: []string{
				"medium ports/docker-published container web 0.0.0.0:8080->80/tcp",
				"medium ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"medium ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"medium ports/host-listener host 0.0.0.0:68 (dhclient)",
				"info ports/ufw-rules-unreadable host /etc/ufw",
			},
		},
		{
			name: "localhost-only container ports are not reported",
			env: func(_ *testing.T) *discovery.Env {
				db := discovery.Container{ID: "db1", Name: "db", Image: "postgres:17", Ports: []discovery.PublishedPort{
					{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: 5432, ContainerPort: 5432, Protocol: "tcp"},
				}}
				return &discovery.Env{FS: fstest.MapFS{}, Docker: fakeDocker{containers: []discovery.Container{db}}}
			},
			want: []string{},
		},
		{
			name: "kubernetes services and ingresses",
			env: func(t *testing.T) *discovery.Env {
				return &discovery.Env{FS: fixtureFS(t), Kubernetes: fakeKube{
					services: []discovery.Service{
						{Namespace: "default", Name: "api", Type: "NodePort", Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 80, NodePort: 30064}}},
						{Namespace: "kube-system", Name: "traefik", Type: "LoadBalancer", ExternalIPs: []string{"203.0.113.10"},
							Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 443, NodePort: 31443}}},
						{Namespace: "default", Name: "internal", Type: "ClusterIP", Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 80}}},
					},
					ingresses: []discovery.Ingress{
						{Namespace: "default", Name: "site", Hosts: []string{"example.com"}, TLS: true},
						{Namespace: "default", Name: "legacy", Hosts: []string{"old.example.com"}},
					},
				}}
			},
			want: []string{
				"medium ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"medium ports/host-listener host 0.0.0.0:68 (dhclient)",
				"medium ports/host-listener host 0.0.0.0:8080,[::]:8080 (docker-proxy)",
				"medium ports/k8s-nodeport k8s service default/api",
				"medium ports/k8s-loadbalancer k8s service kube-system/traefik",
				"low ports/k8s-ingress k8s ingress default/legacy",
				"info ports/k8s-ingress k8s ingress default/site",
			},
		},
		{
			name: "a failing source still returns findings from the others",
			env: func(t *testing.T) *discovery.Env {
				return &discovery.Env{FS: fixtureFS(t), Docker: fakeDocker{err: errDaemon}}
			},
			want: []string{
				"medium ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
				"medium ports/host-listener host 0.0.0.0:30064 (k3s-server)",
				"medium ports/host-listener host 0.0.0.0:68 (dhclient)",
				"medium ports/host-listener host 0.0.0.0:8080,[::]:8080 (docker-proxy)",
			},
			wantErr: errDaemon,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := New().Run(t.Context(), tt.env(t))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			got := summarize(findings)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("findings:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(tt.want, "\n     "))
			}
			for _, f := range findings {
				if f.Module != name || f.Title == "" || f.Detail == "" {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
		})
	}
}

func TestBypassFindingExplainsDockerChain(t *testing.T) {
	env := &discovery.Env{
		FS:     withUFW(fstest.MapFS{}, true, "DROP", allowSSH),
		Docker: fakeDocker{containers: []discovery.Container{webContainer("0.0.0.0")}},
	}
	findings, err := New().Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Rule != RuleDockerIgnoresUFW {
		t.Fatalf("unexpected findings: %v", summarize(findings))
	}
	f := findings[0]
	for _, want := range []string{"DOCKER chain", "UFW"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail %q does not mention %q", f.Detail, want)
		}
	}
	for _, want := range []string{"127.0.0.1:8080:80", "DOCKER-USER"} {
		if !strings.Contains(f.Remediation, want) {
			t.Errorf("remediation %q does not mention %q", f.Remediation, want)
		}
	}
}

func TestRunRejectsCorruptUFWConfigGracefully(t *testing.T) {
	fsys := withUFW(fstest.MapFS{}, true, "DROP", "### tuple ### allow tcp 99999 0.0.0.0/0 any 0.0.0.0/0 in\n")
	env := &discovery.Env{FS: fsys, Docker: fakeDocker{containers: []discovery.Container{webContainer("0.0.0.0")}}}
	findings, err := New().Run(t.Context(), env)
	if err == nil {
		t.Fatal("expected an error for the corrupt rules file")
	}
	// Without trustworthy rules the verdict is unknown, never "blocked".
	if got := summarize(findings); !slices.Equal(got, []string{
		"medium ports/docker-published container web 0.0.0.0:8080->80/tcp",
		"info ports/ufw-rules-unreadable host /etc/ufw",
	}) {
		t.Fatalf("findings: %v", got)
	}
}

var _ fs.FS = denyFS{}
