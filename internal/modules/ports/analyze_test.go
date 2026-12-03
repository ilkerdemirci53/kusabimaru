package ports

import (
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/firewall"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

var noFirewall = &firewall.UFW{}

func hostListener(proto, addr string, port uint16, process string) listener {
	return listener{Proto: proto, Addr: netip.MustParseAddr(addr), Port: port, Process: process}
}

func analyzeOne(t *testing.T, in input) report.Finding {
	t.Helper()
	if in.firewall == nil {
		in.firewall = noFirewall
	}
	findings, _ := analyze(in)
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %v", len(findings), summarize(findings))
	}
	return findings[0]
}

// A.1: severity depends on what is exposed, from one table.
func TestKnownServiceSeverity(t *testing.T) {
	tests := []struct {
		name     string
		in       input
		wantName string
		wantSev  report.Severity
	}{
		{name: "redis by port", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 6379, "redis-server")}}, wantName: "Redis", wantSev: report.SeverityHigh},
		{name: "postgres", in: input{listeners: []listener{hostListener("tcp", "::", 5432, "postgres")}}, wantName: "PostgreSQL", wantSev: report.SeverityHigh},
		{name: "mysql", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 3306, "mysqld")}}, wantName: "MySQL", wantSev: report.SeverityHigh},
		{name: "mongodb", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 27017, "mongod")}}, wantName: "MongoDB", wantSev: report.SeverityHigh},
		{name: "elasticsearch transport", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 9300, "java")}}, wantName: "Elasticsearch transport", wantSev: report.SeverityHigh},
		{name: "memcached udp", in: input{listeners: []listener{hostListener("udp", "0.0.0.0", 11211, "memcached")}}, wantName: "Memcached", wantSev: report.SeverityHigh},
		{name: "registry", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 5000, "registry")}}, wantName: "Container registry", wantSev: report.SeverityHigh},
		{name: "docker api", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 2375, "dockerd")}}, wantName: "Docker API", wantSev: report.SeverityCritical},
		{name: "docker api tls", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 2376, "dockerd")}}, wantName: "Docker API (TLS)", wantSev: report.SeverityCritical},
		{name: "etcd", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 2379, "etcd")}}, wantName: "etcd", wantSev: report.SeverityCritical},
		{name: "etcd peer", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 2380, "etcd")}}, wantName: "etcd peer", wantSev: report.SeverityCritical},
		{name: "kubelet", in: input{listeners: []listener{hostListener("tcp", "::", 10250, "k3s-server")}}, wantName: "kubelet", wantSev: report.SeverityCritical},
		{name: "flannel vxlan", in: input{listeners: []listener{hostListener("udp", "0.0.0.0", 8472, "")}}, wantName: "flannel VXLAN", wantSev: report.SeverityCritical},
		{name: "kubernetes api", in: input{listeners: []listener{hostListener("tcp", "::", 6443, "k3s-server")}}, wantName: "Kubernetes API", wantSev: report.SeverityMedium},
		{name: "node_exporter", in: input{listeners: []listener{hostListener("tcp", "::", 9100, "node_exporter")}}, wantName: "node_exporter", wantSev: report.SeverityLow},
		{name: "ssh", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 22, "sshd")}}, wantName: "SSH", wantSev: report.SeverityLow},
		{name: "ssh on another port by process name", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 2222, "sshd")}}, wantName: "SSH", wantSev: report.SeverityLow},
		{name: "unknown port", in: input{listeners: []listener{hostListener("tcp", "0.0.0.0", 12345, "myapp")}}, wantName: "unknown service", wantSev: report.SeverityMedium},
		{name: "udp redis port is not redis", in: input{listeners: []listener{hostListener("udp", "0.0.0.0", 6379, "")}}, wantName: "unknown service", wantSev: report.SeverityMedium},
		{
			name: "container matched by container port",
			in: input{containers: []discovery.Container{{ID: "c1", Name: "cache", Image: "bitnami/valkey:8",
				Ports: []discovery.PublishedPort{{HostPort: 16379, ContainerPort: 6379, Protocol: "tcp"}}}}},
			wantName: "Redis", wantSev: report.SeverityHigh,
		},
		{
			name: "container matched by image name",
			in: input{containers: []discovery.Container{{ID: "c1", Name: "db", Image: "docker.io/library/mongo:8@sha256:abc",
				Ports: []discovery.PublishedPort{{HostPort: 40000, ContainerPort: 40000, Protocol: "tcp"}}}}},
			wantName: "MongoDB", wantSev: report.SeverityHigh,
		},
		{
			name: "nodeport matched by service port",
			in: input{services: []discovery.Service{{Namespace: "dev", Name: "cache", Type: "NodePort",
				Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 6379, TargetPort: 6379, NodePort: 30379}}}}},
			wantName: "Redis", wantSev: report.SeverityHigh,
		},
		{
			name: "nodeport matched by targetPort",
			in: input{services: []discovery.Service{{Namespace: "dev", Name: "db", Type: "NodePort",
				Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 80, TargetPort: 5432, NodePort: 30432}}}}},
			wantName: "PostgreSQL", wantSev: report.SeverityHigh,
		},
		{
			name: "nodeport matched by port name",
			in: input{services: []discovery.Service{{Namespace: "dev", Name: "db", Type: "NodePort",
				Ports: []discovery.ServicePort{{Name: "mysql", Protocol: "tcp", Port: 80, TargetPort: 8080, NodePort: 30306}}}}},
			wantName: "MySQL", wantSev: report.SeverityHigh,
		},
		{
			name: "nodeport matched by named targetPort",
			in: input{services: []discovery.Service{{Namespace: "dev", Name: "db", Type: "NodePort",
				Ports: []discovery.ServicePort{{Name: "tcp", Protocol: "tcp", Port: 80, TargetPortName: "mongodb", NodePort: 30017}}}}},
			wantName: "MongoDB", wantSev: report.SeverityHigh,
		},
		{
			name: "loadbalancer elasticsearch",
			in: input{services: []discovery.Service{{Namespace: "elastic", Name: "es", Type: "LoadBalancer",
				Ports: []discovery.ServicePort{{Name: "http", Protocol: "tcp", Port: 9200, TargetPort: 9200, NodePort: 31920}}}}},
			wantName: "Elasticsearch", wantSev: report.SeverityHigh,
		},
		{
			name: "unknown nodeport",
			in: input{services: []discovery.Service{{Namespace: "dev", Name: "web", Type: "NodePort",
				Ports: []discovery.ServicePort{{Name: "http", Protocol: "tcp", Port: 80, TargetPort: 8080, NodePort: 30080}}}}},
			wantName: "unknown service", wantSev: report.SeverityMedium,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, tt.in)
			if f.Summary.Name != tt.wantName || f.Severity != tt.wantSev {
				t.Fatalf("got %q %s, want %q %s", f.Summary.Name, f.Severity, tt.wantName, tt.wantSev)
			}
			if f.Summary.Fix == "" || f.Summary.FixTopic == "" || f.Detail == "" {
				t.Fatalf("missing fix or detail: %+v", f)
			}
		})
	}
}

func TestKnownServicesTableIsConsistent(t *testing.T) {
	seen := map[portKey]bool{}
	for _, s := range knownServices {
		k := portKey{proto: s.proto, port: s.port}
		if seen[k] {
			t.Errorf("duplicate entry for %s", k)
		}
		seen[k] = true
		if s.name == "" || s.risk == "" || s.cat.topic == "" || s.cat.fix == "" || s.cat.remedy == "" || (s.proto != "tcp" && s.proto != "udp") {
			t.Errorf("incomplete entry: %+v", s)
		}
	}
}

// A.2: the cluster's ingress controller on 80/443 is expected.
func TestIngressController(t *testing.T) {
	lb := func(ns, name string, port int32) discovery.Service {
		return discovery.Service{Namespace: ns, Name: name, Type: "LoadBalancer",
			Ports: []discovery.ServicePort{{Protocol: "tcp", Port: port, NodePort: 31000 + port}}}
	}
	tests := []struct {
		name     string
		svc      discovery.Service
		wantSev  report.Severity
		wantName string
	}{
		{name: "k3s traefik http", svc: lb("kube-system", "traefik", 80), wantSev: report.SeverityInfo, wantName: "traefik"},
		{name: "k3s traefik https", svc: lb("kube-system", "traefik", 443), wantSev: report.SeverityInfo, wantName: "traefik"},
		{name: "ingress-nginx", svc: lb("ingress-nginx", "ingress-nginx-controller", 443), wantSev: report.SeverityInfo, wantName: "ingress-nginx"},
		{name: "traefik in its own namespace", svc: lb("traefik", "traefik", 80), wantSev: report.SeverityInfo, wantName: "traefik"},
		{name: "traefik on another port", svc: lb("kube-system", "traefik", 9000), wantSev: report.SeverityMedium, wantName: "unknown service"},
		{name: "traefik-named app in a user namespace", svc: lb("default", "traefik", 80), wantSev: report.SeverityMedium, wantName: "unknown service"},
		{name: "other service in kube-system", svc: lb("kube-system", "metrics", 443), wantSev: report.SeverityMedium, wantName: "unknown service"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{services: []discovery.Service{tt.svc}})
			if f.Severity != tt.wantSev || f.Summary.Name != tt.wantName {
				t.Fatalf("got %s %q, want %s %q", f.Severity, f.Summary.Name, tt.wantSev, tt.wantName)
			}
			if tt.wantSev == report.SeverityInfo && strings.Contains(strings.ToLower(f.Remediation+f.Summary.Fix), "ingress controller") {
				t.Fatalf("controller must not be told to use an ingress: %q", f.Remediation)
			}
		})
	}
}

// A.3: DHCP client sockets are not listeners.
func TestDHCPClientPortsAreIgnored(t *testing.T) {
	tests := []struct {
		l    listener
		want int
	}{
		{l: hostListener("udp", "0.0.0.0", 68, "dhclient"), want: 0},
		{l: hostListener("udp", "10.0.0.5", 68, "systemd-networkd"), want: 0},
		{l: hostListener("udp", "::", 546, "systemd-networkd"), want: 0},
		{l: hostListener("tcp", "0.0.0.0", 68, "something"), want: 1},
		{l: hostListener("udp", "0.0.0.0", 67, "dnsmasq"), want: 1},
	}
	for _, tt := range tests {
		findings, _ := analyze(input{firewall: noFirewall, listeners: []listener{tt.l}})
		if len(findings) != tt.want {
			t.Errorf("%s/%d: got %d findings, want %d", tt.l.Proto, tt.l.Port, len(findings), tt.want)
		}
	}
}

// A.4: systemd socket activation shares the socket with PID 1.
func TestOwnerLabel(t *testing.T) {
	tests := []struct {
		name string
		hs   []holder
		want string
	}{
		{name: "single process", hs: []holder{{pid: 812, comm: "sshd"}}, want: "sshd"},
		{name: "pid 1 is dropped", hs: []holder{{pid: 1, comm: "systemd"}, {pid: 812, comm: "sshd"}}, want: "sshd"},
		{name: "pid 1 alone is kept", hs: []holder{{pid: 1, comm: "systemd"}}, want: "systemd"},
		{name: "several holders are listed", hs: []holder{{pid: 1, comm: "systemd"}, {pid: 30, comm: "nginx"}, {pid: 31, comm: "nginx"}, {pid: 20, comm: "haproxy"}}, want: "haproxy, nginx"},
		{name: "unreadable comm", hs: []holder{{pid: 5, comm: ""}}, want: ""},
	}
	for _, tt := range tests {
		if got := ownerLabel(tt.hs); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}

	fsys := fstest.MapFS{}
	addProcess(fsys, "1", "systemd", map[string]string{"40": "socket:[777]"})
	addProcess(fsys, "812", "sshd", map[string]string{"3": "socket:[777]"})
	if got := processNames(t.Context(), fsys, map[uint64]bool{777: true}); got[777] != "sshd" {
		t.Fatalf("processNames = %v", got)
	}
}

// A.5: unowned sockets are kernel sockets when kusabi can see every process.
func TestKernelSockets(t *testing.T) {
	tests := []struct {
		name       string
		l          listener
		root       bool
		wantSource string
		wantName   string
		wantDetail string
	}{
		{name: "flannel", l: hostListener("udp", "0.0.0.0", 8472, ""), root: true, wantSource: "kernel socket", wantName: "flannel VXLAN", wantDetail: "VXLAN tunnel endpoint used by flannel"},
		{name: "vxlan", l: hostListener("udp", "0.0.0.0", 4789, ""), root: true, wantSource: "kernel socket", wantName: "VXLAN", wantDetail: "kernel VXLAN tunnel endpoint"},
		{name: "wireguard", l: hostListener("udp", "::", 51820, ""), root: true, wantSource: "kernel socket", wantName: "WireGuard", wantDetail: "kernel WireGuard interface"},
		{name: "other kernel socket", l: hostListener("udp", "0.0.0.0", 7777, ""), root: true, wantSource: "kernel socket", wantName: "unknown service", wantDetail: "belongs to the kernel"},
		{name: "not root: owner unknown", l: hostListener("udp", "0.0.0.0", 8472, ""), wantSource: "unknown process", wantName: "flannel VXLAN"},
		{name: "owned socket", l: hostListener("udp", "0.0.0.0", 51820, "wireguard-go"), root: true, wantSource: "wireguard-go", wantName: "WireGuard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{isRoot: tt.root, listeners: []listener{tt.l}})
			if f.Summary.Source != tt.wantSource || f.Summary.Name != tt.wantName {
				t.Fatalf("got %q %q", f.Summary.Source, f.Summary.Name)
			}
			if tt.wantDetail != "" && !strings.Contains(f.Detail, tt.wantDetail) {
				t.Fatalf("detail %q lacks %q", f.Detail, tt.wantDetail)
			}
			if tt.wantDetail == "" && strings.Contains(f.Detail, "kernel") {
				t.Fatalf("detail must not guess a kernel socket: %q", f.Detail)
			}
		})
	}
}

// A.6: spec.healthCheckNodePort belongs to its service.
func TestHealthCheckNodePort(t *testing.T) {
	es := discovery.Service{Namespace: "elastic", Name: "es", Type: "LoadBalancer", HealthCheckNodePort: 30774,
		Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 9200, NodePort: 31920}}}
	tests := []struct {
		name      string
		services  []discovery.Service
		listeners []listener
		want      []string
	}{
		{
			name:      "listener is folded into the service",
			services:  []discovery.Service{es},
			listeners: []listener{hostListener("tcp", "0.0.0.0", 30774, "k3s-server")},
			want:      []string{"high ports/k8s-loadbalancer k8s service elastic/es 9200/tcp->9200"},
		},
		{
			name:      "without the service the listener is reported",
			listeners: []listener{hostListener("tcp", "0.0.0.0", 30774, "k3s-server")},
			want:      []string{"medium ports/host-listener host 0.0.0.0:30774 (k3s-server)"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, _ := analyze(input{firewall: noFirewall, services: tt.services, listeners: tt.listeners})
			if got := summarize(findings); strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			if len(tt.services) > 0 && !strings.Contains(findings[0].Detail, "health check NodePort 30774/tcp") {
				t.Fatalf("detail lacks the health check port: %q", findings[0].Detail)
			}
		})
	}
}

// A.8: firewall notes are shared, not repeated in every finding.
func TestFirewallNotes(t *testing.T) {
	ssh := []listener{hostListener("tcp", "0.0.0.0", 22, "sshd")}
	tests := []struct {
		name string
		in   input
		want []string
	}{
		{name: "no ufw", in: input{firewall: &firewall.UFW{}, listeners: ssh}, want: []string{NoteNoFirewall}},
		{name: "no ufw and nothing exposed", in: input{firewall: &firewall.UFW{}}, want: nil},
		{name: "ufw active", in: input{firewall: &firewall.UFW{Enabled: true, RulesReadable: true}, listeners: ssh}, want: nil},
		{name: "ufw unreadable as root", in: input{firewall: &firewall.UFW{Enabled: true}, isRoot: true, listeners: ssh}, want: []string{NoteUFWUnread}},
		{name: "ufw unreadable without root", in: input{firewall: &firewall.UFW{Enabled: true}, listeners: ssh}, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, notes := analyze(tt.in)
			if strings.Join(notes, "|") != strings.Join(tt.want, "|") {
				t.Fatalf("notes = %q, want %q", notes, tt.want)
			}
			for _, f := range findings {
				if strings.Contains(f.Detail, "UFW") && !tt.in.firewall.Enabled {
					t.Errorf("detail repeats the firewall note: %q", f.Detail)
				}
			}
		})
	}
	if !strings.Contains(NoteNoFirewall, "Hetzner Cloud Firewall") {
		t.Fatal("note text changed")
	}
}

// The detailed fix of a host listener agrees with its "How to fix" line; the
// generic text is only for unknown services.
func TestHostRemediationMatchesCategory(t *testing.T) {
	tests := []struct {
		name      string
		l         listener
		wantFix   string
		wantText  []string
		wantTitle string
	}{
		{name: "node_exporter", l: hostListener("tcp", "::", 9100, "node_exporter"), wantFix: catMetrics.fix,
			wantText: []string{"Prometheus server", "port 9100 proto tcp"}, wantTitle: "node_exporter listens on 9100/tcp on all interfaces"},
		{name: "ssh", l: hostListener("tcp", "0.0.0.0", 22, "sshd"), wantFix: catSSH.fix,
			wantText: []string{"key-only authentication", "PasswordAuthentication no"}, wantTitle: "SSH (sshd) listens on 22/tcp on all interfaces"},
		{name: "redis", l: hostListener("tcp", "0.0.0.0", 6379, "redis-server"), wantFix: catData.fix,
			wantText: []string{"authentication", "trusted IPs"}, wantTitle: "Redis (redis-server) listens on 6379/tcp on all interfaces"},
		{name: "kubelet", l: hostListener("tcp", "::", 10250, "k3s-server"), wantFix: catControl.fix,
			wantText: []string{"Never make this port reachable", "private network"}},
		{name: "kubernetes api", l: hostListener("tcp", "::", 6443, "k3s-server"), wantFix: catKubeAPI.fix,
			wantText: []string{"admins and CI", "VPN"}},
		{name: "wireguard", l: hostListener("udp", "::", 51820, ""), wantFix: catVPN.fix, wantText: []string{"peer keys"}},
		{name: "unknown", l: hostListener("tcp", "0.0.0.0", 12345, "myapp"), wantFix: catOther.fix,
			wantText: []string{"If the service is only used locally", "port 12345 proto tcp"}, wantTitle: "unknown service (myapp) listens on 12345/tcp on all interfaces"},
	}
	generic := "If the service is only used locally"
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{isRoot: true, listeners: []listener{tt.l}})
			if f.Summary.Fix != tt.wantFix {
				t.Fatalf("short fix = %q, want %q", f.Summary.Fix, tt.wantFix)
			}
			for _, w := range tt.wantText {
				if !strings.Contains(f.Remediation, w) {
					t.Errorf("remediation %q lacks %q", f.Remediation, w)
				}
			}
			if tt.wantFix != catOther.fix && strings.Contains(f.Remediation, generic) {
				t.Errorf("known service got the generic fix: %q", f.Remediation)
			}
			if tt.wantTitle != "" && f.Title != tt.wantTitle {
				t.Errorf("title = %q, want %q", f.Title, tt.wantTitle)
			}
		})
	}
}

func TestWho(t *testing.T) {
	tests := []struct{ service, source, want string }{
		{"node_exporter", "node_exporter", "node_exporter"},
		{"etcd", "ETCD", "etcd"},
		{"Redis", "redis-server", "Redis (redis-server)"},
		{"flannel VXLAN", "kernel socket", "flannel VXLAN (kernel socket)"},
	}
	for _, tt := range tests {
		if got := who(tt.service, tt.source); got != tt.want {
			t.Errorf("who(%q, %q) = %q, want %q", tt.service, tt.source, got, tt.want)
		}
	}
}
