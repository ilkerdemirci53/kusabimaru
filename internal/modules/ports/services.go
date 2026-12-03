package ports

import (
	"slices"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// category groups services that share a one-line fix in the "How to fix"
// section.
type category struct {
	topic string
	fix   string
}

var (
	catData       = category{"Databases, caches & registries", "Keep internal (localhost / ClusterIP), or allow only trusted IPs"}
	catControl    = category{"Control-plane & overlay ports", "Never expose publicly; restrict to the private network"}
	catKubeAPI    = category{"Kubernetes API", "Allow only trusted IPs (admins, CI)"}
	catSSH        = category{"SSH", "Key-only auth; allow only trusted IPs where possible"}
	catMetrics    = category{"Metrics exporters", "Allow only your Prometheus server"}
	catVPN        = category{"VPN", "Usually intentional; keep peer keys private"}
	catOther      = category{"Other exposed ports", "Bind to localhost if not needed externally, or allow only trusted IPs"}
	catIngressCtl = category{"Ingress controller", "Expected; serve HTTPS and keep it updated"}
	catIngress    = category{"Ingresses", "Add TLS (e.g. cert-manager) and redirect HTTP to HTTPS"}
	catDockerUFW  = category{"Docker & UFW", "Publish on 127.0.0.1, or filter in the DOCKER-USER chain"}
)

// knownService describes a well-known port. To recognise a new service, add
// one entry to knownServices.
type knownService struct {
	port     uint16
	proto    string
	name     string
	severity report.Severity
	risk     string
	cat      category
	// aliases are Kubernetes port names, process names and image names that
	// identify the service when it runs on a non-standard port.
	aliases []string
	// kernel explains a socket that no process holds (tunnel endpoints).
	kernel string
}

var knownServices = []knownService{
	{port: 6379, proto: "tcp", name: "Redis", severity: report.SeverityHigh, cat: catData,
		risk:    "Redis has no authentication by default; exposed instances are routinely wiped, ransomed or used for remote code execution.",
		aliases: []string{"redis", "redis-server"}},
	{port: 5432, proto: "tcp", name: "PostgreSQL", severity: report.SeverityHigh, cat: catData,
		risk:    "An exposed PostgreSQL server invites password brute force and attacks on unpatched versions.",
		aliases: []string{"postgres", "postgresql"}},
	{port: 3306, proto: "tcp", name: "MySQL", severity: report.SeverityHigh, cat: catData,
		risk:    "An exposed MySQL/MariaDB server invites password brute force and attacks on unpatched versions.",
		aliases: []string{"mysql", "mysqld", "mariadb", "mariadbd"}},
	{port: 27017, proto: "tcp", name: "MongoDB", severity: report.SeverityHigh, cat: catData,
		risk:    "MongoDB without access control exposes every database; exposed instances are a common ransom target.",
		aliases: []string{"mongo", "mongodb", "mongod"}},
	{port: 9200, proto: "tcp", name: "Elasticsearch", severity: report.SeverityHigh, cat: catData,
		risk:    "The Elasticsearch HTTP API can read and delete every index; misconfigured clusters have no authentication.",
		aliases: []string{"elasticsearch"}},
	{port: 9300, proto: "tcp", name: "Elasticsearch transport", severity: report.SeverityHigh, cat: catData,
		risk: "The Elasticsearch transport port is meant for node-to-node traffic only."},
	{port: 11211, proto: "tcp", name: "Memcached", severity: report.SeverityHigh, cat: catData,
		risk:    "Memcached has no authentication and leaks cached data to anyone.",
		aliases: []string{"memcached"}},
	{port: 11211, proto: "udp", name: "Memcached", severity: report.SeverityHigh, cat: catData,
		risk: "Memcached over UDP leaks cached data and is abused for DDoS amplification."},
	{port: 5000, proto: "tcp", name: "Container registry", severity: report.SeverityHigh, cat: catData,
		risk:    "A registry without authentication lets anyone pull, and possibly push, images.",
		aliases: []string{"registry", "docker-registry"}},
	{port: 2375, proto: "tcp", name: "Docker API", severity: report.SeverityCritical, cat: catControl,
		risk: "The unencrypted Docker API gives anyone root access to the host."},
	{port: 2376, proto: "tcp", name: "Docker API (TLS)", severity: report.SeverityCritical, cat: catControl,
		risk: "The Docker API controls the host as root; even with TLS it must not be public."},
	{port: 2379, proto: "tcp", name: "etcd", severity: report.SeverityCritical, cat: catControl,
		risk:    "etcd stores every Kubernetes secret; access means taking over the cluster.",
		aliases: []string{"etcd"}},
	{port: 2380, proto: "tcp", name: "etcd peer", severity: report.SeverityCritical, cat: catControl,
		risk: "The etcd peer port replicates the cluster state, including every secret."},
	{port: 10250, proto: "tcp", name: "kubelet", severity: report.SeverityCritical, cat: catControl,
		risk: "The kubelet API can run commands in every pod on this node."},
	{port: 8472, proto: "udp", name: "flannel VXLAN", severity: report.SeverityCritical, cat: catControl,
		risk:   "VXLAN is unauthenticated: anyone who can reach it can inject packets into the pod network.",
		kernel: "No process holds this socket: it is the kernel's VXLAN tunnel endpoint used by flannel (k3s pod network)."},
	{port: 4789, proto: "udp", name: "VXLAN", severity: report.SeverityCritical, cat: catControl,
		risk:   "VXLAN is unauthenticated: anyone who can reach it can inject packets into the overlay network.",
		kernel: "No process holds this socket: it is a kernel VXLAN tunnel endpoint."},
	{port: 6443, proto: "tcp", name: "Kubernetes API", severity: report.SeverityMedium, cat: catKubeAPI,
		risk: "The Kubernetes API requires authentication, but exposing it invites brute force and attacks on API server vulnerabilities."},
	{port: 9100, proto: "tcp", name: "node_exporter", severity: report.SeverityLow, cat: catMetrics,
		risk:    "node_exporter reveals detailed host information (versions, mounts, network) to anyone.",
		aliases: []string{"node_exporter", "node-exporter"}},
	{port: 22, proto: "tcp", name: "SSH", severity: report.SeverityLow, cat: catSSH,
		risk:    "SSH is usually meant to be reachable, but it attracts constant brute-force attempts.",
		aliases: []string{"ssh", "sshd"}},
	{port: 51820, proto: "udp", name: "WireGuard", severity: report.SeverityLow, cat: catVPN,
		risk:    "WireGuard only answers authenticated peers, so this is usually intentional.",
		aliases: []string{"wireguard"},
		kernel:  "No process holds this socket: it belongs to a kernel WireGuard interface."},
}

// ignoredPorts are client sockets that look like listeners but accept no
// connections from other hosts (DHCP and DHCPv6 clients).
var ignoredPorts = map[portKey]bool{
	{proto: "udp", port: 68}:  true,
	{proto: "udp", port: 546}: true,
}

func lookupPort(proto string, port uint16) (knownService, bool) {
	for _, s := range knownServices {
		if s.port == port && s.proto == proto {
			return s, true
		}
	}
	return knownService{}, false
}

// lookupName matches a port, process or image name against the aliases.
func lookupName(proto, name string) (knownService, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return knownService{}, false
	}
	for _, s := range knownServices {
		if s.proto == proto && slices.Contains(s.aliases, name) {
			return s, true
		}
	}
	return knownService{}, false
}

// classify returns the first known service matching any of the candidates,
// tried in order. Unknown services get a neutral classification.
func classify(candidates ...func() (knownService, bool)) (knownService, bool) {
	for _, c := range candidates {
		if s, ok := c(); ok {
			return s, true
		}
	}
	return knownService{name: "unknown service", severity: report.SeverityMedium, cat: catOther,
		risk: "kusabi does not recognise this service; every service reachable from the internet widens the attack surface."}, false
}

func byPort(proto string, port int64) func() (knownService, bool) {
	return func() (knownService, bool) {
		if port <= 0 || port > 65535 {
			return knownService{}, false
		}
		return lookupPort(proto, uint16(port))
	}
}

func byName(proto, name string) func() (knownService, bool) {
	return func() (knownService, bool) { return lookupName(proto, name) }
}

// imageName reduces "docker.io/library/redis:7-alpine" to "redis".
func imageName(image string) string {
	if i := strings.LastIndex(image, "/"); i >= 0 {
		image = image[i+1:]
	}
	if i := strings.IndexAny(image, ":@"); i >= 0 {
		image = image[:i]
	}
	return image
}
