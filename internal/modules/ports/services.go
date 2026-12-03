package ports

import (
	"slices"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// category groups services that share a one-line fix in the "How to fix"
// section. remedy is the full remediation for a host listener, with {port}
// and {proto} replaced; it must agree with fix.
type category struct {
	topic  string
	fix    string
	remedy string
}

var (
	catData = category{
		topic:  "Databases, caches & registries",
		fix:    "Keep internal (localhost / ClusterIP), or allow only trusted IPs",
		remedy: "Bind it to 127.0.0.1 or ::1 if only local clients use it. Otherwise enable authentication and allow only trusted IPs, e.g. `ufw allow from <trusted-ip> to any port {port} proto {proto}`.",
	}
	catControl = category{
		topic:  "Control-plane & overlay ports",
		fix:    "Never expose publicly; restrict to the private network",
		remedy: "Never make this port reachable from the internet. Allow it only from the cluster's private network, in the provider firewall or with UFW (e.g. `ufw allow from 10.0.0.0/8 to any port {port} proto {proto}`).",
	}
	catKubeAPI = category{
		topic:  "Kubernetes API",
		fix:    "Allow only trusted IPs (admins, CI)",
		remedy: "Allow only the IPs of admins and CI, e.g. `ufw allow from <admin-ip> to any port {port} proto {proto}`, or reach the API through a VPN or an SSH tunnel.",
	}
	catSSH = category{
		topic:  "SSH",
		fix:    "Key-only auth; allow only trusted IPs where possible",
		remedy: "Use key-only authentication (PasswordAuthentication no, PermitRootLogin prohibit-password) and, where possible, allow only trusted IPs, e.g. `ufw allow from <trusted-ip> to any port {port} proto {proto}`.",
	}
	catMetrics = category{
		topic:  "Metrics exporters",
		fix:    "Allow only your Prometheus server",
		remedy: "Allow only your Prometheus server, e.g. `ufw allow from <prometheus-ip> to any port {port} proto {proto}`, or bind the exporter to a private address.",
	}
	catVPN = category{
		topic:  "VPN",
		fix:    "Usually intentional; keep peer keys private",
		remedy: "This is usually intentional. Keep peer keys private and remove peers that are no longer used.",
	}
	catOther = category{
		topic:  "Other exposed ports",
		fix:    "Bind to localhost if not needed externally, or allow only trusted IPs",
		remedy: "If the service is only used locally, bind it to 127.0.0.1 or ::1. Otherwise allow only trusted sources, e.g. `ufw allow from <trusted-ip> to any port {port} proto {proto}`.",
	}
	catWeb = category{
		topic:  "Web servers",
		fix:    "Keep the web server and TLS config up to date",
		remedy: "Keep the web server and its TLS configuration up to date, redirect HTTP to HTTPS and keep admin and status pages (such as /server-status or /nginx_status) private.",
	}
	catWebAlt = category{
		topic:  "Other HTTP ports",
		fix:    "Serve it through the reverse proxy on 443, or allow only trusted IPs",
		remedy: "Serve it through the reverse proxy on 443, or allow only trusted IPs, e.g. `ufw allow from <trusted-ip> to any port {port} proto {proto}`.",
	}
	catIngressCtl = category{topic: "Ingress controller", fix: "Expected; serve HTTPS and keep it updated"}
	catIngress    = category{topic: "Ingresses", fix: "Add TLS (e.g. cert-manager) and redirect HTTP to HTTPS"}
	catDockerUFW  = category{topic: "Docker & UFW", fix: "Publish on 127.0.0.1, or filter in the DOCKER-USER chain"}
)

// hostRemedy is the full remediation for a host listener in this category.
func (c category) hostRemedy(k portKey) string {
	r := c.remedy
	if r == "" {
		r = catOther.remedy
	}
	return strings.NewReplacer("{port}", strconv.Itoa(int(k.port)), "{proto}", k.proto).Replace(r)
}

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
	{port: 80, proto: "tcp", name: "HTTP", severity: report.SeverityLow, cat: catWeb,
		risk: "Plain HTTP is unencrypted; public web servers are probed constantly for outdated software and exposed admin pages."},
	{port: 443, proto: "tcp", name: "HTTPS", severity: report.SeverityLow, cat: catWeb,
		risk: "Public web servers are probed constantly for outdated software, weak TLS settings and exposed admin pages."},
	{port: 443, proto: "udp", name: "HTTPS (QUIC)", severity: report.SeverityLow, cat: catWeb,
		risk: "Public web servers are probed constantly for outdated software, weak TLS settings and exposed admin pages."},
	{port: 8080, proto: "tcp", name: "HTTP (alt)", severity: report.SeverityMedium, cat: catWebAlt,
		risk: "Port 8080 usually serves an admin panel, an application server or a development server, which are rarely hardened for public access."},
	{port: 8443, proto: "tcp", name: "HTTPS (alt)", severity: report.SeverityMedium, cat: catWebAlt,
		risk: "Port 8443 usually serves an admin panel or an application server, which are rarely hardened for public access."},
	// A web server on any other port is recognised by its process or image
	// name; port 0 never matches a port lookup.
	{proto: "tcp", name: "HTTP", severity: report.SeverityMedium, cat: catWebAlt,
		risk:    "A web server on a non-standard port is usually an admin panel, an application or a development server, which are rarely hardened for public access.",
		aliases: webServers},
	{port: 51820, proto: "udp", name: "WireGuard", severity: report.SeverityLow, cat: catVPN,
		risk:    "WireGuard only answers authenticated peers, so this is usually intentional.",
		aliases: []string{"wireguard"},
		kernel:  "No process holds this socket: it belongs to a kernel WireGuard interface."},
}

// webServers are process and image names of common web servers and reverse
// proxies.
var webServers = []string{"nginx", "apache2", "httpd", "caddy", "haproxy", "traefik", "envoy"}

// webPorts are the standard public HTTP(S) ports, where a web server is
// expected rather than a risk.
func webPort(k portKey) bool { return k.port == 80 || k.port == 443 }

// publicWeb reclassifies a web service published on a non-standard port
// (e.g. nginx with -p 8080:80): what matters is the port the world sees.
func publicWeb(svc knownService, public portKey) knownService {
	if svc.cat != catWeb || webPort(public) {
		return svc
	}
	alt := svc
	alt.severity, alt.cat = report.SeverityMedium, catWebAlt
	alt.risk = "A web server on a non-standard port is usually an admin panel, an application or a development server, which are rarely hardened for public access."
	return alt
}

// ignoredPorts are client sockets that look like listeners but accept no
// connections from other hosts (DHCP and DHCPv6 clients).
var ignoredPorts = map[portKey]bool{
	{proto: "udp", port: 68}:  true,
	{proto: "udp", port: 546}: true,
}

func lookupPort(proto string, port uint16) (knownService, bool) {
	for _, s := range knownServices {
		if s.port != 0 && s.port == port && s.proto == proto {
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

// notWeb drops web server matches from a candidate.
func notWeb(c func() (knownService, bool)) func() (knownService, bool) {
	return func() (knownService, bool) {
		s, ok := c()
		if ok && (s.cat == catWeb || s.cat == catWebAlt) {
			return knownService{}, false
		}
		return s, ok
	}
}
