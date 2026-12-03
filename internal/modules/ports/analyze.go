package ports

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/firewall"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// Rule identifiers emitted by this module.
const (
	RuleHostListener       = "ports/host-listener"
	RuleDockerPublished    = "ports/docker-published"
	RuleDockerUFWBypass    = "ports/docker-ufw-bypass" // #nosec G101 -- rule identifier, not a credential
	RuleK8sNodePort        = "ports/k8s-nodeport"
	RuleK8sLoadBalancer    = "ports/k8s-loadbalancer"
	RuleK8sIngress         = "ports/k8s-ingress"
	RuleUFWRulesUnreadable = "ports/ufw-rules-unreadable"
)

type input struct {
	firewall   *firewall.UFW
	listeners  []listener
	containers []discovery.Container
	services   []discovery.Service
	ingresses  []discovery.Ingress
}

// portKey identifies a host port independently of the address it is bound to.
type portKey struct {
	proto string
	port  uint16
}

func (k portKey) String() string { return fmt.Sprintf("%d/%s", k.port, k.proto) }

// analyze turns raw observations into findings. Host listeners that belong to
// a Docker or Kubernetes port are reported once, attributed to the owner.
func analyze(in input) []report.Finding {
	claimed := map[portKey]bool{}
	var out []report.Finding

	if in.firewall.Enabled && !in.firewall.RulesReadable {
		out = append(out, ufwUnreadableFinding())
	}
	out = append(out, containerFindings(in.containers, in.firewall, claimed)...)
	out = append(out, serviceFindings(in.services, claimed)...)
	out = append(out, ingressFindings(in.ingresses)...)
	out = append(out, listenerFindings(in.listeners, in.firewall, claimed)...)
	report.Sort(out)
	return out
}

// exposed reports whether an address is reachable from other hosts. An
// invalid address means "all interfaces" (Docker's empty HostIP).
func exposed(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap()
	return !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
}

func allInterfaces(addrs []netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !a.IsValid() || a.IsUnspecified() })
}

func endpoint(a netip.Addr, port uint16) string {
	if !a.IsValid() {
		return "*:" + strconv.Itoa(int(port))
	}
	return netip.AddrPortFrom(a, port).String()
}

func scopeText(addrs []netip.Addr) string {
	if allInterfaces(addrs) {
		return "on all interfaces"
	}
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return "on " + strings.Join(parts, ", ")
}

type containerPort struct {
	container     discovery.Container
	key           portKey
	containerPort uint16
	addrs         []netip.Addr
}

func containerFindings(containers []discovery.Container, fw *firewall.UFW, claimed map[portKey]bool) []report.Finding {
	var groups []*containerPort
	index := map[string]*containerPort{}
	for _, c := range containers {
		for _, p := range c.Ports {
			if !exposed(p.HostIP) {
				continue
			}
			key := portKey{proto: p.Protocol, port: p.HostPort}
			id := c.ID + "|" + key.String()
			g, ok := index[id]
			if !ok {
				g = &containerPort{container: c, key: key, containerPort: p.ContainerPort}
				index[id] = g
				groups = append(groups, g)
			}
			g.addrs = append(g.addrs, p.HostIP)
		}
	}

	out := make([]report.Finding, 0, len(groups))
	for _, g := range groups {
		claimed[g.key] = true
		out = append(out, containerFinding(g, fw.Check(g.key.proto, g.key.port)))
	}
	return out
}

func containerFinding(g *containerPort, verdict firewall.Verdict) report.Finding {
	c := g.container
	label := c.Name
	if label == "" {
		label = shortID(c.ID)
	}
	eps := make([]string, len(g.addrs))
	for i, a := range g.addrs {
		eps[i] = endpoint(a, g.key.port)
	}
	resource := fmt.Sprintf("container %s %s->%d/%s", label, strings.Join(eps, ","), g.containerPort, g.key.proto)
	published := fmt.Sprintf("Container %s (image %s) publishes %s %s.", label, c.Image, g.key, scopeText(g.addrs))
	bindLocal := fmt.Sprintf("If it only needs local access, publish it on localhost instead (-p 127.0.0.1:%d:%d, or \"127.0.0.1:%d:%d\" in compose) and put a reverse proxy in front.",
		g.key.port, g.containerPort, g.key.port, g.containerPort)

	f := report.Finding{Module: name, Rule: RuleDockerPublished, Resource: resource}
	switch verdict {
	case firewall.VerdictDenied:
		f.Rule = RuleDockerUFWBypass
		f.Severity = report.SeverityHigh
		f.Title = fmt.Sprintf("Docker exposes %s although UFW does not allow it", g.key)
		f.Detail = published + " UFW is active and does not allow this port, but Docker publishes ports with its own iptables rules " +
			"(NAT to the DOCKER chain, then FORWARD), which are evaluated before UFW's INPUT rules. " +
			"The port is therefore reachable from the internet even though `ufw status` suggests otherwise."
		f.Remediation = bindLocal + " To keep it public but filtered, add rules to the DOCKER-USER iptables chain " +
			"(for example with the ufw-docker approach); allowing or denying the port in UFW alone has no effect."
	case firewall.VerdictAllowed:
		f.Severity = report.SeverityLow
		f.Title = fmt.Sprintf("Container %s publishes %s %s (allowed by UFW)", label, g.key, scopeText(g.addrs))
		f.Detail = published + " UFW allows this port, so the exposure looks intentional. Note that Docker bypasses UFW, so later UFW changes will not restrict it."
		f.Remediation = bindLocal
	case firewall.VerdictUnknown:
		f.Severity = report.SeverityMedium
		f.Title = fmt.Sprintf("Container %s publishes %s %s", label, g.key, scopeText(g.addrs))
		f.Detail = published + " UFW is active but its rules could not be read (run as root), so a UFW bypass cannot be ruled out."
		f.Remediation = bindLocal
	default:
		f.Severity = report.SeverityMedium
		f.Title = fmt.Sprintf("Container %s publishes %s %s", label, g.key, scopeText(g.addrs))
		f.Detail = published + " No active UFW firewall was found, so it is reachable from any network this host is on."
		f.Remediation = bindLocal + " Otherwise restrict access in the DOCKER-USER iptables chain."
	}
	return f
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func serviceFindings(services []discovery.Service, claimed map[portKey]bool) []report.Finding {
	var out []report.Finding
	for _, s := range services {
		if s.Type != "NodePort" && s.Type != "LoadBalancer" {
			continue
		}
		var nodePorts, lbPorts []string
		for _, p := range s.Ports {
			proto := cmp.Or(p.Protocol, "tcp")
			if p.NodePort > 0 && p.NodePort <= 65535 {
				k := portKey{proto: proto, port: uint16(p.NodePort)}
				claimed[k] = true
				nodePorts = append(nodePorts, k.String())
			}
			if s.Type == "LoadBalancer" && p.Port > 0 && p.Port <= 65535 {
				k := portKey{proto: proto, port: uint16(p.Port)}
				claimed[k] = true
				lbPorts = append(lbPorts, k.String())
			}
		}

		ref := s.Namespace + "/" + s.Name
		f := report.Finding{
			Module:   name,
			Severity: report.SeverityMedium,
			Resource: "k8s service " + ref,
		}
		if s.Type == "NodePort" {
			f.Rule = RuleK8sNodePort
			f.Title = fmt.Sprintf("Service %s is exposed on every node via NodePort %s", ref, strings.Join(nodePorts, ", "))
			f.Detail = "NodePort services accept traffic on these ports on all node addresses, including public ones."
			f.Remediation = "Use a ClusterIP service behind an Ingress, or make sure the node firewall only allows trusted sources to the NodePort range (30000-32767)."
		} else {
			f.Rule = RuleK8sLoadBalancer
			f.Title = fmt.Sprintf("Service %s is exposed through a LoadBalancer on %s", ref, strings.Join(lbPorts, ", "))
			f.Detail = "LoadBalancer services are published on external addresses"
			if len(s.ExternalIPs) > 0 {
				f.Detail += " (" + strings.Join(s.ExternalIPs, ", ") + ")"
			}
			f.Detail += "; on k3s the built-in ServiceLB binds them on every node."
			if len(nodePorts) > 0 {
				f.Detail += " NodePorts " + strings.Join(nodePorts, ", ") + " are allocated as well."
			}
			f.Remediation = "Expose HTTP services through an Ingress instead, restrict sources with spec.loadBalancerSourceRanges, or switch the service to ClusterIP if it does not need to be public."
		}
		out = append(out, f)
	}
	return out
}

func ingressFindings(ingresses []discovery.Ingress) []report.Finding {
	var out []report.Finding
	for _, in := range ingresses {
		ref := in.Namespace + "/" + in.Name
		f := report.Finding{
			Module:   name,
			Rule:     RuleK8sIngress,
			Severity: report.SeverityInfo,
			Resource: "k8s ingress " + ref,
			Title:    fmt.Sprintf("Ingress %s routes external traffic for %s", ref, strings.Join(in.Hosts, ", ")),
			Detail:   "These hosts are served publicly by the ingress controller.",
		}
		if !in.TLS {
			f.Severity = report.SeverityLow
			f.Detail += " No TLS section is configured, so traffic may be served over plain HTTP."
			f.Remediation = "Add a tls section (for example with cert-manager) and redirect HTTP to HTTPS."
		}
		out = append(out, f)
	}
	return out
}

type hostPort struct {
	key       portKey
	addrs     []netip.Addr
	processes []string
}

func listenerFindings(listeners []listener, fw *firewall.UFW, claimed map[portKey]bool) []report.Finding {
	var groups []*hostPort
	index := map[portKey]*hostPort{}
	for _, l := range listeners {
		key := portKey{proto: l.Proto, port: l.Port}
		if !exposed(l.Addr) || claimed[key] {
			continue
		}
		g, ok := index[key]
		if !ok {
			g = &hostPort{key: key}
			index[key] = g
			groups = append(groups, g)
		}
		if !slices.Contains(g.addrs, l.Addr) {
			g.addrs = append(g.addrs, l.Addr)
		}
		if l.Process != "" && !slices.Contains(g.processes, l.Process) {
			g.processes = append(g.processes, l.Process)
		}
	}

	out := make([]report.Finding, 0, len(groups))
	for _, g := range groups {
		out = append(out, listenerFinding(g, fw.Check(g.key.proto, g.key.port)))
	}
	return out
}

func listenerFinding(g *hostPort, verdict firewall.Verdict) report.Finding {
	who := "A process"
	procs := ""
	if len(g.processes) > 0 {
		who = strings.Join(g.processes, ", ")
		procs = " (" + who + ")"
	}
	eps := make([]string, len(g.addrs))
	for i, a := range g.addrs {
		eps[i] = endpoint(a, g.key.port)
	}

	f := report.Finding{
		Module:   name,
		Rule:     RuleHostListener,
		Resource: "host " + strings.Join(eps, ",") + procs,
		Title:    fmt.Sprintf("%s listens on %s %s", who, g.key, scopeText(g.addrs)),
		Remediation: fmt.Sprintf("If the service is only used locally, bind it to 127.0.0.1 or ::1. Otherwise allow only trusted sources, e.g. `ufw allow from <trusted-ip> to any port %d proto %s`.",
			g.key.port, g.key.proto),
	}
	switch verdict {
	case firewall.VerdictDenied:
		f.Severity = report.SeverityInfo
		f.Title += " (blocked by UFW)"
		f.Detail = "UFW does not allow this port, so it should not be reachable from outside. Binding it to localhost removes the dependency on the firewall."
	case firewall.VerdictAllowed:
		f.Severity = report.SeverityLow
		f.Title += " (allowed by UFW)"
		f.Detail = "UFW allows this port from any source, so the exposure looks intentional. Make sure the service is hardened and up to date."
	case firewall.VerdictUnknown:
		f.Severity = report.SeverityMedium
		f.Detail = "UFW is active but its rules could not be read (run as root), so it is unknown whether this port is filtered."
	default:
		f.Severity = report.SeverityMedium
		f.Detail = "No active UFW firewall was found, so this port is reachable from any network the host is on."
	}
	return f
}

func ufwUnreadableFinding() report.Finding {
	return report.Finding{
		Module:      name,
		Rule:        RuleUFWRulesUnreadable,
		Severity:    report.SeverityInfo,
		Title:       "UFW is active but its rules could not be read",
		Resource:    "host /etc/ufw",
		Detail:      "Without the rules kusabi cannot tell which ports UFW allows, so Docker UFW-bypass detection is disabled.",
		Remediation: "Run kusabi as root (sudo kusabi ports).",
	}
}
