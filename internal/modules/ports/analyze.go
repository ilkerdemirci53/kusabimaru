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
	RuleHostListener     = "ports/host-listener"
	RuleDockerPublished  = "ports/docker-published"
	RuleDockerIgnoresUFW = "ports/docker-ufw-bypass"
	RuleK8sNodePort      = "ports/k8s-nodeport"
	RuleK8sLoadBalancer  = "ports/k8s-loadbalancer"
	RuleK8sIngress       = "ports/k8s-ingress"
)

// Notes shared by many findings, printed once per report.
const (
	NoteNoFirewall = "No host firewall (UFW) found. Provider firewalls such as Hetzner Cloud Firewall may still block these; kusabi can't see them."
	NoteUFWUnread  = "UFW is active but its rules could not be read, so kusabi cannot tell which ports it allows."
	okMessage      = "No exposed ports found"
)

const (
	sourceKernel  = "kernel socket"
	sourceUnknown = "unknown process"
	allIfaces     = "all interfaces"
)

type input struct {
	firewall   *firewall.UFW
	isRoot     bool
	listeners  []listener
	containers []discovery.Container
	services   []discovery.Service
	ingresses  []discovery.Ingress
	// hostAddrs are the host's interface addresses, used to tell the user
	// which address to test from outside.
	hostAddrs []netip.Addr
}

// portKey identifies a host port independently of the address it is bound to.
type portKey struct {
	proto string
	port  uint16
}

func (k portKey) String() string { return fmt.Sprintf("%d/%s", k.port, k.proto) }

// analyze turns raw observations into findings and shared notes. Host
// listeners that belong to a Docker or Kubernetes port are reported once,
// attributed to the owner.
func analyze(in input) ([]report.Finding, []string) {
	claimed := map[portKey]bool{}
	public := publicIP(in.hostAddrs)
	var out []report.Finding
	out = append(out, containerFindings(in.containers, in.firewall, claimed, public)...)
	out = append(out, serviceFindings(in.services, claimed, public)...)
	out = append(out, ingressFindings(in.ingresses)...)
	out = append(out, listenerFindings(in.listeners, in.firewall, in.isRoot, claimed, public)...)
	report.Sort(out)

	var notes []string
	switch {
	case len(out) == 0:
	case !in.firewall.Enabled:
		notes = append(notes, NoteNoFirewall)
	case !in.firewall.RulesReadable && in.isRoot:
		// Without root the global "not running as root" note covers this.
		notes = append(notes, NoteUFWUnread)
	}
	return out, notes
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

// location is the short form ("all interfaces" or the addresses).
func location(addrs []netip.Addr) string {
	if allInterfaces(addrs) {
		return allIfaces
	}
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}

// cgnat is the carrier-grade NAT range (also used by Tailscale): not
// reachable from the internet.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// publicIP is the host's first public IPv4 address, else its first public
// IPv6 address, else "" (the renderer then prints a placeholder). It only
// looks at local interfaces; kusabi never asks an external service.
func publicIP(addrs []netip.Addr) string {
	for _, want4 := range []bool{true, false} {
		for _, a := range addrs {
			if a = a.Unmap(); a.Is4() == want4 && isPublic(a) {
				return a.String()
			}
		}
	}
	return ""
}

// probe is the endpoint to test from outside for a port bound to addrs: a
// specific bind address (public first), or the host's public address for
// ports bound to all interfaces.
func probe(addrs []netip.Addr, public string, key portKey) *report.Probe {
	if key.proto != "tcp" && key.proto != "udp" {
		return nil
	}
	host := public
	if !allInterfaces(addrs) && len(addrs) > 0 {
		host = addrs[0].Unmap().String()
		for _, a := range addrs {
			if isPublic(a) {
				host = a.Unmap().String()
				break
			}
		}
	}
	return &report.Probe{Host: host, Port: key.port, Proto: key.proto}
}

func summary(key portKey, svc knownService, source, loc string) report.Summary {
	return report.Summary{Key: key.String(), Name: svc.name, Source: source, Location: loc, FixTopic: svc.cat.topic, Fix: svc.cat.fix}
}

// joinSentences joins non-empty parts, dropping repeated ones.
func joinSentences(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

type containerPort struct {
	container     discovery.Container
	key           portKey
	containerPort uint16
	addrs         []netip.Addr
}

func containerFindings(containers []discovery.Container, fw *firewall.UFW, claimed map[portKey]bool, public string) []report.Finding {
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
		f := containerFinding(g, fw)
		f.Verify = probe(g.addrs, public, g.key)
		out = append(out, f)
	}
	return out
}

func containerFinding(g *containerPort, fw *firewall.UFW) report.Finding {
	c := g.container
	label := c.Name
	if label == "" {
		label = shortID(c.ID)
	}
	svc, known := classify(
		byPort(g.key.proto, int64(g.containerPort)),
		byPort(g.key.proto, int64(g.key.port)),
		byName(g.key.proto, imageName(c.Image)),
	)
	svc = publicWeb(svc, g.key)
	eps := make([]string, len(g.addrs))
	for i, a := range g.addrs {
		eps[i] = endpoint(a, g.key.port)
	}
	loc := location(g.addrs)
	published := fmt.Sprintf("Container %s (image %s) publishes %s on %s.", label, c.Image, g.key, loc)
	bindLocal := fmt.Sprintf("If it only needs local access, publish it on localhost instead (-p 127.0.0.1:%d:%d, or \"127.0.0.1:%d:%d\" in compose) and put a reverse proxy in front.",
		g.key.port, g.containerPort, g.key.port, g.containerPort)
	// Docker DNATs to the container port before the FORWARD chain, so route
	// rules match the container port, not the published one.
	routeAllow := fmt.Sprintf("`ufw route allow proto %s from <trusted-ip> to any port %d`", g.key.proto, g.containerPort)

	f := report.Finding{
		Module:      name,
		Rule:        RuleDockerPublished,
		Severity:    svc.severity,
		Resource:    fmt.Sprintf("container %s %s->%d/%s", label, strings.Join(eps, ","), g.containerPort, g.key.proto),
		Title:       fmt.Sprintf("Container %s publishes %s (%s) on %s", label, g.key, svc.name, loc),
		Risk:        svc.risk,
		Why:         published,
		Remediation: bindLocal,
		Summary:     summary(g.key, svc, "container "+label, loc),
	}
	web := svc.cat == catWeb
	verdict := fw.Check(g.key.proto, g.key.port)
	route := fw.Route(g.key.proto, g.containerPort)
	routeNote := ""
	if r := fw.Route(g.key.proto, g.key.port); route == firewall.RouteAllowed || route == firewall.RouteLimited ||
		r == firewall.RouteAllowed || r == firewall.RouteLimited {
		routeNote = "A UFW route rule allows this port, but it has no effect because Docker's DOCKER-USER chain is not wired to UFW (see ufw-docker)."
	}

	switch {
	case verdict == firewall.VerdictInactive:
		// The module note already says that no firewall is active.
		f.Remediation += " Otherwise restrict access in the DOCKER-USER iptables chain."
	case verdict == firewall.VerdictUnknown:
		f.Why = joinSentences(f.Why, "UFW is active but its rules could not be read, so kusabi cannot tell whether it filters this port.")
	case fw.DockerIntegration:
		f.Why = joinSentences(f.Why, fmt.Sprintf("UFW filters Docker traffic through the DOCKER-USER chain (ufw-docker), so route rules for the container port %d/%s decide who can connect.", g.containerPort, g.key.proto))
		if route == firewall.RouteAllowed {
			if web && webPort(g.key) {
				f.Severity = report.SeverityInfo
			}
			f.Title += " (allowed by a UFW route rule)"
			f.Why = joinSentences(f.Why, "A route rule allows it from any source.")
			f.Remediation = joinSentences(bindLocal, "To keep it public but limited, allow only trusted sources with "+routeAllow+" and delete the rule that allows everyone.")
			break
		}
		f.Severity = report.SeverityInfo
		f.Title += ", filtered by UFW (ufw-docker)"
		if route == firewall.RouteLimited {
			f.Why = joinSentences(f.Why, "Route rules allow it only from specific sources.")
		} else {
			f.Why = joinSentences(f.Why, "No route rule allows it from any source, so connections from other hosts are dropped.")
		}
		f.Remediation = "Nothing to do while it stays filtered. To let a client in, allow only that source: " + routeAllow + "."
	case verdict == firewall.VerdictDenied:
		f.Rule = RuleDockerIgnoresUFW
		f.Severity = max(svc.severity, report.SeverityHigh)
		f.Title = fmt.Sprintf("Docker exposes %s (%s) although UFW does not allow it", g.key, svc.name)
		f.Why = joinSentences(published,
			"UFW is active and does not allow this port, but Docker publishes ports with its own iptables rules "+
				"(NAT to the DOCKER chain, then FORWARD), which are evaluated before UFW's INPUT rules. "+
				"The port is therefore reachable from the internet even though `ufw status` suggests otherwise.", routeNote)
		f.Remediation = bindLocal + " To keep it public but filtered, wire the DOCKER-USER iptables chain to UFW " +
			"(for example with ufw-docker) and allow clients with " + routeAllow + "; allowing or denying the port in UFW alone has no effect."
		f.Summary.FixTopic, f.Summary.Fix = catDockerUFW.topic, catDockerUFW.fix
	case verdict == firewall.VerdictAllowed:
		switch {
		case web && webPort(g.key):
			f.Severity = report.SeverityInfo
		case !known:
			f.Severity = report.SeverityLow
		}
		f.Title += " (allowed by UFW)"
		f.Why = joinSentences(f.Why, "UFW allows this port, so the exposure looks intentional. Docker bypasses UFW, so later UFW changes will not restrict it.", routeNote)
	}
	return f
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func validPort(p int32) bool { return p > 0 && p <= 65535 }

// port16 converts a Kubernetes port number, rejecting out-of-range values
// from untrusted API data.
func port16(p int32) uint16 {
	if p <= 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}

// isIngressController recognises the usual k3s/ingress-nginx controllers,
// whose 80/443 exposure is the whole point of the cluster.
func isIngressController(s discovery.Service) (string, bool) {
	if s.Type != "LoadBalancer" {
		return "", false
	}
	ns := strings.ToLower(s.Namespace)
	if ns != "kube-system" && ns != "traefik" && !strings.Contains(ns, "ingress") {
		return "", false
	}
	n := strings.ToLower(s.Name)
	for _, c := range []string{"traefik", "ingress-nginx"} {
		if strings.Contains(n, c) {
			return c, true
		}
	}
	return "", false
}

// externalIP is the first load balancer address that is an IP. Addresses
// come from the Kubernetes API (untrusted) and end up in a suggested
// command, so hostnames and anything else are ignored.
func externalIP(ips []string) string {
	for _, s := range ips {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			return a.Unmap().String()
		}
	}
	return ""
}

func serviceFindings(services []discovery.Service, claimed map[portKey]bool, public string) []report.Finding {
	var out []report.Finding
	for _, s := range services {
		if s.Type != "NodePort" && s.Type != "LoadBalancer" {
			continue
		}
		ref := s.Namespace + "/" + s.Name

		var extra []string
		for _, p := range s.Ports {
			if s.Type == "LoadBalancer" && validPort(p.NodePort) {
				extra = append(extra, fmt.Sprintf("NodePort %d/%s", p.NodePort, cmp.Or(p.Protocol, "tcp")))
			}
		}
		lbNote := ""
		if len(extra) > 0 {
			verb := " is"
			if len(extra) > 1 {
				verb = " are"
			}
			lbNote = strings.Join(extra, ", ") + verb + " allocated on every node as well."
		}
		healthNote := ""
		if validPort(s.HealthCheckNodePort) {
			hk := portKey{proto: "tcp", port: port16(s.HealthCheckNodePort)}
			claimed[hk] = true
			healthNote = fmt.Sprintf("The health check NodePort %s (spec.healthCheckNodePort) is open on every node too; it only reports whether the service has local endpoints.", hk)
		}

		controller, isController := isIngressController(s)
		for _, p := range s.Ports {
			proto := cmp.Or(p.Protocol, "tcp")
			if validPort(p.NodePort) {
				claimed[portKey{proto: proto, port: port16(p.NodePort)}] = true
			}
			if s.Type == "LoadBalancer" && validPort(p.Port) {
				claimed[portKey{proto: proto, port: port16(p.Port)}] = true
			}

			// Service ports 80/443 are a convention for any HTTP backend, so they
			// say nothing about what the service is.
			svc, _ := classify(
				notWeb(byPort(proto, int64(p.Port))),
				notWeb(byPort(proto, int64(p.TargetPort))),
				notWeb(byName(proto, p.Name)),
				notWeb(byName(proto, p.TargetPortName)),
			)
			target := strconv.Itoa(int(p.TargetPort))
			if p.TargetPort == 0 {
				target = cmp.Or(p.TargetPortName, strconv.Itoa(int(p.Port)))
			}

			var f report.Finding
			switch {
			case s.Type == "NodePort":
				if !validPort(p.NodePort) {
					continue
				}
				key := portKey{proto: proto, port: port16(p.NodePort)}
				f = report.Finding{
					Rule:        RuleK8sNodePort,
					Severity:    svc.severity,
					Resource:    fmt.Sprintf("k8s service %s %s->%s", ref, key, target),
					Title:       fmt.Sprintf("%s is exposed on every node via NodePort %s (%s)", svc.name, key, ref),
					Risk:        svc.risk,
					Why:         joinSentences("NodePort services accept traffic on this port on all node addresses, including public ones.", healthNote),
					Remediation: "Use a ClusterIP service (reach it through an Ingress or kubectl port-forward), or allow only trusted sources to the NodePort range 30000-32767 in the node or provider firewall.",
					Summary:     summary(key, svc, "NodePort", ref),
					Verify:      probe(nil, public, key),
				}
			case validPort(p.Port):
				key := portKey{proto: proto, port: port16(p.Port)}
				where := "LoadBalancer services are published on external addresses"
				if len(s.ExternalIPs) > 0 {
					where += " (" + strings.Join(s.ExternalIPs, ", ") + ")"
				}
				where += "; on k3s the built-in ServiceLB binds them on every node."
				f = report.Finding{
					Rule:        RuleK8sLoadBalancer,
					Severity:    svc.severity,
					Resource:    fmt.Sprintf("k8s service %s %s->%s", ref, key, target),
					Title:       fmt.Sprintf("%s is exposed through LoadBalancer %s (%s)", svc.name, key, ref),
					Risk:        svc.risk,
					Why:         joinSentences(where, lbNote, healthNote),
					Remediation: "Restrict sources with spec.loadBalancerSourceRanges, serve HTTP through the ingress controller, or switch the service to ClusterIP if it does not need to be public.",
					Summary:     summary(key, svc, "LoadBalancer", ref),
					Verify:      probe(nil, cmp.Or(externalIP(s.ExternalIPs), public), key),
				}
				if isController && (key.port == 80 || key.port == 443) && proto == "tcp" {
					f.Severity = report.SeverityInfo
					f.Title = fmt.Sprintf("Ingress controller %s serves %s (%s)", controller, key, ref)
					f.Risk = "This is the cluster's ingress controller; exposing HTTP and HTTPS is expected."
					f.Why = joinSentences(where, lbNote, healthNote)
					f.Remediation = "Keep the controller updated, redirect HTTP to HTTPS and serve TLS for every Ingress."
					f.Summary.Name = controller
					f.Summary.FixTopic, f.Summary.Fix = catIngressCtl.topic, catIngressCtl.fix
				}
			default:
				continue
			}
			f.Module = name
			out = append(out, f)
		}
	}
	return out
}

func ingressFindings(ingresses []discovery.Ingress) []report.Finding {
	var out []report.Finding
	for _, in := range ingresses {
		ref := in.Namespace + "/" + in.Name
		hosts := strings.Join(in.Hosts, ", ")
		f := report.Finding{
			Module:   name,
			Rule:     RuleK8sIngress,
			Severity: report.SeverityInfo,
			Resource: "k8s ingress " + ref,
			Title:    fmt.Sprintf("Ingress %s routes external traffic for %s", ref, hosts),
			Risk:     "These hosts are served publicly by the ingress controller.",
			Why:      "A TLS section is configured, so the hosts are served over HTTPS.",
			Summary:  report.Summary{Key: "443/tcp", Name: "ingress", Source: hosts, Location: ref},
		}
		if !in.TLS {
			f.Severity = report.SeverityLow
			f.Why = "No TLS section is configured, so traffic may be served over plain HTTP."
			f.Remediation = "Add a tls section (for example with cert-manager) and redirect HTTP to HTTPS."
			f.Summary.Key = "80/tcp"
			f.Summary.FixTopic, f.Summary.Fix = catIngress.topic, catIngress.fix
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

func listenerFindings(listeners []listener, fw *firewall.UFW, isRoot bool, claimed map[portKey]bool, public string) []report.Finding {
	var groups []*hostPort
	index := map[portKey]*hostPort{}
	for _, l := range listeners {
		key := portKey{proto: l.Proto, port: l.Port}
		if !exposed(l.Addr) || claimed[key] || ignoredPorts[key] {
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
		f := listenerFinding(g, fw.Check(g.key.proto, g.key.port), isRoot)
		f.Verify = probe(g.addrs, public, g.key)
		out = append(out, f)
	}
	return out
}

// who names the service and, if it differs, the process exposing it:
// "Redis (redis-server)", but "node_exporter" rather than
// "node_exporter (node_exporter)".
func who(service, source string) string {
	if strings.EqualFold(service, source) {
		return service
	}
	return service + " (" + source + ")"
}

func listenerFinding(g *hostPort, verdict firewall.Verdict, isRoot bool) report.Finding {
	candidates := []func() (knownService, bool){byPort(g.key.proto, int64(g.key.port))}
	for _, p := range g.processes {
		candidates = append(candidates, byName(g.key.proto, p))
	}
	svc, known := classify(candidates...)
	svc = publicWeb(svc, g.key)

	source, procs, kernelNote := sourceUnknown, "", ""
	switch {
	case len(g.processes) > 0:
		source = strings.Join(g.processes, ", ")
		procs = " (" + source + ")"
	case isRoot:
		// As root every process's sockets are visible, so a socket nobody
		// holds belongs to the kernel (VXLAN, WireGuard, ...).
		source = sourceKernel
		kernelNote = cmp.Or(svc.kernel, "No process holds this socket, so it belongs to the kernel (for example a tunnel endpoint).")
	}
	eps := make([]string, len(g.addrs))
	for i, a := range g.addrs {
		eps[i] = endpoint(a, g.key.port)
	}
	loc := location(g.addrs)
	bound := "It listens on " + strings.Join(eps, " and ")
	if allInterfaces(g.addrs) {
		bound += ", i.e. on every address of this host, public ones included."
	} else {
		bound += "."
	}

	title := fmt.Sprintf("%s listens on %s on %s", who(svc.name, source), g.key, loc)
	web := svc.cat == catWeb || svc.cat == catWebAlt
	if web && len(g.processes) > 0 {
		title = fmt.Sprintf("%s serves %s on %s", source, svc.name, g.key)
		if loc != allIfaces {
			title += " on " + loc
		}
	}

	f := report.Finding{
		Module:      name,
		Rule:        RuleHostListener,
		Severity:    svc.severity,
		Resource:    "host " + strings.Join(eps, ",") + procs,
		Title:       title,
		Risk:        svc.risk,
		Why:         joinSentences(bound, kernelNote),
		Remediation: svc.cat.hostRemedy(g.key),
		Summary:     summary(g.key, svc, source, loc),
	}
	switch verdict {
	case firewall.VerdictUnknown:
		f.Why = joinSentences(f.Why, "UFW is active but its rules could not be read, so kusabi cannot tell whether it allows this port.")
	case firewall.VerdictDenied:
		f.Severity = report.SeverityInfo
		f.Title += " (blocked by UFW)"
		f.Why = joinSentences(f.Why, "UFW does not allow this port, so it should not be reachable from outside. Binding it to localhost removes the dependency on the firewall.")
	case firewall.VerdictAllowed:
		switch {
		case svc.cat == catWeb:
			// A public web server on 80/443 that UFW allows is intended.
			f.Severity = report.SeverityInfo
		case !known:
			f.Severity = report.SeverityLow
		}
		f.Title += " (allowed by UFW)"
		f.Why = joinSentences(f.Why, "UFW allows this port from any source, so the exposure looks intentional. Make sure the service is hardened and up to date.")
	}
	return f
}
