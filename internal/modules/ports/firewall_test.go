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

// ufwDockerAfter is the part of /etc/ufw/after.rules that ufw-docker adds.
const ufwDockerAfter = `# BEGIN UFW AND DOCKER
*filter
:ufw-user-forward - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -j ufw-user-forward
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
COMMIT
# END UFW AND DOCKER
`

const stockAfter = "*filter\n:ufw-after-input - [0:0]\nCOMMIT\n"

func tuple(t string) string { return "### tuple ### " + t + "\n" }

// loadUFW builds an enabled, default-deny UFW from rule tuples.
func loadUFW(t *testing.T, rules, rules6, after string) *firewall.UFW {
	t.Helper()
	fsys := withUFW(fstest.MapFS{}, true, "DROP", rules)
	if rules6 != "" {
		fsys["etc/ufw/user6.rules"] = &fstest.MapFile{Data: []byte(rules6)}
	}
	fsys["etc/ufw/after.rules"] = &fstest.MapFile{Data: []byte(after)}
	u, err := firewall.LoadUFW(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func container(name, image string, hostPort, containerPort uint16) discovery.Container {
	return discovery.Container{ID: name + "-0123456789ab", Name: name, Image: image,
		Ports: []discovery.PublishedPort{{HostIP: netip.MustParseAddr("0.0.0.0"), HostPort: hostPort, ContainerPort: containerPort, Protocol: "tcp"}}}
}

func TestWebServerListeners(t *testing.T) {
	allow443 := tuple("allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in")
	tests := []struct {
		name      string
		l         listener
		fw        *firewall.UFW
		wantSev   report.Severity
		wantName  string
		wantTitle string
		wantFix   string
	}{
		{name: "nginx https without ufw", l: hostListener("tcp", "0.0.0.0", 443, "nginx"), wantSev: report.SeverityLow,
			wantName: "HTTPS", wantTitle: "nginx serves HTTPS on 443/tcp", wantFix: catWeb.fix},
		{name: "nginx https allowed by ufw", l: hostListener("tcp", "::", 443, "nginx"), fw: loadUFW(t, allow443, "", stockAfter),
			wantSev: report.SeverityInfo, wantName: "HTTPS", wantTitle: "nginx serves HTTPS on 443/tcp (allowed by UFW)", wantFix: catWeb.fix},
		{name: "apache http blocked by ufw", l: hostListener("tcp", "0.0.0.0", 80, "apache2"), fw: loadUFW(t, allow443, "", stockAfter),
			wantSev: report.SeverityInfo, wantName: "HTTP", wantTitle: "apache2 serves HTTP on 80/tcp (blocked by UFW)"},
		{name: "quic", l: hostListener("udp", "0.0.0.0", 443, "caddy"), wantSev: report.SeverityLow, wantName: "HTTPS (QUIC)"},
		{name: "bound to one address", l: hostListener("tcp", "203.0.113.5", 443, "envoy"), wantSev: report.SeverityLow,
			wantTitle: "envoy serves HTTPS on 443/tcp on 203.0.113.5"},
		{name: "8080 stays medium", l: hostListener("tcp", "0.0.0.0", 8080, "caddy"), wantSev: report.SeverityMedium,
			wantName: "HTTP (alt)", wantFix: catWebAlt.fix},
		{name: "8443 stays medium", l: hostListener("tcp", "0.0.0.0", 8443, "haproxy"), wantSev: report.SeverityMedium, wantName: "HTTPS (alt)"},
		{name: "8080 allowed by ufw stays medium", l: hostListener("tcp", "0.0.0.0", 8080, "httpd"),
			fw: loadUFW(t, tuple("allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in"), "", stockAfter), wantSev: report.SeverityMedium},
		{name: "web server on another port by name", l: hostListener("tcp", "0.0.0.0", 9090, "traefik"), wantSev: report.SeverityMedium,
			wantName: "HTTP", wantTitle: "traefik serves HTTP on 9090/tcp", wantFix: catWebAlt.fix},
		{name: "unknown process on 443", l: hostListener("tcp", "0.0.0.0", 443, "myapp"), wantSev: report.SeverityLow, wantName: "HTTPS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{isRoot: true, firewall: tt.fw, listeners: []listener{tt.l}})
			if f.Severity != tt.wantSev {
				t.Errorf("severity = %v, want %v (%s)", f.Severity, tt.wantSev, f.Title)
			}
			if tt.wantName != "" && f.Summary.Name != tt.wantName {
				t.Errorf("name = %q, want %q", f.Summary.Name, tt.wantName)
			}
			if tt.wantTitle != "" && f.Title != tt.wantTitle {
				t.Errorf("title = %q, want %q", f.Title, tt.wantTitle)
			}
			if tt.wantFix != "" && f.Summary.Fix != tt.wantFix {
				t.Errorf("fix = %q, want %q", f.Summary.Fix, tt.wantFix)
			}
		})
	}
}

func TestWebServerContainers(t *testing.T) {
	tests := []struct {
		name     string
		c        discovery.Container
		fw       *firewall.UFW
		wantRule string
		wantSev  report.Severity
		wantName string
	}{
		{name: "nginx on 443 without ufw", c: container("web", "nginx:1.27", 443, 443), wantRule: RuleDockerPublished, wantSev: report.SeverityLow, wantName: "HTTPS"},
		{name: "nginx on 443 allowed by ufw", c: container("web", "nginx:1.27", 443, 443),
			fw: loadUFW(t, tuple("allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in"), "", stockAfter), wantRule: RuleDockerPublished, wantSev: report.SeverityInfo},
		{name: "nginx 8080:80 is an alternative port", c: container("web", "nginx:1.27", 8080, 80), wantRule: RuleDockerPublished, wantSev: report.SeverityMedium, wantName: "HTTP"},
		{name: "caddy recognised by image", c: container("site", "docker.io/library/caddy:2", 9000, 9000), wantRule: RuleDockerPublished, wantSev: report.SeverityMedium, wantName: "HTTP"},
		{name: "ufw bypass still reported", c: container("web", "nginx:1.27", 443, 443),
			fw: loadUFW(t, allowSSH, "", stockAfter), wantRule: RuleDockerIgnoresUFW, wantSev: report.SeverityHigh},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{firewall: tt.fw, containers: []discovery.Container{tt.c}})
			if f.Rule != tt.wantRule || f.Severity != tt.wantSev {
				t.Errorf("got %s %v, want %s %v (%s)", f.Rule, f.Severity, tt.wantRule, tt.wantSev, f.Title)
			}
			if tt.wantName != "" && f.Summary.Name != tt.wantName {
				t.Errorf("name = %q, want %q", f.Summary.Name, tt.wantName)
			}
		})
	}
}

func TestUFWDockerRouteRules(t *testing.T) {
	postgres := container("db", "postgres:17", 5432, 5432)
	web := container("web", "nginx:1.27", 8080, 80)
	routeAny := func(port string) string { return tuple("route:allow tcp " + port + " 0.0.0.0/0 any 0.0.0.0/0 in") }
	noEffect := "it has no effect because Docker's DOCKER-USER chain is not wired to UFW"
	aloneNoEffect := "allowing or denying the port in UFW alone has no effect"

	tests := []struct {
		name         string
		c            discovery.Container
		fw           *firewall.UFW
		wantRule     string
		wantSev      report.Severity
		wantTitle    string
		wantWhy      []string
		notWhy       []string
		wantFix      []string
		notFix       []string
		wantFixShort string
	}{
		{name: "no ufw-docker, route rule has no effect", c: postgres, fw: loadUFW(t, allowSSH+routeAny("5432"), "", stockAfter),
			wantRule: RuleDockerIgnoresUFW, wantSev: report.SeverityHigh, wantWhy: []string{noEffect},
			wantFix: []string{"DOCKER-USER", "ufw-docker", aloneNoEffect}, wantFixShort: catDockerUFW.fix},
		{name: "no ufw-docker, no route rule", c: postgres, fw: loadUFW(t, allowSSH, "", stockAfter),
			wantRule: RuleDockerIgnoresUFW, wantSev: report.SeverityHigh, notWhy: []string{noEffect}, wantFix: []string{aloneNoEffect}},
		{name: "ufw-docker, route allows everyone", c: postgres, fw: loadUFW(t, allowSSH+routeAny("5432"), "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityHigh, wantTitle: "(allowed by a UFW route rule)",
			wantWhy: []string{"ufw-docker", "from any source"}, notWhy: []string{noEffect},
			wantFix: []string{"ufw route allow proto tcp from <trusted-ip> to any port 5432"}, notFix: []string{aloneNoEffect}, wantFixShort: catData.fix},
		{name: "ufw-docker, IPv6 route rule", c: postgres, fw: loadUFW(t, allowSSH, "*filter\n"+tuple("route:allow tcp 5432 ::/0 any ::/0 in")+"COMMIT\n", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityHigh},
		{name: "ufw-docker, route only from one source", c: postgres,
			fw:       loadUFW(t, allowSSH+tuple("route:allow tcp 5432 0.0.0.0/0 any 10.8.0.2 in"), "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityInfo, wantTitle: "filtered by UFW (ufw-docker)",
			wantWhy: []string{"only from specific sources"}, wantFix: []string{"ufw route allow proto tcp from <trusted-ip> to any port 5432"}, notFix: []string{aloneNoEffect}},
		{name: "ufw-docker, no route rule", c: postgres, fw: loadUFW(t, allowSSH, "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityInfo, wantTitle: "filtered by UFW (ufw-docker)", wantWhy: []string{"No route rule allows it"}},
		{name: "ufw-docker matches the container port of -p 8080:80", c: web, fw: loadUFW(t, allowSSH+routeAny("80"), "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityMedium, wantTitle: "(allowed by a UFW route rule)",
			wantFix: []string{"to any port 80`"}},
		{name: "ufw-docker ignores a rule for the host port of -p 8080:80", c: web, fw: loadUFW(t, allowSSH+routeAny("8080"), "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityInfo, wantTitle: "filtered by UFW (ufw-docker)"},
		{name: "ufw-docker, web server on 443 allowed", c: container("proxy", "caddy:2", 443, 443), fw: loadUFW(t, allowSSH+routeAny("443"), "", ufwDockerAfter),
			wantRule: RuleDockerPublished, wantSev: report.SeverityInfo, wantTitle: "(allowed by a UFW route rule)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := analyzeOne(t, input{firewall: tt.fw, containers: []discovery.Container{tt.c}})
			if f.Rule != tt.wantRule || f.Severity != tt.wantSev {
				t.Fatalf("got %s %v, want %s %v (%s)", f.Rule, f.Severity, tt.wantRule, tt.wantSev, f.Title)
			}
			if !strings.Contains(f.Title, tt.wantTitle) {
				t.Errorf("title %q lacks %q", f.Title, tt.wantTitle)
			}
			check := func(field, text string, want, not []string) {
				for _, w := range want {
					if !strings.Contains(text, w) {
						t.Errorf("%s %q lacks %q", field, text, w)
					}
				}
				for _, n := range not {
					if strings.Contains(text, n) {
						t.Errorf("%s %q must not contain %q", field, text, n)
					}
				}
			}
			check("why", f.Why, tt.wantWhy, tt.notWhy)
			check("fix", f.Remediation, tt.wantFix, tt.notFix)
			if tt.wantFixShort != "" && f.Summary.Fix != tt.wantFixShort {
				t.Errorf("short fix = %q, want %q", f.Summary.Fix, tt.wantFixShort)
			}
		})
	}
}
