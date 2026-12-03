package ports

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/accept"
	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/*.golden")

type socket struct {
	proto string // tcp or udp
	addr  string
	port  uint16
	inode uint64
}

// procNetHex encodes an address the way /proc/net/* prints it: 32-bit words
// in little-endian order.
func procNetHex(a netip.Addr) string {
	raw := a.AsSlice()
	for i := 0; i < len(raw); i += 4 {
		binary.LittleEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	return fmt.Sprintf("%X", raw)
}

// writeProcNet renders sockets into proc/net/{tcp,tcp6,udp,udp6}.
func writeProcNet(fsys fstest.MapFS, sockets []socket) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	files := map[string]*strings.Builder{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		files[name] = &strings.Builder{}
		_, _ = files[name].WriteString(header)
	}
	for i, s := range sockets {
		a := netip.MustParseAddr(s.addr)
		file, state, remote := s.proto, "0A", "00000000:0000"
		if s.proto == "udp" {
			state = "07"
		}
		if a.Is6() {
			file += "6"
			remote = strings.Repeat("0", 32) + ":0000"
		}
		_, _ = fmt.Fprintf(files[file], "%4d: %s:%04X %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000\n",
			i, procNetHex(a), s.port, remote, state, s.inode)
	}
	for name, b := range files {
		fsys["proc/net/"+name] = &fstest.MapFile{Data: []byte(b.String())}
	}
}

// k3sServer reproduces a single-node k3s server: sshd started through systemd
// socket activation, flannel's kernel VXLAN socket, systemd-networkd's DHCP
// client, traefik and a few services exposed with NodePort/LoadBalancer.
func k3sServer() *discovery.Env {
	fsys := fstest.MapFS{}
	writeProcNet(fsys, []socket{
		{"tcp", "0.0.0.0", 22, 5001},
		{"tcp", "::", 22, 5002},
		{"tcp", "::", 6443, 5020},
		{"tcp", "::", 10250, 5021},
		{"tcp", "0.0.0.0", 30774, 5022},
		{"tcp", "127.0.0.1", 10248, 5023},
		{"tcp", "127.0.0.1", 6444, 5024},
		{"tcp", "::", 9100, 5030},
		{"udp", "0.0.0.0", 8472, 0},
		{"udp", "10.0.0.5", 68, 5010},
		{"udp", "127.0.0.53", 53, 5011},
	})
	addProcess(fsys, "1", "systemd", map[string]string{"40": "socket:[5001]", "41": "socket:[5002]"})
	addProcess(fsys, "640", "systemd-network", map[string]string{"12": "socket:[5010]"})
	addProcess(fsys, "650", "systemd-resolve", map[string]string{"13": "socket:[5011]"})
	addProcess(fsys, "700", "node_exporter", map[string]string{"3": "socket:[5030]"})
	addProcess(fsys, "812", "sshd", map[string]string{"3": "socket:[5001]", "4": "socket:[5002]"})
	addProcess(fsys, "900", "k3s-server", map[string]string{
		"7": "socket:[5020]", "8": "socket:[5021]", "9": "socket:[5022]", "10": "socket:[5023]", "11": "socket:[5024]",
	})

	lbIP := []string{"203.0.113.10"}
	return &discovery.Env{
		IsRoot: true,
		FS:     fsys,
		Addrs: []discovery.IfaceAddr{
			{Interface: "lo", Loopback: true, Addr: netip.MustParseAddr("127.0.0.1")},
			{Interface: "ens10", Addr: netip.MustParseAddr("10.0.0.5")},
			{Interface: "tailscale0", Addr: netip.MustParseAddr("100.101.102.103")}, // CGNAT
			{Interface: "eth0", Addr: netip.MustParseAddr("198.51.100.7")},
			{Interface: "eth0", Addr: netip.MustParseAddr("fe80::1")},
			{Interface: "eth0", Addr: netip.MustParseAddr("2001:db8::7")},
		},
		Kubernetes: fakeKube{
			services: []discovery.Service{
				{Namespace: "default", Name: "kubernetes", Type: "ClusterIP", Ports: []discovery.ServicePort{{Name: "https", Protocol: "tcp", Port: 443, TargetPort: 6443}}},
				{Namespace: "kube-system", Name: "traefik", Type: "LoadBalancer", ExternalIPs: lbIP, Ports: []discovery.ServicePort{
					{Name: "web", Protocol: "tcp", Port: 80, TargetPortName: "web", NodePort: 31080},
					{Name: "websecure", Protocol: "tcp", Port: 443, TargetPortName: "websecure", NodePort: 31443},
				}},
				{Namespace: "elastic", Name: "elasticsearch", Type: "LoadBalancer", ExternalIPs: lbIP, HealthCheckNodePort: 30774,
					Ports: []discovery.ServicePort{{Name: "http", Protocol: "tcp", Port: 9200, TargetPort: 9200, NodePort: 31920}}},
				{Namespace: "perapole-dev", Name: "redis-nodeport", Type: "NodePort",
					Ports: []discovery.ServicePort{{Name: "redis", Protocol: "tcp", Port: 6379, TargetPort: 6379, NodePort: 30379}}},
				{Namespace: "perapole-dev", Name: "postgres-nodeport", Type: "NodePort",
					Ports: []discovery.ServicePort{{Name: "postgres", Protocol: "tcp", Port: 5432, TargetPort: 5432, NodePort: 30432}}},
			},
			ingresses: []discovery.Ingress{
				{Namespace: "perapole-dev", Name: "app", Hosts: []string{"app.example.com"}, TLS: true},
				{Namespace: "perapole-dev", Name: "api", Hosts: []string{"api.example.com"}, TLS: true},
			},
		},
	}
}

func TestK3sServerScenario(t *testing.T) {
	res, err := New().Run(t.Context(), k3sServer())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"critical ports/host-listener host 0.0.0.0:8472",
		"critical ports/host-listener host [::]:10250 (k3s-server)",
		"high ports/k8s-loadbalancer k8s service elastic/elasticsearch 9200/tcp->9200",
		"high ports/k8s-nodeport k8s service perapole-dev/postgres-nodeport 30432/tcp->5432",
		"high ports/k8s-nodeport k8s service perapole-dev/redis-nodeport 30379/tcp->6379",
		"medium ports/host-listener host [::]:6443 (k3s-server)",
		"low ports/host-listener host 0.0.0.0:22,[::]:22 (sshd)",
		"low ports/host-listener host [::]:9100 (node_exporter)",
		"info ports/k8s-ingress k8s ingress perapole-dev/api",
		"info ports/k8s-ingress k8s ingress perapole-dev/app",
		"info ports/k8s-loadbalancer k8s service kube-system/traefik 443/tcp->websecure",
		"info ports/k8s-loadbalancer k8s service kube-system/traefik 80/tcp->web",
	}
	if got := summarize(res.Findings); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestGolden(t *testing.T) {
	scenario, err := New().Run(t.Context(), k3sServer())
	if err != nil {
		t.Fatal(err)
	}
	empty, err := New().Run(t.Context(), &discovery.Env{IsRoot: true, FS: fstest.MapFS{}})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		file   string
		opts   report.Options
		notes  []string
		accept bool
	}{
		{file: "k3s.golden", opts: report.Options{Width: 100}},
		{file: "k3s_color.golden", opts: report.Options{Width: 100, Color: true}},
		{file: "k3s_narrow.golden", opts: report.Options{Width: 60}},
		{file: "k3s_all.golden", opts: report.Options{Width: 100, ShowAll: true}},
		{file: "k3s_details.golden", opts: report.Options{Width: 100, Details: true}},
		{file: "k3s_details_narrow.golden", opts: report.Options{Width: 60, Details: true}},
		{file: "k3s_accepted.golden", opts: report.Options{Width: 100}, accept: true},
		{file: "k3s_accepted_details.golden", opts: report.Options{Width: 100, Details: true}, accept: true},
		{file: "k3s_nonroot.golden", opts: report.Options{Width: 100},
			notes: []string{"Not running as root: process names and UFW rules may be missing. Use sudo for a full report."}},
		{file: "empty.golden", opts: report.Options{Width: 100}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			res := scenario
			if tt.file == "empty.golden" {
				res = empty
			}
			r := report.Report{
				Command: "ports", Host: "k3s-node-1", Notes: tt.notes,
				Sections: []report.Section{{Module: name, Findings: res.Findings, Notes: res.Notes, VerifyNotes: res.VerifyNotes, OK: res.OK}},
			}
			if tt.accept {
				r.Sections[0].Findings = slices.Clone(r.Sections[0].Findings)
				r.Notes = acceptScenario(t, r.Sections)
			}
			var buf bytes.Buffer
			if err := report.Render(&buf, report.FormatTable, r, tt.opts); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", tt.file)
			if *updateGolden {
				if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := fs.ReadFile(os.DirFS("testdata"), tt.file)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/modules/ports -run TestGolden -update)", err)
			}
			if !bytes.Equal(buf.Bytes(), want) {
				t.Fatalf("output differs from %s:\n--- got\n%s\n--- want\n%s", path, buf.String(), want)
			}
		})
	}
}

// acceptScenario accepts the Redis NodePort, lets the Postgres acceptance
// expire, keeps one acceptance that matches nothing and one that expires
// soon.
func acceptScenario(t *testing.T, sections []report.Section) []string {
	t.Helper()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var entries []accept.Entry
	for _, e := range [][4]string{
		{RuleK8sNodePort, "k8s service perapole-dev/redis-nodeport 30379/tcp->6379", "Only reachable via VPN IP (Hetzner Cloud Firewall)", "2027-06-01"},
		{RuleK8sNodePort, "k8s service perapole-dev/postgres-nodeport 30432/tcp->5432", "Migration window", "2026-11-30"},
		{RuleHostListener, "host 0.0.0.0:22,[::]:22 (sshd)", "Key-only auth, fail2ban", "2026-12-20"},
		{RuleDockerIgnoresUFW, "container old-db 0.0.0.0:5432->5432/tcp", "Removed in October", "2027-03-01"},
	} {
		entry, err := accept.Validate(e[0], e[1], e[2], e[3], now)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	return accept.Apply(sections, entries, func(m string) bool { return m == name }, now)
}
