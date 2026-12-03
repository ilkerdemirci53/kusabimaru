package ports

import (
	"bytes"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// addrs puts every address on its own interface, so none counts as secondary.
func addrs(list ...string) []discovery.IfaceAddr {
	out := make([]discovery.IfaceAddr, len(list))
	for i, s := range list {
		out[i] = discovery.IfaceAddr{Interface: "if" + strconv.Itoa(i), Addr: netip.MustParseAddr(s)}
	}
	return out
}

func on(iface string, list ...string) []discovery.IfaceAddr {
	out := make([]discovery.IfaceAddr, len(list))
	for i, s := range list {
		out[i] = discovery.IfaceAddr{Interface: iface, Loopback: iface == "lo", Addr: netip.MustParseAddr(s)}
	}
	return out
}

func TestVerifyProbe(t *testing.T) {
	private := addrs("127.0.0.1", "10.0.0.5", "172.17.0.1", "100.64.3.4", "fe80::1", "fd00::5")
	tests := []struct {
		name  string
		in    input
		want  report.Probe
		unset bool
	}{
		{name: "public IPv4 preferred over IPv6",
			in:   input{listeners: []listener{hostListener("tcp", "0.0.0.0", 22, "sshd")}, hostAddrs: addrs("10.0.0.5", "2001:db8::7", "198.51.100.7")},
			want: report.Probe{Host: "198.51.100.7", Port: 22, Proto: "tcp"}},
		{name: "no public address",
			in:   input{listeners: []listener{hostListener("tcp", "::", 22, "sshd")}, hostAddrs: private},
			want: report.Probe{Host: "", Port: 22, Proto: "tcp"}},
		{name: "IPv6 only host",
			in:   input{listeners: []listener{hostListener("tcp", "::", 22, "sshd")}, hostAddrs: append(private, addrs("2001:db8::7")...)},
			want: report.Probe{Host: "2001:db8::7", Port: 22, Proto: "tcp"}},
		{name: "bound to a specific public address",
			in:   input{listeners: []listener{hostListener("tcp", "203.0.113.9", 443, "nginx")}, hostAddrs: addrs("198.51.100.7", "203.0.113.9")},
			want: report.Probe{Host: "203.0.113.9", Port: 443, Proto: "tcp"}},
		{name: "bound to a private address",
			in:   input{listeners: []listener{hostListener("tcp", "10.0.0.5", 9100, "node_exporter")}, hostAddrs: addrs("198.51.100.7", "10.0.0.5")},
			want: report.Probe{Host: "10.0.0.5", Port: 9100, Proto: "tcp"}},
		{name: "udp",
			in:   input{listeners: []listener{hostListener("udp", "0.0.0.0", 51820, "")}, hostAddrs: addrs("198.51.100.7")},
			want: report.Probe{Host: "198.51.100.7", Port: 51820, Proto: "udp"}},
		{name: "container on all interfaces",
			in:   input{containers: []discovery.Container{container("db", "postgres:17", 5432, 5432)}, hostAddrs: addrs("198.51.100.7")},
			want: report.Probe{Host: "198.51.100.7", Port: 5432, Proto: "tcp"}},
		{name: "nodeport uses the host address",
			in: input{services: []discovery.Service{{Namespace: "a", Name: "redis", Type: "NodePort",
				Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 6379, TargetPort: 6379, NodePort: 30379}}}}, hostAddrs: addrs("198.51.100.7")},
			want: report.Probe{Host: "198.51.100.7", Port: 30379, Proto: "tcp"}},
		{name: "load balancer uses its external IP",
			in: input{services: []discovery.Service{{Namespace: "a", Name: "es", Type: "LoadBalancer", ExternalIPs: []string{"lb.example.com", "203.0.113.10"},
				Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 9200, TargetPort: 9200}}}}, hostAddrs: addrs("198.51.100.7")},
			want: report.Probe{Host: "203.0.113.10", Port: 9200, Proto: "tcp"}},
		{name: "load balancer without an IP falls back to the host",
			in: input{services: []discovery.Service{{Namespace: "a", Name: "es", Type: "LoadBalancer", ExternalIPs: []string{"1.2.3.4; rm -rf ~"},
				Ports: []discovery.ServicePort{{Protocol: "tcp", Port: 9200, TargetPort: 9200}}}}, hostAddrs: addrs("198.51.100.7")},
			want: report.Probe{Host: "198.51.100.7", Port: 9200, Proto: "tcp"}},
		{name: "ingresses get no probe",
			in:    input{ingresses: []discovery.Ingress{{Namespace: "a", Name: "web", Hosts: []string{"x.example.com"}}}, hostAddrs: addrs("198.51.100.7")},
			unset: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.in.isRoot = true
			f := analyzeOne(t, tt.in)
			if tt.unset {
				if f.Verify != nil {
					t.Fatalf("unexpected probe %+v", *f.Verify)
				}
				return
			}
			if f.Verify == nil || *f.Verify != tt.want {
				t.Fatalf("probe = %+v, want %+v", f.Verify, tt.want)
			}
		})
	}
}

func TestChooseTarget(t *testing.T) {
	const (
		eth0     = "198.51.100.7"
		floating = "203.0.113.50"
		second   = "203.0.113.60"
		v6       = "2001:db8::7"
	)
	join := func(lists ...[]discovery.IfaceAddr) []discovery.IfaceAddr {
		var out []discovery.IfaceAddr
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	tests := []struct {
		name   string
		addrs  []discovery.IfaceAddr
		routes defaultRoutes
		want   string
		others []string
	}{
		{name: "mapped IPv4 without routes", addrs: addrs("::ffff:198.51.100.7"), want: eth0},
		{name: "private and CGNAT only", addrs: addrs("100.127.255.254", "192.168.1.2")},
		{name: "IPv4 preferred without routes", addrs: addrs("fd12::1", "2001:db8::1", "203.0.113.1"), want: "203.0.113.1"},
		{name: "nothing", addrs: nil},
		{name: "floating IP on lo listed first",
			addrs:  join(on("lo", "127.0.0.1", floating), on("eth0", eth0)),
			routes: defaultRoutes{v4: "eth0"},
			want:   eth0, others: []string{floating}},
		{name: "floating IP on lo without a default route",
			addrs: join(on("lo", "127.0.0.1", floating), on("eth0", eth0)),
			want:  eth0, others: []string{floating}},
		{name: "only a floating IP",
			addrs:  join(on("lo", "127.0.0.1", floating), on("eth0", "10.0.0.5")),
			routes: defaultRoutes{v4: "eth0"},
			want:   "", others: []string{floating}},
		{name: "secondary IP on eth0",
			addrs:  on("eth0", eth0, second, v6),
			routes: defaultRoutes{v4: "eth0", v6: "eth0"},
			want:   eth0, others: []string{second}},
		{name: "default route interface wins over listing order",
			addrs:  join(on("eth1", "192.0.2.10"), on("eth0", eth0)),
			routes: defaultRoutes{v4: "eth0"},
			want:   eth0},
		{name: "IPv6-only default route",
			addrs:  join(on("ens10", "192.0.2.10"), on("eth0", "fe80::1", v6)),
			routes: defaultRoutes{v6: "eth0"},
			want:   v6},
		{name: "default route interface without a public address",
			addrs:  join(on("eth0", "10.0.0.5"), on("eth1", "192.0.2.10")),
			routes: defaultRoutes{v4: "eth0"},
			want:   "192.0.2.10"},
		{name: "no default route keeps the old order",
			addrs: join(on("eth1", v6), on("eth0", eth0)),
			want:  eth0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := chooseTarget(tt.addrs, tt.routes)
			if got.primary != tt.want || !slices.Equal(got.others, tt.others) {
				t.Fatalf("chooseTarget = %q %q, want %q %q", got.primary, got.others, tt.want, tt.others)
			}
		})
	}
}

const (
	procRoute = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth1\t00000000\t0102000A\t0003\t0\t0\t200\t00000000\t0\t0\t0\n" +
		"eth0\t00000000\t01643364\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t00643364\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	procRoute6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
	procRouteNoDefault = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00643364\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	procRoute6Unreachable = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n"
)

func TestReadDefaultRoutes(t *testing.T) {
	tests := []struct {
		name  string
		route string
		six   string
		want  defaultRoutes
	}{
		{name: "both, lowest metric wins", route: procRoute, six: procRoute6, want: defaultRoutes{v4: "eth0", v6: "eth0"}},
		{name: "IPv6 only", route: procRouteNoDefault, six: procRoute6, want: defaultRoutes{v6: "eth0"}},
		{name: "no default route", route: procRouteNoDefault, six: procRoute6Unreachable},
		{name: "files missing"},
		{name: "garbage", route: "Iface Destination\n\x00 00000000 x y z\n", six: "short line\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			if tt.route != "" {
				fsys["proc/net/route"] = &fstest.MapFile{Data: []byte(tt.route)}
			}
			if tt.six != "" {
				fsys["proc/net/ipv6_route"] = &fstest.MapFile{Data: []byte(tt.six)}
			}
			if got := readDefaultRoutes(fsys); got != tt.want {
				t.Fatalf("readDefaultRoutes = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReadDefaultRoutesTooLarge(t *testing.T) {
	big := strings.Repeat("eth9\t00643364\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n", maxRouteLines) + procRoute
	fsys := fstest.MapFS{"proc/net/route": &fstest.MapFile{Data: []byte(big)}}
	if got := readDefaultRoutes(fsys); got != (defaultRoutes{}) {
		t.Fatalf("a truncated routing table must count as no default route, got %+v", got)
	}
}

// TestFloatingIPRun covers the failover setup end to end: the floating IP on
// lo is never the target of a port bound to all interfaces, a port bound to
// it keeps it, and the verify section mentions it.
func TestFloatingIPRun(t *testing.T) {
	fsys := fstest.MapFS{
		"proc/net/route": &fstest.MapFile{Data: []byte(procRoute)},
		"proc/net/tcp": &fstest.MapFile{Data: []byte(
			"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
				"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5001 1 0000000000000000 100 0 0 10 0\n" +
				"   1: 327100CB:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5002 1 0000000000000000 100 0 0 10 0\n")},
	}
	env := &discovery.Env{IsRoot: true, FS: fsys,
		Addrs: append(on("lo", "127.0.0.1", "203.0.113.50"), on("eth0", "198.51.100.7")...)}
	res, err := New().Run(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[uint16]string{}
	for _, f := range res.Findings {
		if f.Verify != nil {
			hosts[f.Verify.Port] = f.Verify.Host
		}
	}
	if hosts[22] != "198.51.100.7" || hosts[443] != "203.0.113.50" {
		t.Fatalf("verify hosts = %v", hosts)
	}
	want := []string{"203.0.113.50 is also configured on this host (floating or secondary IP); it may currently route to another server. Verify it separately."}
	if !slices.Equal(res.VerifyNotes, want) {
		t.Fatalf("verify notes = %q", res.VerifyNotes)
	}

	var buf bytes.Buffer
	r := report.Report{Command: "ports", Host: "node",
		Sections: []report.Section{{Module: name, Findings: res.Findings, Notes: res.Notes, VerifyNotes: res.VerifyNotes}}}
	if err := report.Render(&buf, report.FormatTable, r, report.Options{Width: 100}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "nmap -Pn -p 22 198.51.100.7") || !strings.Contains(out, "  203.0.113.50 is also configured on this host") {
		t.Fatalf("verify section:\n%s", out)
	}
	buf.Reset()
	if err := report.Render(&buf, report.FormatTable, r, report.Options{Width: 100, HideVerify: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "also configured") {
		t.Fatalf("note printed without the verify section:\n%s", buf.String())
	}
}
