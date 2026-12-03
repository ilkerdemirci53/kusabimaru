package ports

import (
	"net/netip"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, len(list))
	for i, s := range list {
		out[i] = netip.MustParseAddr(s)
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

func TestPublicIP(t *testing.T) {
	tests := []struct {
		in   []netip.Addr
		want string
	}{
		{addrs("::ffff:198.51.100.7"), "198.51.100.7"},
		{addrs("100.127.255.254", "192.168.1.2"), ""},
		{addrs("fd12::1", "2001:db8::1", "203.0.113.1"), "203.0.113.1"},
		{nil, ""},
	}
	for _, tt := range tests {
		if got := publicIP(tt.in); got != tt.want {
			t.Errorf("publicIP(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
