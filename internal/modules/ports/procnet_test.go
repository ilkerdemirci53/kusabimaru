package ports

import (
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestParseHexEndpoint(t *testing.T) {
	tests := []struct {
		in       string
		wantAddr string
		wantPort uint16
		wantErr  bool
	}{
		{in: "00000000:0016", wantAddr: "0.0.0.0", wantPort: 22},
		{in: "0100007F:1538", wantAddr: "127.0.0.1", wantPort: 5432},
		{in: "0F02000A:0050", wantAddr: "10.0.2.15", wantPort: 80},
		{in: "00000000000000000000000000000000:0016", wantAddr: "::", wantPort: 22},
		{in: "00000000000000000000000001000000:0277", wantAddr: "::1", wantPort: 631},
		{in: "0000000000000000FFFF00000100007F:0CEA", wantAddr: "127.0.0.1", wantPort: 3306},
		{in: "B80D0120000000000000000001000000:01BB", wantAddr: "2001:db8::1", wantPort: 443},
		{in: "0100007F", wantErr: true},
		{in: "0100007F:ZZZZ", wantErr: true},
		{in: "0100007F:10000", wantErr: true},
		{in: "01007F:0016", wantErr: true},
		{in: "XX00007F:0016", wantErr: true},
		{in: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			addr, port, err := parseHexEndpoint(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v:%d", addr, port)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if addr != netip.MustParseAddr(tt.wantAddr) || port != tt.wantPort {
				t.Fatalf("got %v:%d, want %s:%d", addr, port, tt.wantAddr, tt.wantPort)
			}
		})
	}
}

func TestParseSocketLine(t *testing.T) {
	tcp := procNetFile{path: "proc/net/tcp", proto: "tcp", state: tcpListen}
	udp := procNetFile{path: "proc/net/udp", proto: "udp", state: udpUnconnect}
	tests := []struct {
		name    string
		file    procNetFile
		line    string
		want    bool
		wantErr bool
	}{
		{name: "tcp listen", file: tcp, line: "0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 1001 1", want: true},
		{name: "tcp established", file: tcp, line: "0: 0F02000A:0016 0101A8C0:D431 01 0:0 0:0 0 0 0 1007 1"},
		{name: "udp unconnected", file: udp, line: "1: 00000000:0044 00000000:0000 07 0:0 0:0 0 0 0 2001 2", want: true},
		{name: "udp connected", file: udp, line: "1: 0F02000A:A1B2 08080808:0035 07 0:0 0:0 0 0 0 2003 2"},
		{name: "too few fields", file: tcp, line: "0: 00000000:0016 00000000:0000 0A", wantErr: true},
		{name: "bad state", file: tcp, line: "0: 00000000:0016 00000000:0000 ZZ 0:0 0:0 0 0 0 1 1", wantErr: true},
		{name: "bad inode", file: tcp, line: "0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 -1 1", wantErr: true},
		{name: "bad address", file: tcp, line: "0: 0000:0016 00000000:0000 0A 0:0 0:0 0 0 0 1 1", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ok, err := parseSocketLine(tt.line, tt.file)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if ok != tt.want {
				t.Fatalf("ok = %v, want %v", ok, tt.want)
			}
		})
	}
}

func TestReadListeners(t *testing.T) {
	got, err := readListeners(fixtureFS(t))
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, l := range got {
		keys = append(keys, l.Proto+" "+netip.AddrPortFrom(l.Addr, l.Port).String())
	}
	want := []string{
		"tcp 0.0.0.0:22", "tcp 127.0.0.1:5432", "tcp 0.0.0.0:8080", "tcp 0.0.0.0:30064",
		"tcp [::]:22", "tcp [::1]:631", "tcp 127.0.0.1:3306", "tcp [::]:8080",
		"udp 0.0.0.0:68", "udp 127.0.0.53:53",
	}
	if !slices.Equal(keys, want) {
		t.Fatalf("listeners:\n got %v\nwant %v", keys, want)
	}
}

func TestReadListenersErrors(t *testing.T) {
	tests := []struct {
		name string
		fsys fstest.MapFS
		want string
	}{
		{
			name: "missing files are skipped",
			fsys: fstest.MapFS{},
		},
		{
			name: "malformed line",
			fsys: fstest.MapFS{"proc/net/tcp": {Data: []byte("header\n 0: garbage\n")}},
			want: "malformed socket line",
		},
		{
			name: "overlong line",
			fsys: fstest.MapFS{"proc/net/tcp": {Data: []byte("header\n" + strings.Repeat("A", 70000) + "\n")}},
			want: "token too long",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readListeners(tt.fsys)
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want containing %q", err, tt.want)
			}
		})
	}
}

func TestProcessNames(t *testing.T) {
	fsys := fixtureFS(t)
	fsys["proc/500/fd/1"] = &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte("socket:[notanumber]")}
	got := processNames(t.Context(), fsys, map[uint64]bool{1001: true, 1003: true, 2001: true, 9999: true})
	want := map[uint64]string{1001: "sshd", 1003: "docker-proxy", 2001: "dhclient"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for ino, name := range want {
		if got[ino] != name {
			t.Errorf("inode %d: got %q, want %q", ino, got[ino], name)
		}
	}
}

func TestParseSocketLink(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"socket:[12345]", 12345, true},
		{"socket:[]", 0, false},
		{"socket:[12", 0, false},
		{"pipe:[12345]", 0, false},
		{"/dev/null", 0, false},
		{"socket:[99999999999999999999999]", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseSocketLink(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseSocketLink(%q) = %d, %v; want %d, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}
