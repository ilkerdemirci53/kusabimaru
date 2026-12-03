package firewall

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

type denyFS struct {
	fs.FS
	denied string
}

func (d denyFS) Open(name string) (fs.File, error) {
	if name == d.denied {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

func ufwFS(conf, defaults, rules, rules6 string) fstest.MapFS {
	fsys := fstest.MapFS{}
	add := func(path, data string) {
		if data != "" {
			fsys[path] = &fstest.MapFile{Data: []byte(data)}
		}
	}
	add("etc/ufw/ufw.conf", conf)
	add("etc/default/ufw", defaults)
	add("etc/ufw/user.rules", rules)
	add("etc/ufw/user6.rules", rules6)
	return fsys
}

const sampleRules = `*filter
:ufw-user-input - [0:0]
### RULES ###

### tuple ### deny tcp 3306 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 3306 -j DROP

### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT

### tuple ### allow any 80,443 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### limit_log tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 5432 0.0.0.0/0 any 10.0.0.0/8 in
### tuple ### allow udp 60000:61000 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 3306 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 9000 0.0.0.0/0 any 0.0.0.0/0 out
### tuple ### route:allow tcp 9100 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow esp any 0.0.0.0/0 any 0.0.0.0/0 in

### END RULES ###
COMMIT
`

func TestUFWCheck(t *testing.T) {
	fsys := ufwFS("ENABLED=yes\n", "DEFAULT_INPUT_POLICY=\"DROP\"\n", sampleRules,
		"### tuple ### allow tcp 8443 ::/0 any ::/0 in\n")
	u, err := LoadUFW(fsys)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		proto string
		port  uint16
		want  Verdict
	}{
		{"tcp", 22, VerdictAllowed},
		{"tcp", 80, VerdictAllowed},
		{"udp", 443, VerdictAllowed},
		{"tcp", 2222, VerdictAllowed},
		{"udp", 60500, VerdictAllowed},
		{"tcp", 8443, VerdictAllowed},
		{"tcp", 3306, VerdictDenied},  // first match wins
		{"tcp", 5432, VerdictDenied},  // only allowed from 10.0.0.0/8
		{"tcp", 9000, VerdictDenied},  // outbound rule
		{"tcp", 9100, VerdictDenied},  // route rule, not an input rule
		{"udp", 22, VerdictDenied},    // wrong protocol
		{"tcp", 61001, VerdictDenied}, // outside range
	}
	for _, tt := range tests {
		if got := u.Check(tt.proto, tt.port); got != tt.want {
			t.Errorf("Check(%s, %d) = %v, want %v", tt.proto, tt.port, got, tt.want)
		}
	}
}

func TestLoadUFW(t *testing.T) {
	tests := []struct {
		name    string
		fsys    fs.FS
		want    Verdict
		wantErr bool
	}{
		{name: "not installed", fsys: fstest.MapFS{}, want: VerdictInactive},
		{name: "disabled", fsys: ufwFS("ENABLED=no\n", "", "", ""), want: VerdictInactive},
		{name: "default accept", fsys: ufwFS("ENABLED=yes\n", "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n", "*filter\n", ""), want: VerdictAllowed},
		{name: "defaults file missing means deny", fsys: ufwFS("ENABLED=yes\n", "", "*filter\n", ""), want: VerdictDenied},
		{
			name: "rules unreadable",
			fsys: denyFS{FS: ufwFS("ENABLED=yes\n", "DEFAULT_INPUT_POLICY=\"DROP\"\n", sampleRules, ""), denied: "etc/ufw/user.rules"},
			want: VerdictUnknown,
		},
		{name: "malformed tuple", fsys: ufwFS("ENABLED=yes\n", "", "### tuple ### allow tcp\n", ""), wantErr: true},
		{name: "invalid port", fsys: ufwFS("ENABLED=yes\n", "", "### tuple ### allow tcp 0 0.0.0.0/0 any 0.0.0.0/0 in\n", ""), wantErr: true},
		{name: "reversed range", fsys: ufwFS("ENABLED=yes\n", "", "### tuple ### allow tcp 90:80 0.0.0.0/0 any 0.0.0.0/0 in\n", ""), wantErr: true},
		{name: "unknown action", fsys: ufwFS("ENABLED=yes\n", "", "### tuple ### nuke tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n", ""), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := LoadUFW(tt.fsys)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := u.Check("tcp", 8080); got != tt.want {
				t.Fatalf("Check = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNilUFWIsInactive(t *testing.T) {
	var u *UFW
	if got := u.Check("tcp", 22); got != VerdictInactive {
		t.Fatalf("got %v", got)
	}
}

// afterRulesUFWDocker is the block ufw-docker adds to /etc/ufw/after.rules.
const afterRulesUFWDocker = `# rules.input-after
*filter
:ufw-after-input - [0:0]
COMMIT

# BEGIN UFW AND DOCKER
*filter
:ufw-user-forward - [0:0]
:ufw-docker-logging-deny - [0:0]
:DOCKER-USER - [0:0]
-A DOCKER-USER -j ufw-user-forward

-A DOCKER-USER -j RETURN -s 10.0.0.0/8
-A DOCKER-USER -j ufw-docker-logging-deny -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -d 172.16.0.0/12
-A DOCKER-USER -j RETURN

-A ufw-docker-logging-deny -j DROP
COMMIT
# END UFW AND DOCKER
`

const afterRulesPlain = `# rules.input-after
*filter
:ufw-after-input - [0:0]
# -A DOCKER-USER -j ufw-user-forward (commented out)
-A ufw-after-input -p udp --dport 137 -j ufw-skip-to-policy-input
COMMIT
`

func TestDockerIntegration(t *testing.T) {
	tests := []struct {
		name  string
		after map[string]string
		deny  string
		want  bool
	}{
		{name: "ufw-docker", after: map[string]string{"etc/ufw/after.rules": afterRulesUFWDocker}, want: true},
		{name: "ipv6 only", after: map[string]string{"etc/ufw/after6.rules": afterRulesUFWDocker}, want: true},
		{name: "own chain", after: map[string]string{"etc/ufw/after.rules": "-I DOCKER-USER 1 -g ufw-docker-forward\n"}, want: true},
		{name: "stock after.rules", after: map[string]string{"etc/ufw/after.rules": afterRulesPlain}},
		{name: "other chain jumps to ufw", after: map[string]string{"etc/ufw/after.rules": "-A FORWARD -j ufw-user-forward\n"}},
		{name: "no after.rules"},
		{name: "unreadable", after: map[string]string{"etc/ufw/after.rules": afterRulesUFWDocker}, deny: "etc/ufw/after.rules"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := ufwFS("ENABLED=yes\n", "", "*filter\n", "")
			for p, data := range tt.after {
				fsys[p] = &fstest.MapFile{Data: []byte(data)}
			}
			var root fs.FS = fsys
			if tt.deny != "" {
				root = denyFS{FS: fsys, denied: tt.deny}
			}
			u, err := LoadUFW(root)
			if err != nil {
				t.Fatal(err)
			}
			if u.DockerIntegration != tt.want {
				t.Fatalf("DockerIntegration = %v, want %v", u.DockerIntegration, tt.want)
			}
		})
	}
}

func TestRouteRules(t *testing.T) {
	rules := `### tuple ### route:allow tcp 5432 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### route:allow tcp 80 172.17.0.2 any 0.0.0.0/0 in
### tuple ### route:allow tcp 3306 0.0.0.0/0 any 203.0.113.7 in
### tuple ### route:deny tcp 6379 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### route:allow tcp 6379 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### route:allow tcp 9000 0.0.0.0/0 any 198.51.100.0/24 in_eth0!out_docker0
### tuple ### route:deny tcp 9000 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 8080 0.0.0.0/0 any 0.0.0.0/0 in
`
	rules6 := "### tuple ### route:allow udp 51000 ::/0 any ::/0 in\n"
	u, err := LoadUFW(ufwFS("ENABLED=yes\n", "", rules, rules6))
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Rules) != 1 || len(u.RouteRules) != 8 {
		t.Fatalf("rules = %d, route rules = %d", len(u.Rules), len(u.RouteRules))
	}
	tests := []struct {
		proto string
		port  uint16
		want  RouteVerdict
	}{
		{"tcp", 5432, RouteAllowed},
		{"tcp", 80, RouteAllowed}, // destination (container IP) is ignored
		{"tcp", 3306, RouteLimited},
		{"tcp", 6379, RouteDenied}, // first match wins
		{"tcp", 9000, RouteLimited},
		{"udp", 51000, RouteAllowed}, // IPv6 rule
		{"tcp", 8080, RouteNone},     // input rules are not route rules
		{"udp", 5432, RouteNone},
	}
	for _, tt := range tests {
		if got := u.Route(tt.proto, tt.port); got != tt.want {
			t.Errorf("Route(%s, %d) = %v, want %v", tt.proto, tt.port, got, tt.want)
		}
	}
	if got := u.Check("tcp", 5432); got != VerdictDenied {
		t.Errorf("a route rule must not open the port for host traffic, got %v", got)
	}
	u.Enabled = false
	if got := u.Route("tcp", 5432); got != RouteNone {
		t.Errorf("disabled UFW: Route = %v", got)
	}
}
