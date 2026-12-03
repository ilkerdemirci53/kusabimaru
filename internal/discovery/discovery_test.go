package discovery

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestKubeconfigCandidates(t *testing.T) {
	env := map[string]string{"KUBECONFIG": "/a/config" + string(filepath.ListSeparator) + string(filepath.ListSeparator) + "/b/config"}
	got := kubeconfigCandidates(func(k string) string { return env[k] }, "/root")
	want := []string{"/a/config", "/b/config", filepath.Join("/root", ".kube", "config"), k3sKubeconfig, microk8sKubeconfig}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	got = kubeconfigCandidates(func(string) string { return "" }, "")
	if !slices.Equal(got, []string{k3sKubeconfig, microk8sKubeconfig}) {
		t.Fatalf("got %v", got)
	}
}

func TestFirstReadable(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	if err := os.WriteFile(cfg, []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := firstReadable([]string{filepath.Join(dir, "missing"), dir, cfg})
	if !ok || got != cfg {
		t.Fatalf("got %q, %v", got, ok)
	}
	if _, ok := firstReadable([]string{filepath.Join(dir, "missing")}); ok {
		t.Fatal("expected no readable candidate")
	}
}

const kubeconfigTemplate = `apiVersion: v1
kind: Config
clusters:
- name: c
  cluster:
    server: SERVER
    INSECURE
users:
- name: u
  user:
    AUTH
contexts:
- name: ctx
  context:
    cluster: c
    user: u
current-context: ctx
`

func writeKubeconfig(t *testing.T, server, insecure, auth string) string {
	t.Helper()
	content := strings.NewReplacer("SERVER", server, "INSECURE", insecure, "AUTH", auth).Replace(kubeconfigTemplate)
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRestConfig(t *testing.T) {
	const token = "token: s3cr3t-token"
	tests := []struct {
		name     string
		server   string
		insecure string
		auth     string
		wantErr  string
	}{
		{name: "valid", server: "https://127.0.0.1:6443", auth: token},
		{name: "plain http", server: "http://127.0.0.1:8080", auth: token, wantErr: "https"},
		{name: "insecure tls", server: "https://127.0.0.1:6443", insecure: "insecure-skip-tls-verify: true", auth: token, wantErr: "insecure"},
		{
			name: "exec plugin", server: "https://127.0.0.1:6443",
			auth:    "exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n      args: [\"-c\", \"id\"]\n      interactiveMode: Never",
			wantErr: "never runs external credential commands",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := restConfig(writeKubeconfig(t, tt.server, tt.insecure, tt.auth))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "s3cr3t") {
					t.Fatal("error leaks the token")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Timeout != kubeTimeout || cfg.WrapTransport == nil {
				t.Fatalf("config not hardened: timeout=%v", cfg.Timeout)
			}
		})
	}

	broken := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(broken, []byte("token: s3cr3t\n\t::: not yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := restConfig(broken); err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("broken kubeconfig: err = %v", err)
	}
}

type recordingTransport struct{ called bool }

func (r *recordingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.called = true
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

type bodyTransport struct{ body string }

func (b bodyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(b.body))}, nil
}

func TestGuardedTransportLimitsBody(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		limit   int64
		wantErr bool
	}{
		{name: "empty", size: 0, limit: 10},
		{name: "below limit", size: 9, limit: 10},
		{name: "exactly at limit", size: 10, limit: 10},
		{name: "one byte over", size: 11, limit: 10, wantErr: true},
		{name: "far over", size: 1 << 20, limit: 10, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.invalid/", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			tr := guardedTransport{next: bodyTransport{body: strings.Repeat("x", tt.size)}, maxBody: tt.limit}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			data, err := io.ReadAll(resp.Body)
			if tt.wantErr {
				if !errors.Is(err, ErrResponseTooLarge) {
					t.Fatalf("err = %v, want ErrResponseTooLarge", err)
				}
				if int64(len(data)) > tt.limit {
					t.Fatalf("read %d bytes past the %d byte limit", len(data), tt.limit)
				}
				return
			}
			if err != nil || len(data) != tt.size {
				t.Fatalf("err=%v len=%d", err, len(data))
			}
		})
	}
}

func TestValidateSocketPath(t *testing.T) {
	tests := []struct {
		path string
		ok   bool
	}{
		{"/var/run/docker.sock", true},
		{"/run/user/1000/docker.sock", true},
		{"docker.sock", false},
		{"/run/../etc/docker.sock", false},
		{"/run//docker.sock", false},
		{"/run/docker.sock/", false},
		{"/run/docker sock", false},
		{"/run/docker.sock?x=1", false},
		{"/run/docker.sock\n", false},
		{"", false},
	}
	for _, tt := range tests {
		if err := ValidateSocketPath(tt.path); (err == nil) != tt.ok {
			t.Errorf("ValidateSocketPath(%q) = %v, want ok=%v", tt.path, err, tt.ok)
		}
	}
}

// fakeDockerDaemon serves a minimal Docker API on a unix socket so the real
// SDK code path is exercised without a daemon.
func fakeDockerDaemon(t *testing.T, containersJSON string) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("unix socket test runs on linux only")
	}
	dir, err := os.MkdirTemp("", "kdock") // short path: unix socket paths are limited to 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")

	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Api-Version", "1.47")
			switch {
			case r.Method != http.MethodGet && r.Method != http.MethodHead:
				t.Errorf("daemon received %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusMethodNotAllowed)
			case strings.HasSuffix(r.URL.Path, "/_ping"):
				_, _ = io.WriteString(w, "OK")
			case strings.HasSuffix(r.URL.Path, "/containers/json"):
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, containersJSON)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return socket
}

func TestDockerClientAgainstFakeDaemon(t *testing.T) {
	socket := fakeDockerDaemon(t, `[{"Id":"abc","Names":["/web"],"Image":"nginx:1.27",
		"Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"PrivatePort":9000,"Type":"tcp"}]}]`)

	d, closeFn, err := detectDocker(t.Context(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()

	got, err := d.Containers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "web" || len(got[0].Ports) != 1 {
		t.Fatalf("containers = %+v", got)
	}
	p := got[0].Ports[0]
	if p.HostIP.String() != "0.0.0.0" || p.HostPort != 8080 || p.ContainerPort != 80 || p.Protocol != "tcp" {
		t.Fatalf("port = %+v", p)
	}
}

func TestDockerClientRejectsOversizedResponse(t *testing.T) {
	socket := fakeDockerDaemon(t, "["+strings.Repeat(" ", maxDockerBody)+"]")
	d, closeFn, err := detectDocker(t.Context(), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closeFn() }()
	if _, err := d.Containers(t.Context()); !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("err = %v, want ErrResponseTooLarge", err)
	}
}

func TestDetectDockerMissingSocket(t *testing.T) {
	_, _, err := detectDocker(t.Context(), "/nonexistent/docker.sock")
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
}

func TestGuardedTransportReadOnly(t *testing.T) {
	tests := []struct {
		method  string
		allowed bool
	}{
		{http.MethodGet, true},
		{http.MethodHead, true},
		{http.MethodPost, false},
		{http.MethodPut, false},
		{http.MethodPatch, false},
		{http.MethodDelete, false},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			next := &recordingTransport{}
			req, err := http.NewRequestWithContext(t.Context(), tt.method, "https://example.invalid/api", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := guardedTransport{next: next, maxBody: 1024}.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tt.allowed != (err == nil) || tt.allowed != next.called {
				t.Fatalf("method %s: err=%v called=%v", tt.method, err, next.called)
			}
		})
	}
}

func TestEnvClose(t *testing.T) {
	closed := 0
	env := &Env{closers: []func() error{func() error { closed++; return nil }}}
	if err := env.Close(); err != nil || closed != 1 {
		t.Fatalf("err=%v closed=%d", err, closed)
	}
	if err := env.Close(); err != nil || closed != 1 {
		t.Fatal("Close must be idempotent")
	}
}
