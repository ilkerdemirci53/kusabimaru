package discovery

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
			wantErr: "exec",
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

func TestReadOnlyTransport(t *testing.T) {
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
			resp, err := readOnlyTransport{next: next}.RoundTrip(req)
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
