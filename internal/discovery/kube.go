package discovery

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	networkingv1client "k8s.io/client-go/kubernetes/typed/networking/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	kubeTimeout        = 10 * time.Second
	kubePageSize       = 500
	maxKubeObjects     = 20000
	maxKubeconfigBytes = 1 << 20
	maxKubeBody        = 64 << 20 // per response; lists are paginated

	k3sKubeconfig      = "/etc/rancher/k3s/k3s.yaml"
	microk8sKubeconfig = "/var/snap/microk8s/current/credentials/client.config"
)

type kubeClient struct {
	core       corev1client.CoreV1Interface
	networking networkingv1client.NetworkingV1Interface
}

// kubeconfigCandidates returns kubeconfig paths in priority order: every
// entry of KUBECONFIG, ~/.kube/config, k3s, then microk8s.
func kubeconfigCandidates(getenv func(string) string, home string) []string {
	var paths []string
	for _, p := range filepath.SplitList(getenv("KUBECONFIG")) {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if home != "" {
		paths = append(paths, filepath.Join(home, ".kube", "config"))
	}
	return append(paths, k3sKubeconfig, microk8sKubeconfig)
}

// firstReadable returns the first candidate that is a readable regular file
// of sane size. Unreadable files (typically root-only k3s configs when not
// running as root) are skipped.
func firstReadable(candidates []string) (string, bool) {
	for _, c := range candidates {
		path, err := filepath.Abs(filepath.Clean(c))
		if err != nil {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxKubeconfigBytes {
			continue
		}
		// #nosec G304 -- kubeconfig locations are chosen by the operator (KUBECONFIG) or are fixed well-known paths; the file is only opened to check readability.
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		_ = f.Close()
		return path, true
	}
	return "", false
}

// detectKubernetes returns a read-only client for the first usable kubeconfig.
// The returned warning never contains kubeconfig contents.
func detectKubernetes(ctx context.Context, candidates []string) (*kubeClient, string) {
	path, ok := firstReadable(candidates)
	if !ok {
		return nil, ""
	}
	cfg, err := restConfig(path)
	if err != nil {
		return nil, fmt.Sprintf("skipping Kubernetes: kubeconfig %s: %v", path, err)
	}
	k, err := newKubeClient(cfg)
	if err != nil {
		return nil, fmt.Sprintf("skipping Kubernetes: %v", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	if err := k.core.RESTClient().Get().AbsPath("/version").Do(pingCtx).Error(); err != nil {
		return nil, fmt.Sprintf("skipping Kubernetes: API server from %s is unreachable", path)
	}
	return k, ""
}

func restConfig(path string) (*rest.Config, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil {
		// The underlying error may quote parts of the file, so it is not shown.
		return nil, fmt.Errorf("cannot be parsed")
	}
	// Exec and auth-provider plugins would make kusabi run arbitrary commands.
	if cfg.ExecProvider != nil || cfg.AuthProvider != nil {
		return nil, fmt.Errorf("uses an exec or auth-provider credential plugin (typical for EKS, GKE and AKS); " +
			"kusabi never runs external credential commands, so use a kubeconfig with a client certificate or token (as k3s and microk8s provide)")
	}
	if !strings.HasPrefix(cfg.Host, "https://") {
		return nil, fmt.Errorf("API server must use https")
	}
	if cfg.Insecure {
		return nil, fmt.Errorf("insecure-skip-tls-verify is not allowed")
	}

	cfg.Timeout = kubeTimeout
	cfg.UserAgent = "kusabi"
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		return guardedTransport{next: rt, maxBody: maxKubeBody}
	}
	return cfg, nil
}

func newKubeClient(cfg *rest.Config) (*kubeClient, error) {
	core, err := corev1client.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	networking, err := networkingv1client.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	return &kubeClient{core: core, networking: networking}, nil
}

func (k *kubeClient) Services(ctx context.Context) ([]Service, error) {
	var out []Service
	opts := metav1.ListOptions{Limit: kubePageSize}
	for {
		list, err := k.core.Services(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("kubernetes: list services: %w", err)
		}
		for _, s := range list.Items {
			svc := Service{
				Namespace:   s.Namespace,
				Name:        s.Name,
				Type:        string(s.Spec.Type),
				ExternalIPs: append([]string(nil), s.Spec.ExternalIPs...),

				HealthCheckNodePort: s.Spec.HealthCheckNodePort,
			}
			for _, p := range s.Spec.Ports {
				svc.Ports = append(svc.Ports, ServicePort{
					Name:     p.Name,
					Protocol: strings.ToLower(string(p.Protocol)),
					Port:     p.Port,
					NodePort: p.NodePort,

					TargetPort:     p.TargetPort.IntVal,
					TargetPortName: p.TargetPort.StrVal,
				})
			}
			for _, lb := range s.Status.LoadBalancer.Ingress {
				if lb.IP != "" {
					svc.ExternalIPs = append(svc.ExternalIPs, lb.IP)
				} else if lb.Hostname != "" {
					svc.ExternalIPs = append(svc.ExternalIPs, lb.Hostname)
				}
			}
			out = append(out, svc)
		}
		if len(out) > maxKubeObjects {
			return nil, fmt.Errorf("kubernetes: more than %d services", maxKubeObjects)
		}
		if list.Continue == "" {
			return out, nil
		}
		opts.Continue = list.Continue
	}
}

func (k *kubeClient) Ingresses(ctx context.Context) ([]Ingress, error) {
	var out []Ingress
	opts := metav1.ListOptions{Limit: kubePageSize}
	for {
		list, err := k.networking.Ingresses(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return nil, fmt.Errorf("kubernetes: list ingresses: %w", err)
		}
		for _, in := range list.Items {
			ing := Ingress{Namespace: in.Namespace, Name: in.Name, TLS: len(in.Spec.TLS) > 0}
			for _, r := range in.Spec.Rules {
				host := r.Host
				if host == "" {
					host = "*"
				}
				ing.Hosts = append(ing.Hosts, host)
			}
			if len(ing.Hosts) == 0 && in.Spec.DefaultBackend != nil {
				ing.Hosts = []string{"*"}
			}
			out = append(out, ing)
		}
		if len(out) > maxKubeObjects {
			return nil, fmt.Errorf("kubernetes: more than %d ingresses", maxKubeObjects)
		}
		if list.Continue == "" {
			return out, nil
		}
		opts.Continue = list.Continue
	}
}
