// Package notify sends scan results to external services. Notifications are
// optional: without a config file nothing happens.
//
// Each service is a Provider in its own package (see internal/notify/slack),
// registered in internal/notify/providers.
package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

// Notifier delivers a report to one external service.
type Notifier interface {
	Name() string
	// Send delivers r. Errors must never contain secret settings.
	Send(ctx context.Context, r Report) error
}

// Field is one setting a provider needs. Fields are always asked
// interactively, never taken from flags or arguments.
type Field struct {
	Key    string
	Prompt string
	// Secret values are read without echo and never printed.
	Secret bool
}

// Settings are a provider's stored values, keyed by Field.Key.
type Settings map[string]string

// Provider configures and builds one kind of notifier.
type Provider interface {
	Name() string
	Description() string
	Fields() []Field
	// New validates settings and returns a notifier using client.
	New(settings Settings, client *http.Client) (Notifier, error)
}

// Report is what a notifier sends.
type Report struct {
	Hostname string
	// Test marks the message sent while configuring a notifier.
	Test      bool
	Threshold report.Severity
	New       []report.Finding
	Resolved  []report.Finding
}

var validProviderName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// CheckProviders validates provider names: they become CLI subcommands and
// config keys.
func CheckProviders(providers []Provider) error {
	seen := map[string]bool{}
	for _, p := range providers {
		name := p.Name()
		switch {
		case !validProviderName.MatchString(name):
			return fmt.Errorf("notify: invalid provider name %q", name)
		case name == "status":
			return fmt.Errorf("notify: provider name %q is reserved", name)
		case seen[name]:
			return fmt.Errorf("notify: duplicate provider %q", name)
		}
		seen[name] = true
	}
	return nil
}

// NewHTTPClient returns the client notifiers use: 10s timeout, no redirects
// (a redirect could forward the secret URL's payload elsewhere), TLS 1.2+
// and proxies from the standard environment variables.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          2,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

// Redact replaces every non-empty secret in err's message with "[redacted]".
func Redact(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	redacted := msg
	for _, s := range secrets {
		if s != "" {
			redacted = strings.ReplaceAll(redacted, s, "[redacted]")
		}
	}
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

func secretValues(p Provider, s Settings) []string {
	var out []string
	for _, f := range p.Fields() {
		if f.Secret {
			out = append(out, s[f.Key])
		}
	}
	return out
}
