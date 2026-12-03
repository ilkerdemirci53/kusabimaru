package slack

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const webhook = "https://hooks.slack.com/services/T0000000/B0000000/XXXXXXXXXXXXXXXXXXXXXXXX"

func TestValidateWebhookURL(t *testing.T) {
	tests := []struct {
		url string
		ok  bool
	}{
		{webhook, true},
		{"https://hooks.slack.com/services/T1/B2/abc_DEF-123", true},
		{"http://hooks.slack.com/services/T1/B2/x", false},
		{"https://hooks.slack.com.evil.com/services/T1/B2/x", false},
		{"https://evil.com/services/T1/B2/x", false},
		{"https://evilhooks.slack.com/services/T1/B2/x", false},
		{"https://hooks.slack.com:8443/services/T1/B2/x", false},
		{"https://user:pw@hooks.slack.com/services/T1/B2/x", false},
		{"https://hooks.slack.com@evil.com/services/T1/B2/x", false},
		{"https://hooks.slack.com/workflows/T1/B2/x", false},
		{"https://hooks.slack.com/services/", false},
		{"https://hooks.slack.com/services/../api/x", false},
		{"https://hooks.slack.com/services/T1/%2e%2e/x", false},
		{"https://hooks.slack.com/services/T1/B2/x?redirect=evil", false},
		{"https://hooks.slack.com/services/T1/B2/x#frag", false},
		{"https://HOOKS.SLACK.COM/services/T1/B2/x", false},
		{"https://hooks.slack.com/services/T1/B2/x y", false},
		{"https://hooks.slack.com/services/T1/B2/x\n", false},
		{"hooks.slack.com/services/T1/B2/x", false},
		{"", false},
		{"https://hooks.slack.com/services/" + strings.Repeat("a", 600), false},
	}
	for _, tt := range tests {
		err := ValidateWebhookURL(tt.url)
		if (err == nil) != tt.ok {
			t.Errorf("ValidateWebhookURL(%q) = %v, want ok=%v", tt.url, err, tt.ok)
		}
		if err != nil && tt.url != "" && strings.Contains(err.Error(), tt.url) {
			t.Errorf("error leaks the URL: %v", err)
		}
	}
}

func TestFormatEscapesAndSanitizes(t *testing.T) {
	tests := []struct {
		name    string
		title   string
		absent  []string
		present []string
	}{
		{name: "channel mention", title: "<!channel> wake up", absent: []string{"<!channel>"}, present: []string{"&lt;!channel&gt;"}},
		{name: "here mention", title: "<!here|here>", absent: []string{"<!here"}},
		{name: "user mention", title: "ping <@U12345>", absent: []string{"<@U12345>"}},
		{name: "link injection", title: "<https://evil.example|click me>", absent: []string{"<https://"}},
		{name: "ampersand", title: "a & b", present: []string{"a &amp; b"}},
		{name: "terminal escapes", title: "\x1b[31mred\x1b[0m\u202e", absent: []string{"\x1b", "\u202e"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := notify.Report{
				Hostname:  "vps<!channel>",
				Threshold: report.SeverityHigh,
				New:       []report.Finding{{Severity: report.SeverityHigh, Title: tt.title, Resource: "container <@U1>"}},
			}
			out := Format(r)
			for _, s := range append(tt.absent, "<!channel>", "<@U1>") {
				if strings.Contains(out, s) {
					t.Errorf("output contains %q:\n%s", s, out)
				}
			}
			for _, s := range tt.present {
				if !strings.Contains(out, s) {
					t.Errorf("output lacks %q:\n%s", s, out)
				}
			}
			if !strings.Contains(out, "vps&lt;!channel&gt;") {
				t.Errorf("hostname missing or unescaped:\n%s", out)
			}
		})
	}
}

func TestFormat(t *testing.T) {
	redis := report.Finding{Severity: report.SeverityHigh, Title: "Docker publishes Redis 6379/tcp on all interfaces",
		Summary: report.Summary{Key: "6379/tcp", Name: "Redis", Source: "container kusabi-fake", Location: "all interfaces"}}
	ssh := report.Finding{Severity: report.SeverityMedium, Title: "SSH reachable",
		Summary: report.Summary{Key: "22/tcp", Name: "SSH", Source: "sshd"}}
	reboot := report.Finding{Severity: report.SeverityHigh, Title: "Reboot required",
		Summary: report.Summary{Key: "reboot", Name: "Reboot required", Source: "kernel 6.8.0-31 → 6.8.0-45"}}
	plain := report.Finding{Severity: report.SeverityLow, Title: "Something without a summary"}
	footer := "\nRun `sudo kusabi scan` on vps1 for details"
	tests := []struct {
		name string
		r    notify.Report
		want string
	}{
		{name: "only new", r: notify.Report{Hostname: "vps1", New: []report.Finding{redis}},
			want: ":red_circle: 1 new finding on *vps1*\n• [HIGH] Redis 6379/tcp · container kusabi-fake\n" + footer},
		{name: "only resolved", r: notify.Report{Hostname: "vps1", Resolved: []report.Finding{ssh, plain}},
			want: ":white_check_mark: 2 findings resolved on *vps1*\n• [MEDIUM] SSH 22/tcp · sshd\n• [LOW] Something without a summary\n" + footer},
		{name: "both", r: notify.Report{Hostname: "vps1", New: []report.Finding{redis, reboot}, Resolved: []report.Finding{ssh}},
			want: ":red_circle: 2 new findings on *vps1*\n" +
				"• [HIGH] Redis 6379/tcp · container kusabi-fake\n" +
				"• [HIGH] Reboot required · kernel 6.8.0-31 → 6.8.0-45\n" +
				"\n:white_check_mark: 1 finding resolved on *vps1*\n" +
				"• [MEDIUM] SSH 22/tcp · sshd\n" + footer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Format(tt.r)
			if got != tt.want {
				t.Fatalf("got:\n%s\nwant:\n%s", got, tt.want)
			}
			if strings.Contains(got, " 0 ") {
				t.Fatalf("message mentions a zero count:\n%s", got)
			}
		})
	}
}

func TestFormatEscapesSummaries(t *testing.T) {
	f := report.Finding{Severity: report.SeverityHigh, Title: "t",
		Summary: report.Summary{Key: "<!here>", Name: "<@U1>", Source: "container <https://evil.example|x>\x1b[2J"}}
	out := Format(notify.Report{Hostname: "vps1", New: []report.Finding{f}, Resolved: []report.Finding{f}})
	for _, s := range []string{"<!here>", "<@U1>", "<https://", "\x1b"} {
		if strings.Contains(out, s) {
			t.Errorf("output contains %q:\n%s", s, out)
		}
	}
}

func TestFormatTruncatesLongLists(t *testing.T) {
	var findings []report.Finding
	for range 25 {
		findings = append(findings, report.Finding{Severity: report.SeverityHigh, Title: strings.Repeat("x", 1000)})
	}
	out := Format(notify.Report{Hostname: "vps1", Threshold: report.SeverityHigh, New: findings, Resolved: findings[:3]})
	for _, want := range []string{"vps1", "25 new findings", "3 findings resolved", "+15 more"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(out, "\n• ") != 10+1+3 {
		t.Errorf("unexpected number of lines:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if len([]rune(line)) > maxLineRunes+10 {
			t.Fatalf("line not truncated: %d runes", len([]rune(line)))
		}
	}
}

// fakeSlack serves the webhook. The client rewrites requests for
// hooks.slack.com to the test server, so the real validation code runs and
// nothing ever reaches Slack.
func fakeSlack(t *testing.T, handler http.HandlerFunc) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := notify.NewHTTPClient()
	base := srv.Client().Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != webhookHost {
			t.Errorf("request to unexpected host %q", r.URL.Host)
		}
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = target.Scheme, target.Host
		return base.RoundTrip(r)
	})
	return client
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSend(t *testing.T) {
	var body payload
	client := fakeSlack(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/services/T0000000/B0000000/XXXXXXXXXXXXXXXXXXXXXXXX" ||
			r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		data, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(data, &body); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(w, "ok")
	})
	n, err := Provider{}.New(notify.Settings{fieldWebhookURL: webhook}, client)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Send(t.Context(), notify.Report{Hostname: "vps1", Test: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body.Text, "vps1") || body.UnfurlLinks || body.UnfurlMedia {
		t.Fatalf("payload = %+v", body)
	}
}

func TestSendErrorsNeverLeakTheURL(t *testing.T) {
	var redirectHits atomic.Int32
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{
			name:    "server error",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
			want:    "HTTP 500",
		},
		{
			name:    "invalid token",
			handler: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "invalid_token", http.StatusForbidden) },
			want:    "HTTP 403",
		},
		{
			name: "redirect is not followed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/elsewhere" {
					redirectHits.Add(1)
					return
				}
				http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			},
			want: "HTTP 307",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := Provider{}.New(notify.Settings{fieldWebhookURL: webhook}, fakeSlack(t, tt.handler))
			if err != nil {
				t.Fatal(err)
			}
			err = n.Send(t.Context(), notify.Report{Hostname: "vps1", Test: true})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), webhook) || strings.Contains(err.Error(), "XXXXXXXX") {
				t.Fatalf("error leaks the webhook: %v", err)
			}
		})
	}
	if redirectHits.Load() != 0 {
		t.Fatal("redirect was followed")
	}

	t.Run("transport error", func(t *testing.T) {
		client := notify.NewHTTPClient()
		client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, io.ErrUnexpectedEOF
		})
		n, err := Provider{}.New(notify.Settings{fieldWebhookURL: webhook}, client)
		if err != nil {
			t.Fatal(err)
		}
		err = n.Send(t.Context(), notify.Report{Test: true})
		if err == nil || strings.Contains(err.Error(), "hooks.slack.com") || strings.Contains(err.Error(), "XXXXXXXX") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestNewRejectsInvalidURL(t *testing.T) {
	_, err := Provider{}.New(notify.Settings{fieldWebhookURL: "https://evil.com/services/x"}, notify.NewHTTPClient())
	if err == nil || strings.Contains(err.Error(), "evil.com/services") {
		t.Fatalf("err = %v", err)
	}
}
