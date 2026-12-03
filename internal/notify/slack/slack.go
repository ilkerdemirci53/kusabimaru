// Package slack sends notifications to a Slack incoming webhook.
package slack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/ilkerdemirci53/kusabimaru/internal/notify"
	"github.com/ilkerdemirci53/kusabimaru/internal/report"
)

const (
	name            = "slack"
	fieldWebhookURL = "webhook_url"
	webhookHost     = "hooks.slack.com"
	maxURLLength    = 512
	maxItems        = 10
	maxLineRunes    = 300
)

var webhookPath = regexp.MustCompile(`^/services/[A-Za-z0-9_/-]+$`)

// Provider implements notify.Provider.
type Provider struct{}

// Name implements notify.Provider.
func (Provider) Name() string { return name }

// Description implements notify.Provider.
func (Provider) Description() string { return "Send notifications to a Slack incoming webhook" }

// Fields implements notify.Provider.
func (Provider) Fields() []notify.Field {
	return []notify.Field{{
		Key:    fieldWebhookURL,
		Prompt: "Slack incoming webhook URL (https://hooks.slack.com/services/...)",
		Secret: true,
	}}
}

// New implements notify.Provider.
func (Provider) New(s notify.Settings, client *http.Client) (notify.Notifier, error) {
	u := s[fieldWebhookURL]
	if err := ValidateWebhookURL(u); err != nil {
		return nil, err
	}
	if client == nil {
		return nil, errors.New("slack: no HTTP client")
	}
	return &Notifier{webhook: u, client: client}, nil
}

// ValidateWebhookURL accepts only https://hooks.slack.com/services/...
// URLs. Its errors never include the URL.
func ValidateWebhookURL(raw string) error {
	invalid := func(why string) error { return fmt.Errorf("invalid Slack webhook URL: %s", why) }
	if raw == "" || len(raw) > maxURLLength {
		return invalid("empty or too long")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= ' ' || raw[i] >= 0x7f {
			return invalid("contains whitespace or non-ASCII characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return invalid("cannot be parsed")
	}
	switch {
	case u.Scheme != "https":
		return invalid("must use https")
	case u.Host != webhookHost:
		return invalid("host must be exactly " + webhookHost)
	case u.User != nil:
		return invalid("must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "":
		return invalid("must not contain a query, fragment or escaped characters")
	case !webhookPath.MatchString(u.Path):
		return invalid("path must start with /services/")
	}
	return nil
}

// Notifier posts messages to one webhook.
type Notifier struct {
	webhook string
	client  *http.Client
}

// Name implements notify.Notifier.
func (*Notifier) Name() string { return name }

type payload struct {
	Text        string `json:"text"`
	UnfurlLinks bool   `json:"unfurl_links"`
	UnfurlMedia bool   `json:"unfurl_media"`
}

// Send implements notify.Notifier. Errors never contain the webhook URL.
func (n *Notifier) Send(ctx context.Context, r notify.Report) error {
	body, err := json.Marshal(payload{Text: Format(r)})
	if err != nil {
		return fmt.Errorf("slack: encode message: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhook, bytes.NewReader(body))
	if err != nil {
		return errors.New("slack: cannot build request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kusabi")

	resp, err := n.client.Do(req)
	if err != nil {
		// *url.Error embeds the full URL; keep only the underlying cause.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return notify.Redact(fmt.Errorf("slack: request failed: %w", err), n.webhook)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("slack: webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Format renders a report as Slack mrkdwn. All external text is sanitized
// and escaped, so findings cannot create links or mentions such as
// <!channel>, <!here> or <@U123>.
func Format(r notify.Report) string {
	host := escape(r.Hostname, maxLineRunes)
	if r.Test {
		return fmt.Sprintf(":white_check_mark: *kusabi* test message from *%s*. Notifications are working.", host)
	}

	var b strings.Builder
	if n := len(r.New); n > 0 {
		fmt.Fprintf(&b, ":red_circle: %s on *%s*\n", plural(n, "new finding", "new findings"), host)
		writeItems(&b, r.New)
	}
	if n := len(r.Resolved); n > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, ":white_check_mark: %s resolved on *%s*\n", plural(n, "finding", "findings"), host)
		writeItems(&b, r.Resolved)
	}
	fmt.Fprintf(&b, "\nRun `sudo kusabi scan` on %s for details", host)
	return b.String()
}

func writeItems(b *strings.Builder, findings []report.Finding) {
	for i, f := range findings {
		if i == maxItems {
			fmt.Fprintf(b, "• +%d more\n", len(findings)-maxItems)
			break
		}
		fmt.Fprintf(b, "• %s\n", escape(Item(f), maxLineRunes))
	}
}

// Item is the short form of a finding, e.g.
// "[HIGH] Redis 6379/tcp · container kusabi-fake". Findings without a
// summary are shown by their title.
func Item(f report.Finding) string {
	s := f.Summary
	var subject []string
	if s.Name != "" {
		subject = append(subject, s.Name)
	}
	// A key that only repeats the name ("reboot" in "Reboot required") is left out.
	if s.Key != "" && !strings.Contains(strings.ToLower(s.Name), strings.ToLower(s.Key)) {
		subject = append(subject, s.Key)
	}
	text := strings.Join(subject, " ")
	if text == "" {
		text = f.Title
	}
	if s.Source != "" {
		text += " · " + s.Source
	}
	return "[" + strings.ToUpper(f.Severity.String()) + "] " + text
}

var mrkdwnEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// escape sanitizes and truncates before escaping, so an entity is never cut.
func escape(s string, limit int) string {
	s = report.Sanitize(s)
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit-1]) + "…"
	}
	return mrkdwnEscaper.Replace(s)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
