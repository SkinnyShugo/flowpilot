// Package notify delivers run notifications. Slack/SMTP/fan-out are adapted
// from the Sentry Autofix Pipeline module.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// Message is a notification.
type Message struct {
	Title string         `json:"title"`
	Body  string         `json:"body"`
	URL   string         `json:"url,omitempty"`
	Meta  map[string]any `json:"meta,omitempty"`
}

// Notifier sends a message.
type Notifier interface {
	Notify(ctx context.Context, m Message) error
}

// Log writes notifications to the structured log (always on; shows in the run log too).
type Log struct{ Logger *slog.Logger }

// Notify implements Notifier.
func (l Log) Notify(_ context.Context, m Message) error {
	l.Logger.Info("notification", "title", m.Title, "url", m.URL)
	return nil
}

// SlackWebhook posts to a Slack incoming webhook. The URL is a secret.
type SlackWebhook struct {
	URL  string
	HTTP *http.Client
}

// Notify implements Notifier.
// SlackURLAllowed reports whether u is a Slack incoming-webhook URL
// (https://hooks.slack.com/...). Anything else is refused (SSRF, SA-07).
func SlackURLAllowed(u string) bool {
	return strings.HasPrefix(u, "https://hooks.slack.com/services/") && !strings.ContainsAny(u, " \r\n@")
}

// slackEscape neutralises Slack mrkdwn control characters so model- or
// event-authored text cannot inject links or mentions (<!channel>, <url|x>).
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (s SlackWebhook) Notify(ctx context.Context, m Message) error {
	if !SlackURLAllowed(s.URL) {
		return errors.New("notify: slack webhook URL must be https://hooks.slack.com/services/...")
	}
	text := "*" + slackEscape(m.Title) + "*"
	if m.Body != "" {
		text += "\n" + slackEscape(m.Body)
	}
	if strings.HasPrefix(m.URL, "https://") {
		text += "\n" + slackEscape(m.URL)
	}
	b, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(b))
	if err != nil {
		return errors.New("notify: invalid slack webhook")
	}
	req.Header.Set("Content-Type", "application/json")
	c := s.HTTP
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	if c.CheckRedirect == nil {
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		c = &cc
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("notify: slack request failed") // don't leak the URL via url.Error
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("notify: slack webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SMTP sends plain-text mail through your own MTA.
type SMTP struct {
	Addr string
	Auth smtp.Auth
	From string
	To   []string
	Send func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
}

// Notify implements Notifier.
func (s SMTP) Notify(_ context.Context, m Message) error {
	for _, v := range append([]string{m.Title, s.From}, s.To...) {
		if strings.ContainsAny(v, "\r\n") { // header injection guard
			return errors.New("notify: CR/LF not allowed in headers")
		}
	}
	body := m.Body
	if m.URL != "" {
		body += "\r\n\r\n" + m.URL
	}
	msg := []byte("From: " + s.From + "\r\nTo: " + strings.Join(s.To, ", ") + "\r\nSubject: " + m.Title +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n")
	send := s.Send
	if send == nil {
		send = smtp.SendMail
	}
	return send(s.Addr, s.Auth, s.From, s.To, msg)
}

// Multi fans out and succeeds if at least one notifier delivered.
type Multi []Notifier

// Notify implements Notifier.
func (m Multi) Notify(ctx context.Context, msg Message) error {
	var errs []error
	ok := 0
	for _, n := range m {
		if err := n.Notify(ctx, msg); err != nil {
			errs = append(errs, err)
			continue
		}
		ok++
	}
	if ok == 0 && len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}
