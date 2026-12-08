package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strings"
	"testing"
)

type failing struct{}

func (failing) Notify(context.Context, Message) error { return errors.New("down") }

func TestSlackAndMulti(t *testing.T) {
	got := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got++ }))
	defer srv.Close()
	// Route the (allowlisted) Slack host to the local test server.
	rt := rtFunc(func(r *http.Request) (*http.Response, error) {
		r2 := r.Clone(r.Context())
		r2.URL.Scheme, r2.URL.Host = "http", strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(r2)
	})
	m := Multi{failing{}, SlackWebhook{URL: "https://hooks.slack.com/services/T000/B000/XXXX", HTTP: &http.Client{Transport: rt}}}
	if err := m.Notify(context.Background(), Message{Title: "PR opened"}); err != nil || got != 1 {
		t.Fatalf("err=%v got=%d", err, got)
	}
	if err := (Multi{failing{}}).Notify(context.Background(), Message{}); err == nil {
		t.Fatal("all failing must error")
	}
}

func TestSMTPHeaderInjection(t *testing.T) {
	s := SMTP{From: "bot@example.com", To: []string{"dev@example.com"}, Send: func(string, smtp.Auth, string, []string, []byte) error { return nil }}
	if err := s.Notify(context.Background(), Message{Title: "x\r\nBcc: evil@example.com"}); err == nil {
		t.Fatal("CRLF must be rejected")
	}
}

func TestSecSlackWebhookURLValidationAndEscaping(t *testing.T) {
	for _, u := range []string{"http://hooks.slack.com/services/x", "https://evil.example/services/x", "https://hooks.slack.com.evil.example/services/x", "https://169.254.169.254/"} {
		if SlackURLAllowed(u) {
			t.Fatalf("allowed %s", u)
		}
		if err := (SlackWebhook{URL: u}).Notify(context.Background(), Message{Title: "x"}); err == nil {
			t.Fatalf("notify to %s succeeded", u)
		}
	}
	if got := slackEscape("<!channel> <https://evil|click>"); strings.Contains(got, "<") {
		t.Fatalf("not escaped: %s", got)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
