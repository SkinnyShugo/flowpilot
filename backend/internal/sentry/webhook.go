package sentry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// ErrBadSignature means the webhook did not come from Sentry.
var ErrBadSignature = errors.New("invalid Sentry-Hook-Signature")

// VerifySignature checks Sentry-Hook-Signature: the hex HMAC-SHA256 of
// the exact raw body keyed with the integration's Client Secret. The
// comparison is constant time.
func VerifySignature(rawBody []byte, signature, clientSecret string) error {
	if signature == "" || clientSecret == "" {
		return ErrBadSignature
	}
	m := hmac.New(sha256.New, []byte(clientSecret))
	m.Write(rawBody)
	want := hex.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(signature)) {
		return ErrBadSignature
	}
	return nil
}

// VerifyTimestamp rejects deliveries whose Sentry-Hook-Timestamp is too old
// (defence in depth against replays of a captured, validly-signed body).
func VerifyTimestamp(ts string, maxAge time.Duration, now time.Time) error {
	if ts == "" {
		return nil // header is optional in some resources; signature still required
	}
	sec, err := strconv.ParseFloat(ts, 64)
	if err != nil {
		return errors.New("invalid Sentry-Hook-Timestamp")
	}
	age := now.Sub(time.Unix(int64(sec), 0))
	if age > maxAge || age < -maxAge {
		return errors.New("stale Sentry-Hook-Timestamp")
	}
	return nil
}

// WebhookIssue is the issue part of an "issue" resource webhook.
type WebhookIssue struct {
	Action string `json:"action"`
	Data   struct {
		Issue Issue `json:"issue"`
	} `json:"data"`
}

// ParseIssueWebhook returns the issue for actions that should trigger the
// pipeline: "created" (new) and "unresolved" (regressed / reopened).
func ParseIssueWebhook(resource string, body []byte) (*Issue, bool, error) {
	if resource != "issue" {
		return nil, false, nil
	}
	var w WebhookIssue
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, false, err
	}
	switch w.Action {
	case "created", "unresolved":
		if w.Data.Issue.ID == "" {
			return nil, false, errors.New("webhook missing issue id")
		}
		if w.Action == "unresolved" && w.Data.Issue.Substatus == "" {
			w.Data.Issue.Substatus = "regressed"
		}
		return &w.Data.Issue, true, nil
	}
	return nil, false, nil
}
