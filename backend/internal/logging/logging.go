// Package logging configures slog with secret redaction.
package logging

import (
	"io"
	"log/slog"
	"strings"
)

var sensitive = []string{"token", "secret", "password", "authorization", "api_key", "apikey", "cookie", "dsn", "private", "key_envelope", "encrypted_key"}

// New returns a JSON (or text) slog logger that redacts sensitive attributes
// by key name, so a mistaken log call can't print a token.
func New(w io.Writer, level, format string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	opts := &slog.HandlerOptions{Level: lv, ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		k := strings.ToLower(a.Key)
		for _, s := range sensitive {
			if strings.Contains(k, s) {
				return slog.String(a.Key, "[REDACTED]")
			}
		}
		return a
	}}
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
