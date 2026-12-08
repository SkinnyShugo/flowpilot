package sentry

import (
	"regexp"
	"strings"
)

// Redaction runs before ANY data is sent to an LLM (POPIA / GDPR data
// minimisation). It is deliberately aggressive: false positives only cost
// a little context, false negatives leak personal data.
//
// Patterns for private keys, URL credentials and the Luhn-checked long
// numbers were merged from the Sentry Autofix Pipeline module.
var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[PRIVATE_KEY]"},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*://)[^\s/:@]+:[^\s/@]+@`), "${1}[REDACTED]@"},
	{regexp.MustCompile(`(?i)bearer\s+[a-z0-9._\-]+`), "Bearer [REDACTED]"},
	{regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]+`), "[JWT]"},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), "[AWS_KEY]"},
	// Sentry token formats per docs.sentry.io/security-legal-pii/security/token-formats/
	{regexp.MustCompile(`\bsntry[uscahi]_[A-Za-z0-9+/=_\-]{20,}`), "[SENTRY_TOKEN]"},
	{regexp.MustCompile(`\b(?:sk|pk|rk|xai|ghp|gho|ghs|ghu|ghr|github_pat|glpat|xox[baprs])[-_][A-Za-z0-9_\-]{10,}\b`), "[TOKEN]"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session(?:id)?)\b(["']?\s*[:=]\s*["']?)[^\s"'&,;]+`), "$1$2[REDACTED]"},
	{regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`), "[EMAIL]"},
	{regexp.MustCompile(`\+?\d{1,3}[ -]?\(?\d{2,3}\)?[ -]?\d{3}[ -]?\d{3,4}\b`), "[PHONE]"},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "[IP]"},
	{regexp.MustCompile(`(?i)\b[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){7}\b`), "[IP]"},
}

var sensitiveKeys = []string{"password", "passwd", "secret", "token", "apikey", "api_key", "authorization",
	"cookie", "session", "email", "phone", "ip_address", "ssn", "idnumber", "id_number", "card", "cvv", "dsn"}

// longDigits matches card-number (PAN) and 13-digit SA ID number candidates.
var longDigits = regexp.MustCompile(`\b\d{13,19}\b`)

func luhn(num string) bool {
	total, alt := 0, false
	for i := len(num) - 1; i >= 0; i-- {
		d := int(num[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
		alt = !alt
	}
	return total%10 == 0
}

// RedactString scrubs secrets and PII from free text.
func RedactString(s string) string {
	// Long digit runs first, so the phone pattern can't partially match them.
	s = longDigits.ReplaceAllStringFunc(s, func(v string) string {
		if luhn(v) {
			return "[ID_OR_CARD]"
		}
		return v
	})
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

func sensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// RedactValue walks JSON-like values, replacing sensitive keys entirely
// and scrubbing every string.
func RedactValue(v any) any {
	switch x := v.(type) {
	case string:
		return RedactString(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if sensitiveKey(k) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = RedactValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = RedactValue(val)
		}
		return out
	}
	return v
}

// RedactBreadcrumbs scrubs breadcrumbs in place and returns them.
func RedactBreadcrumbs(bs []Breadcrumb) []Breadcrumb {
	for i := range bs {
		bs[i].Message = RedactString(bs[i].Message)
		if bs[i].Data != nil {
			bs[i].Data = RedactValue(bs[i].Data).(map[string]any)
		}
	}
	return bs
}

// RedactFrames scrubs frame source context lines.
func RedactFrames(fs []Frame) []Frame {
	for i := range fs {
		for j := range fs[i].Context {
			for k := range fs[i].Context[j] {
				if s, ok := fs[i].Context[j][k].(string); ok {
					fs[i].Context[j][k] = RedactString(s)
				}
			}
		}
	}
	return fs
}
