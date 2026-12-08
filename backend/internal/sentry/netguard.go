// Ported from the Sentry Autofix module (providers/sentry/netguard.go, hardened 2026-12-08).
package sentry

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// ValidateBaseURL vets the Sentry API host. A configurable base URL is an SSRF
// primitive (the client would send the bearer token to wherever it points), so
// by default only https URLs without credentials/query/fragment and without
// literal private, loopback or link-local hosts are accepted. Self-hosted
// Sentry on a private network (or tests) opts in with allowInternal.
func ValidateBaseURL(raw string, allowInternal bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("sentry: invalid base URL: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("sentry: base URL has no host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("sentry: base URL must not contain credentials, query or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowInternal {
			return nil, errors.New("sentry: base URL must use https")
		}
	default:
		return nil, fmt.Errorf("sentry: unsupported base URL scheme %q", u.Scheme)
	}
	if !allowInternal {
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") || strings.HasSuffix(h, ".local") {
			return nil, errors.New("sentry: base URL host is not allowed (internal name)")
		}
		if ip := net.ParseIP(h); ip != nil && blockedIP(ip) {
			return nil, errors.New("sentry: base URL host is a private/loopback/link-local address")
		}
	}
	return u, nil
}

// blockedIP reports addresses an outbound API client must never connect to
// unless explicitly allowed: loopback, RFC1918/ULA, link-local (incl. cloud
// metadata 169.254.169.254), CGNAT, unspecified and multicast.
func blockedIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
		if v4[0] == 0 || (v4[0] == 100 && v4[1]&0xc0 == 64) { // 0.0.0.0/8, 100.64.0.0/10
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// guardedControl runs after DNS resolution, immediately before connect, so it
// also defeats DNS rebinding and names that resolve to internal addresses.
func guardedControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || blockedIP(ip) {
		return fmt.Errorf("sentry: connection to %s refused (internal address)", host)
	}
	return nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newHTTPClient builds the default client: 30s timeout, no redirects (a 30x from
// the API host must not steer the token elsewhere), and, unless allowInternal,
// a dialer that refuses internal destinations. Proxies are not used by default;
// pass Config.HTTP to supply your own transport.
func newHTTPClient(allowInternal bool) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !allowInternal {
		d.Control = guardedControl
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			Proxy: nil, DialContext: d.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 10, IdleConnTimeout: 60 * time.Second,
		},
	}
}

// NewSafeClient validates the base URL (https, no internal hosts unless
// allowInternal) and uses an HTTP client that refuses redirects and, unless
// allowInternal, connections to internal addresses after DNS resolution.
// FlowPilot's client is read-only by construction: it has no write methods
// (resolve/assign/comment). Adding one requires an explicit opt-in flag and a
// token with event:write; see SECURITY.md.
func NewSafeClient(baseURL, token string, allowInternal bool) (*Client, error) {
	u, err := ValidateBaseURL(baseURL, allowInternal)
	if err != nil {
		return nil, err
	}
	c := NewClient(strings.TrimRight(u.String(), "/"), token)
	c.HTTP = newHTTPClient(allowInternal)
	return c, nil
}

var (
	slugRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	numericRe = regexp.MustCompile(`^[0-9]{1,20}$`)
)

func validSlug(s string) bool { return slugRe.MatchString(s) && !strings.Contains(s, "..") }

// ErrBadIdentifier is returned for org/project/issue ids that are not safe
// path segments (url.PathEscape does not escape "..").
var ErrBadIdentifier = errors.New("sentry: invalid identifier")
