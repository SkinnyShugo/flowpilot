# 08 — Sentry client and webhook HMAC

> **Course:** [index](00-index.md) · previous: [07](07-queue-workers.md) · next: [09 — Autofix pipeline](09-autofix-gitops.md)

## Learning goals

- Build an outbound HTTP client that resists SSRF, DNS rebinding and token-leaking redirects.
- Verify a webhook signature over the **raw** body in constant time.
- Order webhook checks so nothing runs before authentication.
- Make retries safe with idempotency keys.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/sentry/netguard.go` | base-URL validation, guarded dialer, no redirects |
| `backend/internal/sentry/webhook.go` | signature + timestamp checks |
| `backend/internal/httpapi/server.go` | `sentryWebhook`, `webhookGate` |

## Concepts first

**SSRF (server-side request forgery).** If users can choose a URL your server
fetches, they can point it at `http://169.254.169.254/` (cloud metadata),
`localhost:6379` (Redis) or internal admin panels. Validating the *string* is
not enough: `evil.example` can resolve to `127.0.0.1`, or change its DNS answer
between check and use (**DNS rebinding**). The robust check runs **after DNS,
right before connect**: Go's `net.Dialer.Control` hook sees the actual IP.

**Redirects leak tokens.** A 302 from the API host to another host can make
a naive client resend the `Authorization` header there. Refuse redirects.

**Webhook HMAC.** Sentry signs the raw request body with your integration's
client secret: `hex(HMAC-SHA256(secret, body))` in `Sentry-Hook-Signature`.
Verify the *bytes you received*; re-serialising JSON changes bytes.

**Idempotency.** Senders retry. A `Request-ID` remembered for 24 h turns a
retry into "duplicate" instead of a second run.

## The code, walked through

### Validating the base URL

<!-- excerpt path="backend/internal/sentry/netguard.go" from="func ValidateBaseURL(" to="^}" -->
`backend/internal/sentry/netguard.go` lines 21–51

```go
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
```
<!-- /excerpt -->

No credentials, query or fragment in the URL; https only; no internal names;
no literal private IPs. This catches mistakes early, but the dialer below is
the real control.

<!-- excerpt path="backend/internal/sentry/netguard.go" from="func blockedIP(" to="^}" -->
`backend/internal/sentry/netguard.go` lines 56–65

```go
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
```
<!-- /excerpt -->

`IsPrivate`, loopback, link-local (that includes 169.254.169.254), multicast,
unspecified, plus `0.0.0.0/8` and CGNAT `100.64.0.0/10` checked by hand
(`v4[1]&0xc0 == 64` tests the top two bits of the second octet).

<!-- excerpt path="backend/internal/sentry/netguard.go" from="func guardedControl(" to="^func newHTTPClient" -->
`backend/internal/sentry/netguard.go` lines 69–86

```go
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
```
<!-- /excerpt -->

`Control` gets `address` as `ip:port` **after** resolution, so a hostname
resolving to an internal IP is refused at connect time, every time.

<!-- excerpt path="backend/internal/sentry/netguard.go" from="func newHTTPClient(" to="^}" -->
`backend/internal/sentry/netguard.go` lines 86–99

```go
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
```
<!-- /excerpt -->

Timeouts everywhere, `Proxy: nil` (an environment proxy would bypass the
dialer guard), `CheckRedirect: noRedirect`.

The client enforces "no redirects" a second time, per request, so even a
caller-supplied `http.Client` cannot follow a redirect with the token:

<!-- excerpt path="backend/internal/sentry/client.go" from="func (c *Client) doURL(" lines="12" -->
`backend/internal/sentry/client.go` lines 191–202

```go
func (c *Client) doURL(ctx context.Context, u string, out any) (http.Header, error) {
	var lastErr error
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		hc := *c.HTTP
		hc.CheckRedirect = noRedirect // a 30x must never steer the bearer token elsewhere
		resp, err := hc.Do(req)
```
<!-- /excerpt -->

`hc := *c.HTTP` copies the client struct, so overriding `CheckRedirect` does
not mutate the shared client. Response bodies are capped at 20 MiB with
`io.LimitReader`.

### Verifying a delivery

<!-- excerpt path="backend/internal/sentry/webhook.go" from="func VerifySignature(" to="^}" -->
`backend/internal/sentry/webhook.go` lines 19–30

```go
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
```
<!-- /excerpt -->

An empty secret is an error — a misconfiguration must never mean "accept
everything". `hmac.Equal` is constant time.

### The handler, in order

<!-- excerpt path="backend/internal/httpapi/server.go" from="func (s *Server) sentryWebhook(" to="^}" -->
`backend/internal/httpapi/server.go` lines 934–1008

```go
func (s *Server) sentryWebhook(w http.ResponseWriter, r *http.Request) {
	unauthorized := func() { errJSON(w, http.StatusUnauthorized, "unauthorized") }
	if s.WebhookSecret == "" {
		unauthorized() // misconfiguration must not turn into "accept everything"
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		errJSON(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	if sentry.VerifySignature(body, r.Header.Get("Sentry-Hook-Signature"), s.WebhookSecret) != nil ||
		sentry.VerifyTimestamp(r.Header.Get("Sentry-Hook-Timestamp"), 10*time.Minute, time.Now()) != nil {
		unauthorized()
		return
	}
	wfID := r.PathValue("workflowId")
	if !webhookWorkflowRe.MatchString(wfID) {
		errJSON(w, http.StatusNotFound, "workflow not found")
		return
	}
	issue, trigger, err := sentry.ParseIssueWebhook(r.Header.Get("Sentry-Hook-Resource"), body)
	if err != nil {
		errJSON(w, http.StatusBadRequest, "malformed payload")
		return
	}
	if !trigger {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}
	if !trust.ValidIssueID(issue.ID) {
		errJSON(w, http.StatusBadRequest, "malformed payload")
		return
	}
	wf, err := s.Store.GetWorkflow(r.Context(), wfID)
	if err != nil || !wf.Enabled {
		errJSON(w, http.StatusNotFound, "workflow not found")
		return
	}
	// Gated enqueue (after HMAC): only a published, signature-valid graph
	// with a valid run identity that passes fresh validation can be started
	// by the webhook; otherwise nothing is enqueued and the nonce is not
	// consumed, so Sentry's retry works once a human publishes.
	if err := s.webhookGate(r.Context(), wf); err != nil {
		s.Log.Warn("webhook refused by gate", "workflow", wf.ID, "err", err)
		errJSON(w, http.StatusServiceUnavailable, "could not start run")
		return
	}
	nonce := ""
	if rid := r.Header.Get("Request-ID"); rid != "" && s.WebhookNonces != nil {
		if !requestIDRe.MatchString(rid) {
			errJSON(w, http.StatusBadRequest, "malformed request id")
			return
		}
		nonce = "sentry-hook:" + rid
		fresh, err := s.WebhookNonces.Remember(r.Context(), nonce, 24*time.Hour)
		if err != nil {
			errJSON(w, http.StatusServiceUnavailable, "try again")
			return
		}
		if !fresh {
			writeJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
			return
		}
	}
	run, err := s.startRunFor(engine.WithActor(context.WithoutCancel(r.Context()), "system:sentry-webhook"), wf, map[string]any{"issueId": issue.ID})
	if err != nil {
		if nonce != "" {
			_ = s.WebhookNonces.Forget(context.WithoutCancel(r.Context()), nonce) // let Sentry's retry through
		}
		errJSON(w, http.StatusServiceUnavailable, "could not start run")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted", "runId": run.ID})
}
```
<!-- /excerpt -->

1. No secret configured → 401.
2. Read the raw body (capped at 1 MiB by `maxBody`).
3. **Signature and timestamp** — before *anything* else; failures all return
   the same `unauthorized` body (no oracle).
4. Validate ids with regexes (`webhookWorkflowRe`, `trust.ValidIssueID`) —
   they end up in URLs and paths later.
5. **Gate** (below). Failing the gate returns 503 *without* consuming the
   nonce, so Sentry's retry works once someone publishes the workflow.
6. **Idempotency** with `Request-ID`; on start failure the nonce is forgotten
   again so the retry is not lost.
7. The run starts as actor `system:sentry-webhook` — a system actor, which can
   never decide approvals.

<!-- excerpt path="backend/internal/httpapi/server.go" from="func (s *Server) webhookGate(" to="^}" -->
`backend/internal/httpapi/server.go` lines 686–702

```go
func (s *Server) webhookGate(ctx context.Context, wf *model.Workflow) error {
	if wf.PublishedAt == nil || wf.Publication == nil {
		return errors.New("workflow is not published")
	}
	if s.Signer != nil {
		if err := s.Signer.VerifyWorkflow(wf); err != nil {
			return err
		}
	}
	if err := engine.ValidateForRun(wf.Definition); err != nil {
		return err
	}
	if !slices.Contains(wf.Publication.Perms, string(auth.PermWorkflowsRun)) {
		return errors.New("publication does not delegate workflows:run")
	}
	return nil
}
```
<!-- /excerpt -->

Only a published workflow with a valid signature and publication, which
passes fresh validation and delegates `workflows:run`, can be started by an
unauthenticated (HMAC-only) caller.

## Why it is designed this way

The webhook is the one entry point without a user. Everything it can trigger
must already have been approved by a human — publishing is that approval.

## Security notes

Tests: `TestSecWebhookHardening`, `TestSecBaseURLValidation`,
`TestSecDialerRefusesInternalAddresses`,
`TestSecRedirectsAreNotFollowedAndTokenNotForwarded`. The Sentry client is
read-only by construction (no write methods). Sentry's timestamp header is not
covered by its HMAC (SECURITY.md FP-P8) — hence the Request-ID dedup.

## Try it

Compute a signature the way Sentry does:

```bash
SECRET=example-secret BODY='{"action":"created"}'
printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}'
```

```bash
cd backend && go test -run 'TestSecWebhook|TestSecDialer|TestSecRedirects' -v ./internal/...
```

Break it: in `client.go` `doURL`, delete the `hc.CheckRedirect = noRedirect`
line and run `go test -run TestSecRedirects ./internal/sentry/` — the test
(which supplies a plain `http.Client`) fails. Removing it only from
`newHTTPClient` would *not* fail the test: that is the second layer. Revert.

## Recap

- Validate URLs, but enforce SSRF policy in `Dialer.Control` after DNS.
- No redirects, no ambient proxies, timeouts everywhere.
- HMAC over raw bytes, constant time, empty secret = reject.
- Authenticate → validate → gate → dedupe → start as a system actor.
