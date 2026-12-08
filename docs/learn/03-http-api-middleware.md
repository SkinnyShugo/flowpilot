# 03 — HTTP API and middleware

> **Course:** [index](00-index.md) · previous: [02](02-go-config-logging-health.md) · next: [04 — Authentication](04-authn.md)

## Learning goals

- Write `net/http` handlers and register method + path routes (Go 1.22+ patterns).
- Build a middleware chain and know the order in which it runs.
- Explain each security header, strict CORS, body limits and rate limiting.
- Decode JSON strictly and return safe error bodies.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/httpapi/server.go` | routes, chain, JSON helpers |
| `backend/internal/httpapi/middleware.go` | logging/recovery, headers, CORS, rate limit, body cap |
| `backend/internal/auth/auth.go` | bearer middleware, `Require`, `Authenticated` |

## Concepts first

**Handler.** Anything with `ServeHTTP(w http.ResponseWriter, r *http.Request)`.
`http.HandlerFunc(f)` adapts a plain function into a handler.

**ServeMux patterns.** Since Go 1.22, `mux.HandleFunc("GET /api/v1/workflows/{id}", h)`
matches method and path; `r.PathValue("id")` reads the wildcard.

**Middleware** is a function `func(next http.Handler) http.Handler` that does
something before and/or after calling `next`. Wrapping is like an onion: the
*last* wrapper applied is the *first* to run.

**Closures.** The inner `func(w, r)` captures variables (`next`, `log`,
`allowed`) from the outer function — that is how middleware gets its settings.

**`panic` / `recover`.** A panic unwinds the stack; a deferred function that
calls `recover()` can stop it and turn it into a 500 instead of killing the
connection.

**`sync.Mutex`.** HTTP handlers run concurrently. Shared maps (the rate
limiter's buckets) must be locked.

## The code, walked through

### The chain

<!-- excerpt path="backend/internal/httpapi/server.go" from="	mux.Handle(\"/api/\", maxBody(256<<10" to="^}" -->
`backend/internal/httpapi/server.go` lines 140–149

```go
	mux.Handle("/api/", maxBody(256<<10, auth.Middleware(s.Verifier, s.ResolvePrincipal, s.DevPrincipal)(api)))

	var h http.Handler = mux
	h = cors(s.CORSOrigins, h)
	if s.RateLimit != nil {
		h = rateLimit(s.RateLimit, h)
	}
	h = securityHeaders(s.Production, h)
	return requestLog(s.Log, h)
}
```
<!-- /excerpt -->

Read bottom-up for request order: **requestLog → securityHeaders → rateLimit →
cors → mux → (for `/api/`) maxBody → auth.Middleware → route → Require(perm) →
handler.** Logging is outermost so even rejected and panicking requests get a
log line with a request id.

### Every API route names its permission

<!-- excerpt path="backend/internal/httpapi/server.go" from="	api := http.NewServeMux()" lines="12" -->
`backend/internal/httpapi/server.go` lines 102–113

```go
	api := http.NewServeMux()
	R := auth.Require
	api.HandleFunc("GET /api/v1/me", auth.Authenticated(s.me))
	api.HandleFunc("GET /api/v1/auth/me", auth.Authenticated(s.me))
	api.Handle("POST /api/v1/auth/reauth", maxBody(8<<10, auth.Authenticated(s.reauth)))
	api.Handle("POST /api/v1/auth/mfa/enroll", maxBody(1<<10, auth.Authenticated(s.mfaEnroll)))
	api.Handle("POST /api/v1/auth/mfa/activate", maxBody(1<<10, auth.Authenticated(s.mfaActivate)))
	api.Handle("POST /api/v1/auth/mfa/disable", maxBody(1<<10, auth.Authenticated(s.mfaDisable)))
	api.HandleFunc("GET /api/v1/stats", R(auth.PermWorkflowsRead, s.stats))
	api.HandleFunc("GET /api/v1/templates", R(auth.PermWorkflowsRead, s.listTemplates))
	api.HandleFunc("GET /api/v1/node-handlers", R(auth.PermWorkflowsRead, s.nodeHandlers))
	api.HandleFunc("GET /api/v1/workflows", R(auth.PermWorkflowsRead, s.listWorkflows))
```
<!-- /excerpt -->

`R := auth.Require` is a local alias that keeps the table readable. The
pattern is *deny by default*: `TestSecEveryRouteRequiresPermission` walks the
route table and fails if a route lacks `Require` or `Authenticated`.

### Request id, recovery and the access log

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func requestLog(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 33–50

```go
func requestLog(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-ID", id)
		sw := &statusWriter{ResponseWriter: w, status: 200}
		start := time.Now()
		defer func() {
			if rec := recover(); rec != nil {
				log.Error("panic", "request_id", id, "panic", rec, "stack", string(debug.Stack()))
				http.Error(sw, `{"error":"internal error"}`, http.StatusInternalServerError)
			}
			log.Info("http", "request_id", id, "method", r.Method, "path", r.URL.Path, "status", sw.status, "duration_ms", time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), reqIDKey, id)))
	})
}
```
<!-- /excerpt -->

- 8 random bytes → 16 hex chars; returned as `X-Request-ID` so a user can quote
  it in a bug report without you exposing internals.
- `statusWriter` wraps the writer to remember the status code for the log.
- The deferred closure runs after the handler: it recovers panics (logging the
  stack *server-side*, returning only `"internal error"`) and then writes one
  structured line. Note: the path is logged, the query string is not (queries
  can contain tokens).

### Security headers

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func securityHeaders(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 53–69

```go
func securityHeaders(production bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cache-Control", "no-store")
		if production {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}
```
<!-- /excerpt -->

| Header | Stops |
|---|---|
| `nosniff` | browsers guessing a JSON response is HTML/JS |
| `X-Frame-Options: DENY`, `frame-ancestors 'none'` | clickjacking |
| `default-src 'none'` | an API response ever executing as a page |
| `no-referrer` | URLs leaking to third parties |
| `Cache-Control: no-store` | responses with personal data cached on shared machines |
| HSTS (production) | downgrade to plain HTTP |

### CORS: an allow-list, never `*`

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func cors(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 72–93

```go
func cors(allowed []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && slices.Contains(allowed, origin) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Vary", "Origin")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			h.Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			if origin != "" && !slices.Contains(allowed, origin) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
```
<!-- /excerpt -->

Only an exact origin from `CORS_ALLOWED_ORIGINS` is echoed back, with
`Vary: Origin` so caches don't serve one origin's answer to another. A
preflight (`OPTIONS`) from an unknown origin gets 403.

### Rate limiting and body caps

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func (l *RateLimiter) Allow(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 115–133

```go
func (l *RateLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.hits) > 50000 { // bound memory
		for k, b := range l.hits {
			if now.After(b.reset) {
				delete(l.hits, k)
			}
		}
	}
	b, ok := l.hits[key]
	if !ok || now.After(b.reset) {
		b = &bucket{reset: now.Add(l.window)}
		l.hits[key] = b
	}
	b.n++
	return b.n <= l.limit
}
```
<!-- /excerpt -->

A fixed window per key: the first hit creates a bucket that resets after
`window`; `n <= limit` decides. The map is pruned when it grows past 50 000
keys so an attacker rotating IPs cannot exhaust memory.

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func clientIP(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 135–142

```go
func clientIP(r *http.Request) string {
	// RemoteAddr only: X-Forwarded-For is spoofable unless set by a trusted proxy.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
```
<!-- /excerpt -->

`X-Forwarded-For` is ignored on purpose — any client can set it.

<!-- excerpt path="backend/internal/httpapi/middleware.go" from="func maxBody(" to="^}" -->
`backend/internal/httpapi/middleware.go` lines 160–165

```go
func maxBody(n int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, n)
		next.ServeHTTP(w, r)
	})
}
```
<!-- /excerpt -->

`http.MaxBytesReader` makes reads fail after `n` bytes, so a 2 GB body cannot
fill memory. Login gets 8 KiB, the API 256 KiB, webhooks 1 MiB.

### Bearer auth and permission checks

<!-- excerpt path="backend/internal/auth/auth.go" from="func Middleware(" to="^}" -->
`backend/internal/auth/auth.go` lines 181–207

```go
func Middleware(v *Verifier, resolve Resolver, devPrincipal *Principal) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if strings.HasPrefix(h, "Bearer ") {
				c, err := v.Verify(strings.TrimPrefix(h, "Bearer "))
				if err != nil {
					writeErr(w, http.StatusUnauthorized, "invalid or expired token")
					return
				}
				p, err := resolve(r.Context(), c)
				if err != nil {
					writeErr(w, http.StatusUnauthorized, "invalid or expired token")
					return
				}
				next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
				return
			}
			if devPrincipal != nil {
				next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), devPrincipal)))
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="flowpilot"`)
			writeErr(w, http.StatusUnauthorized, "authentication required")
		})
	}
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/auth/auth.go" from="func Require(" to="^}" -->
`backend/internal/auth/auth.go` lines 210–219

```go
func Require(perm Permission, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok || !p.Can(perm) {
			writeErr(w, http.StatusForbidden, "forbidden: requires "+string(perm))
			return
		}
		h(w, r)
	}
}
```
<!-- /excerpt -->

- Only `Authorization: Bearer` is accepted on `/api/` — cookies are ignored,
  which is why API calls cannot be CSRF'd (lesson 04).
- Both "bad token" and "unknown session" give the **same** 401 message, so an
  attacker learns nothing from the difference.
- `resolve` loads the user, roles and session state **from the database** on
  every request (lesson 05); the token's claims never grant permissions.

### Strict JSON

<!-- excerpt path="backend/internal/httpapi/server.go" from="func decode(r *http.Request, v any) error {" to="^}" -->
`backend/internal/httpapi/server.go` lines 163–170

```go
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}
```
<!-- /excerpt -->

`DisallowUnknownFields` rejects `{"role":"admin"}` sneaking into a struct that
has no such field — mass-assignment bugs become 400s.

## Why it is designed this way

Standard library only: fewer dependencies to audit, and the 1.22 mux is enough.
Middleware is plain functions, so the order is visible in one place.

## Security notes

- `TestSecurityHeadersCORSAndBodyLimit`, `TestRateLimit`,
  `TestSecEveryRouteRequiresPermission`, `TestSecRoleEndpointMatrix`.
- Known limitation: behind a reverse proxy every client shares the proxy's IP,
  so the limiter becomes global. Use a trusted-proxy aware limiter or the
  gateway's limiter in production (SECURITY.md FP-P5).

## Try it

```bash
cd backend && go run ./cmd/api &          # needs a .env; see BUILDING.md §2
curl -si localhost:8080/healthz | head -12        # look at the headers
curl -si localhost:8080/api/v1/workflows          # 401 + WWW-Authenticate
curl -si -X OPTIONS -H 'Origin: https://evil.example' localhost:8080/api/v1/me   # 403
```

Break it: remove `R(auth.PermWorkflowsRead, …)` from one route and run
`go test -run TestSecEveryRouteRequiresPermission ./internal/httpapi/` — it fails.

## Recap

- Handlers, `ServeMux` patterns, middleware as closures.
- Outermost: logging + recovery; innermost: `Require(perm)`.
- Headers, allow-list CORS, body caps, a bounded rate limiter.
- Strict JSON decoding, uniform error bodies.
