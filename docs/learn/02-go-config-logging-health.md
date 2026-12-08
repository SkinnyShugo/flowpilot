# 02 — Go config, logging and health

> **Course:** [index](00-index.md) · previous: [01](01-architecture.md) · next: [03 — HTTP API and middleware](03-http-api-middleware.md)

## Learning goals

- Read Go functions, multiple return values, errors and `defer`.
- Load configuration from environment variables and `*_FILE` secrets.
- Make a struct that **cannot** print its secrets through `fmt`, JSON or `slog`.
- Explain liveness vs readiness checks and graceful shutdown.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/config/config.go` | reads and validates env config |
| `backend/internal/config/redact.go` | redacted views of `Config` |
| `backend/internal/logging/logging.go` | `slog` logger with key-name redaction |
| `backend/cmd/api/main.go` | startup, signals, graceful shutdown |
| `backend/internal/httpapi/server.go` | `/healthz` and `/readyz` |

## Concepts first

**Functions and errors.** Go has no exceptions. Functions that can fail return
`(value, error)`; callers check `if err != nil { return … }`.

```go
func half(n int) (int, error) {
    if n%2 != 0 { return 0, fmt.Errorf("%d is odd", n) }
    return n / 2, nil
}
```

`fmt.Errorf("context: %w", err)` *wraps* an error so callers can still test it
with `errors.Is`.

**`defer`** schedules a call to run when the surrounding function returns —
ideal for `cancel()`, `Close()`, unlocking.

**Interfaces are implicit.** A type implements an interface just by having its
methods. `fmt` checks for `String() string` (`fmt.Stringer`) and
`Format(fmt.State, rune)`; `encoding/json` checks `MarshalJSON`; `log/slog`
checks `LogValue() slog.Value`. Implement all of them and *every* printing path
uses your safe version.

**Generics.** `func set[T string | []byte](v T) string` accepts either a
`string` or a `[]byte` — one helper for both kinds of secret.

**`context.Context`** carries cancellation and deadlines through call chains.
`signal.NotifyContext` gives you a context that is cancelled on Ctrl-C/SIGTERM.

**Liveness vs readiness.** `/healthz` answers "is the process alive?" (cheap,
no dependencies). `/readyz` answers "can it serve traffic?" (checks the
database and queue). Orchestrators restart on the first and route on the second.

## The code, walked through

### Reading a value or a secret file

<!-- excerpt path="backend/internal/config/config.go" from="func env(k, def string) string {" to="^}" -->
`backend/internal/config/config.go` lines 85–90

```go
func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}
```
<!-- /excerpt -->

`os.LookupEnv` returns `(value, present)`. Treating an *empty* value like
"unset" means `FOO=` in a `.env` file falls back to the default instead of
silently becoming an empty string.

<!-- excerpt path="backend/internal/config/config.go" from="func secret(k string) (string, error) {" to="^}" -->
`backend/internal/config/config.go` lines 93–102

```go
func secret(k string) (string, error) {
	if f := os.Getenv(k + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", k, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.Getenv(k), nil
}
```
<!-- /excerpt -->

- If `K_FILE` is set, the secret is read from that file — this is how Docker
  and Kubernetes mount secrets without putting them in the environment
  (environment variables leak into `ps`, crash dumps and child processes).
- `strings.TrimSpace` removes the trailing newline editors add.
- The error names the variable but **never** the content.

### Refusing to start with weak settings

<!-- excerpt path="backend/internal/config/config.go" from="func (c *Config) validate() error {" to="^}" -->
`backend/internal/config/config.go` lines 183–230

```go
func (c *Config) validate() error {
	var errs []error
	if c.KMS.KEKProvider == kms.Local && (c.MasterKeys == "" || c.ActiveKeyID == "") {
		errs = append(errs, errors.New("FLOWPILOT_MASTER_KEYS and FLOWPILOT_ACTIVE_KEY_ID are required with FLOWPILOT_KMS_PROVIDER=local"))
	}
	if c.KMS.SigningProvider == kms.Local && c.SigningKey == "" {
		errs = append(errs, errors.New("FLOWPILOT_SIGNING_KEY is required (Ed25519 seed for workflow signatures)"))
	}
	if len(c.StateSealKey) < 32 {
		errs = append(errs, errors.New("FLOWPILOT_STATE_SEAL_KEY (>= 32 chars) is required when the signing key is in a KMS"))
	}
	if c.JobSigning != "ed25519" && c.JobSigning != "hmac" {
		errs = append(errs, errors.New("FLOWPILOT_JOB_SIGNING must be ed25519 or hmac"))
	}
	if len(c.JobHMACKey) < 32 {
		errs = append(errs, errors.New("FLOWPILOT_JOB_HMAC_KEY must decode to >= 32 bytes"))
	}
	if c.Store == "postgres" && c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required when FLOWPILOT_STORE=postgres"))
	}
	if c.Production() {
		if c.DevAuth {
			errs = append(errs, errors.New("FLOWPILOT_DEV_AUTH must not be enabled in production"))
		}
		if len(c.JWTSecret) < 32 {
			errs = append(errs, errors.New("FLOWPILOT_JWT_SECRET must be >= 32 bytes in production"))
		}
		if c.RedisURL == "" {
			errs = append(errs, errors.New("REDIS_URL is required in production"))
		}
		if c.WorkersJSON == "" {
			errs = append(errs, errors.New("FLOWPILOT_WORKERS (scoped worker identities) is required in production"))
		}
		if !c.MFAProdApprovals {
			errs = append(errs, errors.New("FLOWPILOT_MFA_PROD_APPROVALS=false is not allowed in production"))
		}
		if c.JobSigning != "ed25519" {
			errs = append(errs, errors.New("FLOWPILOT_JOB_SIGNING=hmac is not allowed in production (workers would be able to forge jobs)"))
		}
		if err := kms.FailClosed(true, c.KMS.KEKProvider, c.KMS.SigningProvider); err != nil {
			errs = append(errs, err)
		}
		if c.SandboxMode != "docker" {
			errs = append(errs, errors.New("SANDBOX_MODE must be docker in production"))
		}
	}
	return errors.Join(errs...)
}
```
<!-- /excerpt -->

- Errors are collected into a slice and joined, so an operator sees *every*
  problem at once rather than fixing them one restart at a time.
- `c.Production()` turns on stricter rules: dev auth forbidden, a long JWT
  secret, Redis, a Docker sandbox and scoped worker identities required.
  Failing **closed** at startup is far cheaper than discovering a weak default
  in production.

### A struct that cannot leak

<!-- excerpt path="backend/internal/config/redact.go" from="func set[T string | []byte](v T) string {" to="^}" -->
`backend/internal/config/redact.go` lines 13–18

```go
func set[T string | []byte](v T) string {
	if len(v) == 0 {
		return "unset"
	}
	return "set(redacted)"
}
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/config/redact.go" from="func (c Config) String() string {" to="^func \(c Config\) MarshalJSON" -->
`backend/internal/config/redact.go` lines 56–68

```go
func (c Config) String() string {
	b, _ := json.Marshal(c.SafeView())
	return "Config" + string(b)
}

// GoString implements fmt.GoStringer (%#v).
func (c Config) GoString() string { return c.String() }

// Format makes every verb (%v %+v %s %q %x ...) use the redacted view.
func (c Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// MarshalJSON implements json.Marshaler.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.SafeView()) }
```
<!-- /excerpt -->

<!-- excerpt path="backend/internal/config/redact.go" from="func (c Config) LogValue() slog.Value {" to="^}" -->
`backend/internal/config/redact.go` lines 71–78

```go
func (c Config) LogValue() slog.Value {
	v := c.SafeView()
	attrs := make([]slog.Attr, 0, len(v))
	for k, x := range v {
		attrs = append(attrs, slog.Any(k, x))
	}
	return slog.GroupValue(attrs...)
}
```
<!-- /excerpt -->

- `SafeView` (above these) builds a map where every secret is `"set(redacted)"`
  or `"unset"` and URLs lose their password and query string.
- `String`, `GoString`, `Format`, `MarshalJSON` and `LogValue` all render that
  view. `Format` matters because verbs that do not consult `String` (e.g. `%d`)
  would otherwise print each field — `%!d(string=<the secret>)`.
- Note the value receiver `(c Config)`: it works for both `Config` and
  `*Config`.

### The logger

<!-- excerpt path="backend/internal/logging/logging.go" from="var sensitive = " to="^}" -->
`backend/internal/logging/logging.go` lines 10–30

```go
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
```
<!-- /excerpt -->

- `ReplaceAttr` runs for every attribute of every log line. If the key
  *contains* `token`, `secret`, `password`, … the value is replaced. This is a
  safety net for mistakes like `log.Info("x", "githubToken", tok)`.
- It is a net, not the control: the real control is never passing secrets to a
  logger (and typed redaction like `Config.LogValue`).

### Startup and graceful shutdown

<!-- excerpt path="backend/cmd/api/main.go" from="func run() error {" lines="9" -->
`backend/cmd/api/main.go` lines 46–54

```go
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := logging.New(os.Stdout, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
```
<!-- /excerpt -->

<!-- excerpt path="backend/cmd/api/main.go" from="	errCh := make(chan error, 1)" to="^}" -->
`backend/cmd/api/main.go` lines 274–290

```go
	errCh := make(chan error, 1)
	go func() {
		log.Info("FlowPilot API listening", "addr", cfg.HTTPAddr, "env", cfg.Env)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return httpSrv.Shutdown(sctx)
}
```
<!-- /excerpt -->

- `ListenAndServe` blocks, so it runs in a **goroutine** (`go func() {…}()`).
  A failure is sent on `errCh`, a buffered channel so the goroutine never
  blocks.
- `select` waits for whichever happens first: a server error or the signal
  context being cancelled.
- `Shutdown` stops accepting connections and waits up to 20 s for in-flight
  requests — no request is cut off mid-write during a deploy.

### Health checks

<!-- excerpt path="backend/internal/httpapi/server.go" from="func (s *Server) ready(" to="^}" -->
`backend/internal/httpapi/server.go` lines 201–213

```go
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{"store": "ok", "queue": "ok"}
	code := 200
	if err := s.Store.Ping(ctx); err != nil {
		checks["store"], code = "unavailable", 503
	}
	if err := s.Queue.Ping(ctx); err != nil {
		checks["queue"], code = "unavailable", 503
	}
	writeJSON(w, code, checks)
}
```
<!-- /excerpt -->

The readiness probe gives each dependency 2 s and reports `"unavailable"`
rather than an error string — error texts can include hostnames or DSNs.

## Why it is designed this way

- Twelve-factor style env config works the same in Compose, Kubernetes and a
  laptop; `*_FILE` adds proper secret mounting without a config-file parser.
- Redaction lives *on the type*, so new log calls are safe by default.

## Security notes

- Secrets never come from the repo; `.env.example` has placeholders only.
- `TestSecConfigNeverLeaksSecrets` prints a `Config` through every `fmt` verb,
  JSON and `slog` and asserts no secret appears.

## Try it

```bash
cd backend
go test -run TestSecConfigNeverLeaksSecrets -v ./internal/config/
```

Break it: in `redact.go`, delete the `MarshalJSON` method and re-run the test.
It fails with `leaked …`, because `encoding/json` falls back to marshalling the
exported fields — secrets included. Restore it.

## Recap

- `(value, error)`, `defer`, implicit interfaces, generics, `context`.
- `env` / `secret` / `validate`: defaults, `*_FILE`, fail closed in production.
- One `SafeView`, five interfaces — no printing path shows a secret.
- `/healthz` is liveness, `/readyz` is readiness; shutdown is graceful.
