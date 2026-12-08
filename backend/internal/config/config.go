// Package config loads FlowPilot configuration from environment variables.
// Secrets are only ever read from the environment (or files referenced by
// *_FILE variables), never from workflow definitions or run inputs.
package config

import (
	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"

	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the API process configuration.
type Config struct {
	Env        string // development | production
	HTTPAddr   string
	LogLevel   string
	LogFormat  string
	CORSOrigin []string

	Store       string // postgres | memory
	DatabaseURL string
	RedisURL    string

	MasterKeys   string
	ActiveKeyID  string
	SigningKey   string
	SigningKeyID string
	JobHMACKey   []byte
	// JobSigning: ed25519 (default; workers hold only the public key) or
	// hmac (legacy shared key; refused in production).
	JobSigning string
	// StateSealKey seals run/approval state. Defaults to the local signing
	// seed; required when the signing key lives in a KMS.
	StateSealKey string
	// KMS selects the KEK and signing-key providers (local | vault | awskms).
	KMS kms.Settings

	// MFARequiredRoles must enroll MFA before getting any permission
	// (FLOWPILOT_MFA_REQUIRED_ROLES, default "admin"; "none" disables).
	MFARequiredRoles []string
	// MFAProdApprovals: production approvals require MFA (default true).
	MFAProdApprovals bool
	// PasswordLogin: local email+password login (default true; false = SSO only).
	PasswordLogin bool
	// OIDCProvidersJSON configures single sign-on (see internal/oidc).
	OIDCProvidersJSON string
	// PublicURL is the browser-facing origin (SSO redirect URIs).
	PublicURL string
	// MFAIssuer is the label shown in authenticator apps.
	MFAIssuer string

	JWTSecret   []byte
	JWTIssuer   string
	JWTAudience string
	Tenant      string
	// WorkersJSON: scoped worker identities {"id":{"tenant":..,"jobTypes":[..]}}.
	WorkersJSON string
	DevAuth     bool
	AITimeout   time.Duration
	WorkDir     string

	SentryBaseURL       string
	SentryToken         string
	SentryWebhookSecret string
	SentryPollInterval  time.Duration
	SentryPollWorkflow  string

	GitHubAPIBase        string
	GitHubToken          string
	GitHubAppID          string
	GitHubInstallationID string
	GitHubAppKey         []byte

	SlackWebhookURL string
	SandboxMode     string
	SandboxImage    string
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && v != "" {
		return v
	}
	return def
}

// secret reads K or the file named by K_FILE (Docker/K8s secrets).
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

// Load reads and validates configuration.
func Load() (*Config, error) {
	c := &Config{
		Env: env("FLOWPILOT_ENV", "development"), HTTPAddr: env("HTTP_ADDR", ":8080"),
		LogLevel: env("LOG_LEVEL", "info"), LogFormat: env("LOG_FORMAT", "json"),
		Store: env("FLOWPILOT_STORE", "postgres"), DatabaseURL: os.Getenv("DATABASE_URL"), RedisURL: os.Getenv("REDIS_URL"),
		ActiveKeyID: os.Getenv("FLOWPILOT_ACTIVE_KEY_ID"), SigningKeyID: env("FLOWPILOT_SIGNING_KEY_ID", "wk1"),
		JWTIssuer: env("FLOWPILOT_JWT_ISSUER", "flowpilot"), JWTAudience: env("FLOWPILOT_JWT_AUDIENCE", "flowpilot-api"), Tenant: env("FLOWPILOT_TENANT", "default"),
		WorkDir:       env("FLOWPILOT_WORKDIR", os.TempDir()+"/flowpilot"),
		SentryBaseURL: env("SENTRY_BASE_URL", "https://sentry.io"), SentryPollWorkflow: os.Getenv("SENTRY_POLL_WORKFLOW_ID"),
		GitHubAPIBase: env("GITHUB_API_BASE", "https://api.github.com"), GitHubAppID: os.Getenv("GITHUB_APP_ID"),
		GitHubInstallationID: os.Getenv("GITHUB_APP_INSTALLATION_ID"),
		SandboxMode:          env("SANDBOX_MODE", "docker"), SandboxImage: os.Getenv("SANDBOX_IMAGE"),
	}
	for _, o := range strings.Split(env("CORS_ALLOWED_ORIGINS", "http://localhost:5173"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.CORSOrigin = append(c.CORSOrigin, o)
		}
	}
	var err error
	read := func(dst *string, k string) {
		if err == nil {
			*dst, err = secret(k)
		}
	}
	var hmacB64, jwtSecret, appKeyFile string
	read(&c.MasterKeys, "FLOWPILOT_MASTER_KEYS")
	read(&c.SigningKey, "FLOWPILOT_SIGNING_KEY")
	read(&hmacB64, "FLOWPILOT_JOB_HMAC_KEY")
	read(&jwtSecret, "FLOWPILOT_JWT_SECRET")
	read(&c.StateSealKey, "FLOWPILOT_STATE_SEAL_KEY")
	read(&c.SentryToken, "SENTRY_AUTH_TOKEN")
	read(&c.SentryWebhookSecret, "SENTRY_WEBHOOK_SECRET")
	read(&c.GitHubToken, "GITHUB_TOKEN")
	read(&c.SlackWebhookURL, "SLACK_WEBHOOK_URL")
	if err != nil {
		return nil, err
	}
	if hmacB64 != "" {
		if c.JobHMACKey, err = base64.StdEncoding.DecodeString(hmacB64); err != nil {
			return nil, errors.New("FLOWPILOT_JOB_HMAC_KEY must be base64")
		}
	}
	c.JWTSecret = []byte(jwtSecret)
	if appKeyFile = os.Getenv("GITHUB_APP_PRIVATE_KEY_FILE"); appKeyFile != "" {
		if c.GitHubAppKey, err = os.ReadFile(appKeyFile); err != nil {
			return nil, fmt.Errorf("GITHUB_APP_PRIVATE_KEY_FILE: %w", err)
		}
	}
	c.JobSigning = env("FLOWPILOT_JOB_SIGNING", "ed25519")
	c.KMS = kms.FromEnv(c.Production())
	c.KMS.LocalSigningKey, c.KMS.LocalSigningKID = c.SigningKey, c.SigningKeyID
	if c.StateSealKey == "" && c.KMS.SigningProvider == kms.Local {
		c.StateSealKey = c.SigningKey
	}
	c.MFARequiredRoles = []string{}
	if v := env("FLOWPILOT_MFA_REQUIRED_ROLES", "admin"); v != "none" {
		for _, r := range strings.Split(v, ",") {
			if r = strings.TrimSpace(r); r != "" {
				c.MFARequiredRoles = append(c.MFARequiredRoles, r)
			}
		}
	}
	c.MFAProdApprovals = env("FLOWPILOT_MFA_PROD_APPROVALS", "true") != "false"
	c.PasswordLogin = env("FLOWPILOT_PASSWORD_LOGIN", "true") != "false"
	c.OIDCProvidersJSON = os.Getenv("FLOWPILOT_OIDC_PROVIDERS")
	c.PublicURL = os.Getenv("FLOWPILOT_PUBLIC_URL")
	c.MFAIssuer = env("FLOWPILOT_MFA_ISSUER", "FlowPilot")
	c.DevAuth, _ = strconv.ParseBool(os.Getenv("FLOWPILOT_DEV_AUTH"))
	c.WorkersJSON = os.Getenv("FLOWPILOT_WORKERS")
	if c.AITimeout, err = time.ParseDuration(env("AI_JOB_TIMEOUT", "5m")); err != nil {
		return nil, fmt.Errorf("AI_JOB_TIMEOUT: %w", err)
	}
	if c.SentryPollInterval, err = time.ParseDuration(env("SENTRY_POLL_INTERVAL", "0s")); err != nil {
		return nil, fmt.Errorf("SENTRY_POLL_INTERVAL: %w", err)
	}
	return c, c.validate()
}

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

// Production reports whether production hardening applies.
func (c *Config) Production() bool { return c.Env == "production" }
