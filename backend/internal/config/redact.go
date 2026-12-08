package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
)

// Config holds secrets (keys, tokens, DSN passwords). It never prints them:
// fmt (%v %+v %#v %s), encoding/json and log/slog all render SafeView.

func set[T string | []byte](v T) string {
	if len(v) == 0 {
		return "unset"
	}
	return "set(redacted)"
}

// redactURL removes userinfo (passwords) and query strings from DSNs.
func redactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparseable, redacted)"
	}
	if u.User != nil {
		u.User = url.User("redacted")
	}
	u.RawQuery = ""
	return u.String()
}

// SafeView is the loggable form of Config.
func (c Config) SafeView() map[string]any {
	return map[string]any{
		"env": c.Env, "httpAddr": c.HTTPAddr, "logLevel": c.LogLevel, "logFormat": c.LogFormat, "corsOrigins": c.CORSOrigin,
		"store": c.Store, "databaseUrl": redactURL(c.DatabaseURL), "redisUrl": redactURL(c.RedisURL),
		"masterKeys": set(c.MasterKeys), "activeKeyId": c.ActiveKeyID, "signingKey": set(c.SigningKey), "signingKeyId": c.SigningKeyID,
		"jobHmacKey": set(c.JobHMACKey), "jwtSecret": set(c.JWTSecret), "jwtIssuer": c.JWTIssuer, "jwtAudience": c.JWTAudience,
		"devAuth": c.DevAuth, "aiTimeout": c.AITimeout.String(), "workDir": c.WorkDir,
		"sentryBaseUrl": c.SentryBaseURL, "sentryToken": set(c.SentryToken), "sentryWebhookSecret": set(c.SentryWebhookSecret),
		"sentryPollInterval": c.SentryPollInterval.String(), "sentryPollWorkflow": c.SentryPollWorkflow,
		"githubApiBase": c.GitHubAPIBase, "githubToken": set(c.GitHubToken), "githubAppId": c.GitHubAppID,
		"githubInstallationId": c.GitHubInstallationID, "githubAppKey": set(c.GitHubAppKey),
		"mfaRequiredRoles": c.MFARequiredRoles, "mfaProdApprovals": c.MFAProdApprovals, "passwordLogin": c.PasswordLogin,
		"jobSigning": c.JobSigning, "stateSealKey": set(c.StateSealKey), "kmsProvider": c.KMS.KEKProvider, "kmsKey": c.KMS.KEKKey,
		"signingProvider": c.KMS.SigningProvider, "signingKeyRef": c.KMS.SigningKeyRef, "vaultAddr": redactURL(c.KMS.VaultAddr),
		"vaultToken": set(c.KMS.VaultToken), "vaultTokenFile": c.KMS.VaultTokenFile,
		"slackWebhookUrl": set(c.SlackWebhookURL), "sandboxMode": c.SandboxMode, "sandboxImage": c.SandboxImage,
	}
}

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

// LogValue implements slog.LogValuer.
func (c Config) LogValue() slog.Value {
	v := c.SafeView()
	attrs := make([]slog.Attr, 0, len(v))
	for k, x := range v {
		attrs = append(attrs, slog.Any(k, x))
	}
	return slog.GroupValue(attrs...)
}
