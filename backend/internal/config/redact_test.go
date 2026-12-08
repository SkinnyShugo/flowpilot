package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecConfigNeverLeaksSecrets(t *testing.T) {
	// Canary values generated at runtime (no secret-shaped literals in the repo).
	secrets := make([]string, 15)
	for i := range secrets {
		secrets[i] = fmt.Sprintf("canary%02dzz", i)
	}
	c := Config{Env: "production"}
	c.MasterKeys, c.SigningKey = secrets[0], secrets[1]
	c.JobHMACKey, c.JWTSecret = []byte(secrets[2]), []byte(secrets[3])
	c.SentryToken, c.SentryWebhookSecret, c.GitHubToken = secrets[4], secrets[5], secrets[6]
	c.GitHubAppKey = []byte(secrets[7])
	c.SlackWebhookURL = "https://hooks.slack.com/services/" + secrets[8]
	c.DatabaseURL = "postgres://flowpilot:" + secrets[9] + "@db:5432/flowpilot?sslkey=" + secrets[11]
	c.RedisURL = "redis://:" + secrets[10] + "@redis:6379/0"
	c.StateSealKey, c.KMS.VaultToken, c.KMS.LocalSigningKey = secrets[12], secrets[13], secrets[14]
	var logs bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&logs, nil))
	lg.Info("config", "cfg", c, "ptr", &c)
	j, _ := json.Marshal(c)
	jp, _ := json.Marshal(&c)
	out := fmt.Sprintf("%v %+v %#v %s %q %x", c, c, c, c, c, c) + fmt.Sprintf("%v %+v %#v", &c, &c, &c) + string(j) + string(jp) + logs.String()
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Fatalf("leaked %q in: %s", s, out)
		}
	}
	if !strings.Contains(out, "db:5432/flowpilot") || !strings.Contains(out, `"production"`) || !strings.Contains(out, "set(redacted)") {
		t.Fatalf("safe view lost useful fields: %s", out)
	}
}
