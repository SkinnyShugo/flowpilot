package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func baseEnv(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for key, v := range map[string]string{
		"FLOWPILOT_STORE": "memory", "FLOWPILOT_MASTER_KEYS": "k1:" + k, "FLOWPILOT_ACTIVE_KEY_ID": "k1",
		"FLOWPILOT_SIGNING_KEY": k, "FLOWPILOT_JOB_HMAC_KEY": k, "FLOWPILOT_JWT_SECRET": strings.Repeat("j", 48),
	} {
		t.Setenv(key, v)
	}
}

func TestDevDefaultsToEd25519JobSigning(t *testing.T) {
	baseEnv(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.JobSigning != "ed25519" || c.KMS.KEKProvider != "local" || c.StateSealKey == "" {
		t.Fatalf("defaults: %s %s", c.JobSigning, c.KMS.KEKProvider)
	}
}

func TestSecProductionFailsClosed(t *testing.T) {
	baseEnv(t)
	t.Setenv("FLOWPILOT_ENV", "production")
	t.Setenv("FLOWPILOT_JOB_SIGNING", "hmac")
	_, err := Load()
	if err == nil {
		t.Fatal("production accepted dev key providers and HMAC job signing")
	}
	for _, want := range []string{"FLOWPILOT_KMS_PROVIDER", "FLOWPILOT_SIGNING_PROVIDER", "FLOWPILOT_JOB_SIGNING=hmac"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in: %v", want, err)
		}
	}
}

func TestRemoteSigningNeedsSealKey(t *testing.T) {
	baseEnv(t)
	t.Setenv("FLOWPILOT_SIGNING_PROVIDER", "vault")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "FLOWPILOT_STATE_SEAL_KEY") {
		t.Fatalf("remote signing without a seal key: %v", err)
	}
}
