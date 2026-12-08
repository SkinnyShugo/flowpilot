package auth

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (SHA1, 8 digits, secret "12345678901234567890").
func TestTOTPRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"} {
		if got := HOTP(secret, uint64(ts/30), 8); got != want {
			t.Errorf("T=%d: got %s want %s", ts, got, want)
		}
	}
}

func TestSecTOTPWindowAndFormat(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	code := HOTP(secret, uint64(TOTPStep(now)), TOTPDigits)
	if step, ok := VerifyTOTP(secret, code, now); !ok || step != TOTPStep(now) {
		t.Fatal("current code rejected")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(30*time.Second)); !ok {
		t.Fatal("previous step (drift) rejected")
	}
	if _, ok := VerifyTOTP(secret, code, now.Add(90*time.Second)); ok {
		t.Fatal("code accepted outside the ±1 step window")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := VerifyTOTP(secret, bad, now); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	uri := TOTPURI("FlowPilot", "a@example.com", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/FlowPilot:a@example.com?") || !strings.Contains(uri, "secret="+TOTPSecretBase32(secret)) {
		t.Fatalf("uri: %s", uri)
	}
}
