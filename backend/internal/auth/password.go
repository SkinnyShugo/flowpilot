package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the Argon2id cost parameters. Defaults follow the OWASP
// Password Storage Cheat Sheet (m=64 MiB, t=3, p=2 exceeds its 19 MiB/t=2 floor).
type Argon2Params struct {
	Memory  uint32 // KiB
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen int
}

// DefaultArgon2 is used by HashPassword. Tests may lower it.
var DefaultArgon2 = Argon2Params{Memory: 64 * 1024, Time: 3, Threads: 2, KeyLen: 32, SaltLen: 16}

// MinPasswordLen is enforced on create/change (NIST SP 800-63B: >= 8; we use 12).
const MinPasswordLen = 12

// ErrWeakPassword is returned for passwords shorter than MinPasswordLen or longer than 256.
var ErrWeakPassword = fmt.Errorf("password must be %d-256 characters", MinPasswordLen)

// HashPassword returns a PHC string: $argon2id$v=19$m=..,t=..,p=..$salt$hash.
func HashPassword(pw string) (string, error) {
	if len(pw) < MinPasswordLen || len(pw) > 256 {
		return "", ErrWeakPassword
	}
	p := DefaultArgon2
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b.EncodeToString(salt), b.EncodeToString(key)), nil
}

var errHash = errors.New("invalid password hash")

// VerifyPassword checks pw against a PHC string in constant time.
func VerifyPassword(pw, phc string) (bool, error) {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errHash
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errHash
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil || m == 0 || m > 1<<21 || t == 0 || t > 20 || th == 0 {
		return false, errHash
	}
	b := base64.RawStdEncoding
	salt, err := b.DecodeString(parts[4])
	if err != nil {
		return false, errHash
	}
	want, err := b.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, errHash
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, th, uint32(len(want))) // #nosec G115 -- bounded above
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified when a login names an unknown user so that response
// time does not reveal which emails exist.
var (
	dummyOnce sync.Once
	dummyPHC  string
)

func dummyHash() string {
	dummyOnce.Do(func() { dummyPHC, _ = HashPassword("flowpilot-dummy-password-not-used") })
	return dummyPHC
}

// BurnPasswordCheck spends the same work as a real verification.
func BurnPasswordCheck(pw string) { _, _ = VerifyPassword(pw, dummyHash()) }
