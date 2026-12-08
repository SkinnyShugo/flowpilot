package auth

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func init() {
	DefaultArgon2 = Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, KeyLen: 32, SaltLen: 16}
}

func TestAccessTokenVerification(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	v := &Verifier{Secret: secret, Issuer: "flowpilot", Audience: "flowpilot-api"}
	tok, err := v.Issue("u1", "fam1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.Verify(tok)
	if err != nil || c.Sub != "u1" || c.Sid != "fam1" {
		t.Fatalf("verify: %+v %v", c, err)
	}
	if _, err := v.Verify(tok[:len(tok)-2] + "xx"); err == nil {
		t.Fatal("tampered signature accepted")
	}
	// Tampered payload (privilege change) with the original signature.
	parts := strings.Split(tok, ".")
	evil := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","sid":"fam1","typ":"access","exp":9999999999,"iss":"flowpilot","aud":"flowpilot-api"}`))
	if _, err := v.Verify(parts[0] + "." + evil + "." + parts[2]); err == nil {
		t.Fatal("tampered payload accepted")
	}
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	if _, err := v.Verify(none + "." + parts[1] + "."); err == nil {
		t.Fatal("alg=none accepted")
	}
	v2 := &Verifier{Secret: secret, Issuer: "flowpilot", Audience: "flowpilot-api", Now: func() time.Time { return time.Now().Add(2 * time.Minute) }}
	if _, err := v2.Verify(tok); err == nil {
		t.Fatal("expired token accepted")
	}
	other := &Verifier{Secret: secret, Issuer: "flowpilot", Audience: "other"}
	if _, err := other.Verify(tok); err == nil {
		t.Fatal("wrong audience accepted")
	}
	if _, err := (&Verifier{Secret: []byte("short")}).Verify(tok); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestArgon2idPasswords(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("hash: %q %v", h, err)
	}
	if ok, _ := VerifyPassword("correct horse battery staple", h); !ok {
		t.Fatal("valid password rejected")
	}
	if ok, _ := VerifyPassword("wrong password!!", h); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("salt not random")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("weak password accepted")
	}
	for _, bad := range []string{"", "$bcrypt$x", "$argon2id$v=19$m=999999999,t=1,p=1$AA$AA"} {
		if ok, _ := VerifyPassword("x", bad); ok {
			t.Fatalf("bad hash accepted: %q", bad)
		}
	}
}

func TestRBACMatrix(t *testing.T) {
	m := DefaultRolePermissions()
	p := func(role string) *Principal {
		return &Principal{Subject: "u", Roles: []string{role}, Permissions: m[role]}
	}
	if !p(RoleAdmin).Can(PermUsersManage) || p(RoleEditor).Can(PermUsersManage) {
		t.Fatal("users:manage")
	}
	if p(RoleDeveloper).Can(PermWorkflowsPublish) || !p(RoleEditor).Can(PermWorkflowsPublish) {
		t.Fatal("publish")
	}
	if !p(RoleApprover).Can(PermApprovalsDecide) || p(RoleEditor).Can(PermApprovalsDecide) || p(RoleViewer).Can(PermApprovalsDecide) {
		t.Fatal("approvals")
	}
	if p(RoleViewer).Can(PermWorkflowsRun) || !p(RoleViewer).Can(PermWorkflowsRead) {
		t.Fatal("viewer")
	}
	var nilP *Principal
	if nilP.Can(PermWorkflowsRead) {
		t.Fatal("nil principal")
	}
}
