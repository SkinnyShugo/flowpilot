package store_test

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// stores returns every Store implementation to run the contract against.
// Postgres runs only when FLOWPILOT_TEST_DATABASE_URL points at a disposable DB.
func stores(t *testing.T) map[string]store.Store {
	t.Helper()
	out := map[string]store.Store{"memory": store.NewMemory()}
	if dsn := os.Getenv("FLOWPILOT_TEST_DATABASE_URL"); dsn != "" {
		pg, err := store.NewPostgres(context.Background(), dsn)
		if err != nil {
			t.Fatalf("postgres: %v", err)
		}
		out["postgres"] = pg
	}
	return out
}

// Regression (found by the live E2E): Postgres CreateUser dropped roles, so the
// bootstrap admin had no permissions while the memory store passed every test.
func TestStoreContractCreateUserPersistsRoles(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if err := st.SeedRBAC(ctx, auth.DefaultRolePermissions()); err != nil {
				t.Fatal(err)
			}
			id := uuid.NewString()
			u := &model.User{ID: id, Email: id + "@example.com", Name: "C", PasswordHash: "x",
				Roles: []string{auth.RoleAdmin}, CreatedAt: time.Now().UTC()}
			if err := st.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			got, err := st.GetUser(ctx, id)
			if err != nil || !slices.Equal(got.Roles, []string{auth.RoleAdmin}) {
				t.Fatalf("roles not persisted: %+v %v", got, err)
			}
			perms, err := st.UserPermissions(ctx, id)
			if err != nil || !slices.Contains(perms, string(auth.PermUsersManage)) {
				t.Fatalf("admin lacks users:manage: %v %v", perms, err)
			}
		})
	}
}

// auth_time is carried by rotation and only bumped by TouchFamilyAuthTime.
func TestStoreContractAuthTime(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			uid := uuid.NewString()
			if err := st.CreateUser(ctx, &model.User{ID: uid, Email: uid + "@example.com", PasswordHash: "x", CreatedAt: time.Now().UTC()}); err != nil {
				t.Fatal(err)
			}
			fam := uuid.NewString()
			at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
			t1 := &model.RefreshToken{ID: uuid.NewString(), UserID: uid, FamilyID: fam, TokenHash: uuid.NewString(), ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(), AuthTime: at}
			if err := st.CreateRefreshToken(ctx, t1); err != nil {
				t.Fatal(err)
			}
			t2 := *t1
			t2.ID, t2.TokenHash = uuid.NewString(), uuid.NewString()
			if err := st.RotateRefreshToken(ctx, t1.ID, &t2); err != nil {
				t.Fatal(err)
			}
			got, err := st.FamilyAuthTime(ctx, fam)
			if err != nil || !got.Equal(at) {
				t.Fatalf("auth_time after rotation = %v %v", got, err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			if err := st.TouchFamilyAuthTime(ctx, fam, now); err != nil {
				t.Fatal(err)
			}
			if got, _ := st.FamilyAuthTime(ctx, fam); !got.Equal(now) {
				t.Fatalf("touch: %v", got)
			}
			_ = st.RevokeFamily(ctx, fam)
			if _, err := st.FamilyAuthTime(ctx, fam); err == nil {
				t.Fatal("revoked family still has an auth_time")
			}
		})
	}
}

func TestStoreContractSetProviderOption(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			id := uuid.NewString()
			now := time.Now().UTC()
			if err := st.CreateProvider(ctx, &model.Provider{ID: id, Name: "p-" + id[:8], Kind: "ollama", DefaultModel: "m",
				Options: map[string]any{"timeout": float64(30)}, EncryptedKey: "env", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			if err := st.SetProviderOption(ctx, id, "langchain", true); err != nil {
				t.Fatal(err)
			}
			p, err := st.GetProvider(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if p.Options["langchain"] != true || p.Options["timeout"] != float64(30) || p.EncryptedKey != "env" {
				t.Fatalf("options not merged / key lost: %+v", p.Options)
			}
			if err := st.SetProviderOption(ctx, uuid.NewString(), "langchain", true); err != store.ErrNotFound {
				t.Fatalf("unknown id: %v", err)
			}
			_ = st.DeleteProvider(ctx, id)

			// Regression (found by the live E2E): a provider created with nil
			// Options was stored as JSON null in Postgres and the toggle was lost.
			id2 := uuid.NewString()
			if err := st.CreateProvider(ctx, &model.Provider{ID: id2, Name: "q-" + id2[:8], Kind: "ollama", DefaultModel: "m", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			if err := st.SetProviderOption(ctx, id2, "langchain", true); err != nil {
				t.Fatal(err)
			}
			if p, _ := st.GetProvider(ctx, id2); p == nil || p.Options["langchain"] != true {
				t.Fatalf("nil options: toggle lost: %+v", p)
			}
			_ = st.DeleteProvider(ctx, id2)
		})
	}
}

// MFA + identity columns behave the same in every store, and UpdateUser
// (used on every login) never clobbers MFA state.
func TestStoreContractMFAAndIdentities(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			_ = st.SeedRBAC(ctx, auth.DefaultRolePermissions())
			id := uuid.NewString()
			u := &model.User{ID: id, Email: id + "@example.com", PasswordHash: "x", Roles: []string{auth.RoleViewer}, CreatedAt: time.Now().UTC()}
			if err := st.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			u.MFAEnabled, u.MFASecret, u.MFARecovery = true, "fpenc:v1:x", []string{"AAAA:h1", "BBBB:h2"}
			if err := st.UpdateUserMFA(ctx, u); err != nil {
				t.Fatal(err)
			}
			u.MFAEnabled, u.MFASecret, u.Name = false, "", "renamed"
			if err := st.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			got, _ := st.GetUser(ctx, id)
			if !got.MFAEnabled || got.MFASecret != "fpenc:v1:x" || got.Name != "renamed" {
				t.Fatalf("UpdateUser clobbered MFA: %+v", got)
			}
			if ok, _ := st.ConsumeMFAStep(ctx, id, 100); !ok {
				t.Fatal("first step refused")
			}
			for _, s := range []int64{100, 99} {
				if ok, _ := st.ConsumeMFAStep(ctx, id, s); ok {
					t.Fatalf("step %d replayed", s)
				}
			}
			if ok, _ := st.ConsumeRecoveryCode(ctx, id, "AAAA:h1"); !ok {
				t.Fatal("recovery code refused")
			}
			if ok, _ := st.ConsumeRecoveryCode(ctx, id, "AAAA:h1"); ok {
				t.Fatal("recovery code reused")
			}
			if got, _ := st.GetUser(ctx, id); len(got.MFARecovery) != 1 || got.Federated {
				t.Fatalf("after consume: %+v", got.MFARecovery)
			}
			// Failure counter: atomic, locks at max, never touches recovery codes.
			until := time.Now().Add(time.Minute)
			for i := 1; i <= 2; i++ {
				lk, n, err := st.RecordMFAFailure(ctx, id, 3, until)
				if err != nil || lk != nil || n != i {
					t.Fatalf("failure %d: lk=%v n=%d err=%v", i, lk, n, err)
				}
			}
			if lk, n, _ := st.RecordMFAFailure(ctx, id, 3, until); lk == nil || n != 0 {
				t.Fatalf("third failure did not lock: lk=%v n=%d", lk, n)
			}
			if err := st.ResetMFAFailures(ctx, id); err != nil {
				t.Fatal(err)
			}
			if got, _ := st.GetUser(ctx, id); got.MFALockedUntil != nil || got.MFAFailed != 0 || len(got.MFARecovery) != 1 {
				t.Fatalf("after reset: %+v", got)
			}
			iss := "https://idp.example.com/" + id
			if _, err := st.GetIdentity(ctx, iss, "sub-1"); err != store.ErrNotFound {
				t.Fatalf("unknown identity: %v", err)
			}
			if err := st.CreateIdentity(ctx, iss, "sub-1", id); err != nil {
				t.Fatal(err)
			}
			if err := st.CreateIdentity(ctx, iss, "sub-1", id); err != store.ErrConflict {
				t.Fatalf("duplicate identity: %v", err)
			}
			if uid, _ := st.GetIdentity(ctx, iss, "sub-1"); uid != id {
				t.Fatal("identity lookup")
			}
			if got, _ := st.GetUser(ctx, id); !got.Federated {
				t.Fatal("federated flag")
			}
		})
	}
}
