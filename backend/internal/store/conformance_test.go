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
