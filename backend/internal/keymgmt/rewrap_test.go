package keymgmt

import (
	"context"
	"encoding/base64"
	"os"
	"testing"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

func key(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return base64.StdEncoding.EncodeToString(k)
}

func TestRewrapProvidersMovesToActiveKey(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	old, _ := secrets.ParseKeyring("k1:"+key(1), "k1")
	for _, id := range []string{"p1", "p2"} {
		env, _ := old.Encrypt([]byte("secret-"+id), "provider:"+id)
		if err := st.CreateProvider(ctx, &model.Provider{ID: id, Name: id, Kind: "openai", EncryptedKey: env}); err != nil {
			t.Fatal(err)
		}
	}
	both, _ := secrets.ParseKeyring("k1:"+key(1)+",k2:"+key(2), "k2")
	if rep, _ := RewrapProviders(ctx, st, both, true); rep.Rewrapped != 0 || rep.Before["k1"] != 2 {
		t.Fatalf("dry run changed data: %+v", rep)
	}
	rep, err := RewrapProviders(ctx, st, both, false)
	if err != nil || rep.Rewrapped != 2 {
		t.Fatalf("rewrap: %+v %v", rep, err)
	}
	onlyNew, _ := secrets.ParseKeyring("k2:"+key(2), "k2")
	for _, id := range []string{"p1", "p2"} {
		p, _ := st.GetProvider(ctx, id)
		if pt, err := onlyNew.Decrypt(p.EncryptedKey, "provider:"+id); err != nil || string(pt) != "secret-"+id {
			t.Fatalf("%s not readable with only the new key: %v", id, err)
		}
	}
	if rep, _ := RewrapProviders(ctx, st, both, false); rep.Current != 2 || rep.Rewrapped != 0 {
		t.Fatalf("second pass not idempotent: %+v", rep)
	}
}

// TestLiveRewrapLocalToVault migrates local-KEK envelopes to Vault Transit,
// then proves they no longer need the local master key.
func TestLiveRewrapLocalToVault(t *testing.T) {
	addr, tf := os.Getenv("FLOWPILOT_TEST_VAULT_ADDR"), os.Getenv("FLOWPILOT_TEST_VAULT_TOKEN_FILE")
	if addr == "" || tf == "" {
		t.Skip("FLOWPILOT_TEST_VAULT_ADDR / FLOWPILOT_TEST_VAULT_TOKEN_FILE not set")
	}
	ctx := context.Background()
	vc, err := kms.NewVaultClient(addr, "transit", "", tf, true)
	if err != nil {
		t.Fatal(err)
	}
	vk := &kms.VaultKEK{C: vc, Key: "fp-kek"}
	st := store.NewMemory()
	local, _ := secrets.ParseKeyring("k1:"+key(1), "k1")
	env, _ := local.Encrypt([]byte("provider-secret"), "provider:p1")
	_ = st.CreateProvider(ctx, &model.Provider{ID: "p1", Name: "p1", Kind: "openai", EncryptedKey: env})
	mixed, err := secrets.BuildKeyring("k1:"+key(1), "k1", vk)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := RewrapProviders(ctx, st, mixed, false); err != nil || rep.Rewrapped != 1 || rep.ActiveKEK != "vault:fp-kek" {
		t.Fatalf("rewrap to vault: %+v %v", rep, err)
	}
	if err := vk.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if rep, err := RewrapProviders(ctx, st, mixed, false, true); err != nil || rep.Rewrapped != 1 {
		t.Fatalf("rewrap --all after rotation: %+v %v", rep, err)
	}
	vaultOnly, _ := secrets.BuildKeyring("", "", vk)
	p, _ := st.GetProvider(ctx, "p1")
	if pt, err := vaultOnly.Decrypt(p.EncryptedKey, "provider:p1"); err != nil || string(pt) != "provider-secret" {
		t.Fatalf("not readable via Vault only: %v", err)
	}
}
