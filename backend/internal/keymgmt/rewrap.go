// Package keymgmt holds key-rotation operations shared by the admin API and
// fpctl. They never read or return plaintext secrets: only data keys are
// re-wrapped under the active KEK.
package keymgmt

import (
	"context"
	"errors"

	"github.com/SkinnyShugo/flowpilot/backend/internal/secrets"
	"github.com/SkinnyShugo/flowpilot/backend/internal/store"
)

// Report summarises a re-wrap pass (counts and key ids only).
type Report struct {
	ActiveKEK string         `json:"activeKek"`
	Rewrapped int            `json:"rewrapped"`
	Current   int            `json:"alreadyCurrent"`
	Failed    int            `json:"failed"`
	Before    map[string]int `json:"before"` // key id -> envelopes before the pass
}

// RewrapProviders re-wraps every stored provider key whose envelope is not
// under the active KEK. Concurrent edits are detected with compare-and-swap.
// When dryRun is set it only counts. With all, envelopes already under the
// active key id are re-wrapped too (after a KMS-side key rotation).
func RewrapProviders(ctx context.Context, st store.Store, kr *secrets.Keyring, dryRun bool, all ...bool) (Report, error) {
	force := len(all) > 0 && all[0]
	rep := Report{ActiveKEK: kr.ActiveID(), Before: map[string]int{}}
	list, err := st.ListProviders(ctx)
	if err != nil {
		return rep, err
	}
	var errs []error
	for _, p := range list {
		full, err := st.GetProvider(ctx, p.ID)
		if err != nil || full.EncryptedKey == "" {
			continue
		}
		kid := secrets.EnvelopeKeyID(full.EncryptedKey)
		rep.Before[kid]++
		if kid == rep.ActiveKEK && !force {
			rep.Current++
			continue
		}
		if dryRun {
			continue
		}
		rw := kr.Rewrap
		if force {
			rw = kr.RewrapAlways
		}
		next, err := rw(full.EncryptedKey, "provider:"+p.ID)
		if err == nil {
			err = st.SwapProviderKey(ctx, p.ID, full.EncryptedKey, next)
		}
		if err != nil {
			rep.Failed++
			errs = append(errs, errors.New("provider "+p.ID+": re-wrap failed"))
			continue
		}
		rep.Rewrapped++
	}
	return rep, errors.Join(errs...)
}
