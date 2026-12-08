package httpapi

import (
	"net/http"

	"github.com/SkinnyShugo/flowpilot/backend/internal/keymgmt"
	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
)

// kmsStatus reports providers and key ids (never key material).
func (s *Server) kmsStatus(w http.ResponseWriter, r *http.Request) {
	st := kms.Status{ActiveKEK: s.Keyring.ActiveID(), ReadableKEKs: s.Keyring.KeyIDs()}
	if s.KMSStatus != nil {
		st = s.KMSStatus()
	}
	rep, _ := keymgmt.RewrapProviders(r.Context(), s.Store, s.Keyring, true)
	writeJSON(w, 200, map[string]any{"status": st, "providerKeys": rep.Before})
}

// kmsRewrap re-wraps stored provider keys under the active KEK. Audited.
func (s *Server) kmsRewrap(w http.ResponseWriter, r *http.Request) {
	all := r.URL.Query().Get("all") == "true"
	rep, err := keymgmt.RewrapProviders(r.Context(), s.Store, s.Keyring, false, all)
	s.audit(r, "kms.rewrap", "kms:"+rep.ActiveKEK, "", map[string]any{"all": all, "rewrapped": rep.Rewrapped, "failed": rep.Failed, "alreadyCurrent": rep.Current})
	if err != nil {
		s.Log.Warn("kms re-wrap incomplete", "failed", rep.Failed)
		writeJSON(w, 207, rep)
		return
	}
	writeJSON(w, 200, rep)
}
