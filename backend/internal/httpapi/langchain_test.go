package httpapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SkinnyShugo/flowpilot/backend/internal/auth"
	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

func TestProviderLangChainToggle(t *testing.T) {
	f := newFixture(t)
	admin := token(t, auth.RoleAdmin)
	rec := f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "lc", "kind": "ollama",
		"baseUrl": "http://ollama:11434/v1", "defaultModel": "llama3.1"})
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var p model.Provider
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	path := "/api/v1/providers/" + p.ID + "/langchain"

	if rec := f.do(t, "PUT", path, token(t, auth.RoleViewer), map[string]any{"enabled": true}); rec.Code != 403 {
		t.Fatalf("viewer toggled the engine: %d", rec.Code)
	}
	if rec := f.do(t, "PUT", path, admin, map[string]any{"enabled": "yes"}); rec.Code != 400 {
		t.Fatalf("non-bool accepted: %d", rec.Code)
	}
	if rec := f.do(t, "PUT", path, admin, map[string]any{}); rec.Code != 400 {
		t.Fatalf("missing enabled accepted: %d", rec.Code)
	}
	rec = f.do(t, "PUT", path, admin, map[string]any{"enabled": true})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"langchain":true`) || strings.Contains(rec.Body.String(), "fpenc") {
		t.Fatalf("toggle: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(t, "PUT", "/api/v1/providers/nope/langchain", admin, map[string]any{"enabled": true}); rec.Code != 404 {
		t.Fatalf("unknown provider: %d", rec.Code)
	}
	audit, _ := f.store.ListAudit(context.Background(), "", 100)
	found := false
	for _, a := range audit {
		if a.Action == "provider.update" && a.Resource == "provider:"+p.ID && a.Details["langchain"] == true {
			found = true
		}
	}
	if !found {
		t.Fatal("toggle not audited")
	}
	if rec := f.do(t, "POST", "/api/v1/providers", admin, map[string]any{"name": "bad", "kind": "ollama",
		"baseUrl": "http://ollama:11434/v1", "defaultModel": "m", "options": map[string]any{"langchain": "true"}}); rec.Code != 400 {
		t.Fatalf("string options.langchain accepted: %d", rec.Code)
	}
}
