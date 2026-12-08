package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestSecKeyMaterialNeverFormatted(t *testing.T) {
	raw := bytes.Repeat([]byte{0xAB}, 32)
	b64 := base64.StdEncoding.EncodeToString(raw)
	kr, err := ParseKeyring("k1:"+b64, "k1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewWorkflowSigner("wk1", b64, nil)
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := NewJobAuth(raw, NewMemoryNonces())
	var logs bytes.Buffer
	lg := slog.New(slog.NewJSONHandler(&logs, nil))
	for _, v := range []any{kr, signer, ja} {
		j, _ := json.Marshal(v)
		lg.Info("x", "v", v)
		out := fmt.Sprintf("%v %+v %#v %s", v, v, v, j) + logs.String()
		for _, leak := range []string{b64, string(raw), "171, 171", "abab"} {
			if strings.Contains(out, leak) {
				t.Fatalf("%T leaked key material: %s", v, out)
			}
		}
	}
}
