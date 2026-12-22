package multiparty

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

func sprint(v any) string { return fmt.Sprintf("%+v", v) }
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// cardOf is the sealed part of a card file, as its text.
func cardOf(t *testing.T, file []byte) string {
	t.Helper()
	var f struct{ Card []byte }
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	return b64(f.Card)
}
