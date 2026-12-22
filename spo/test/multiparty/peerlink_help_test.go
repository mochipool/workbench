package multiparty

import (
	"encoding/json"
	"fmt"
	"testing"
)

func sprint(v any) string { return fmt.Sprintf("%+v", v) }

// boundTo is the document of a card file around another envelope, in the first form
// of a card file, which signs nothing of its own: what is refused is refused for
// what the envelope says.
func boundTo(t *testing.T, file, env []byte) []byte {
	t.Helper()
	var f struct{ Identity []byte }
	if err := json.Unmarshal(file, &f); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(map[string]any{"spoLinkCard": 1, "identity": f.Identity, "card": env})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
