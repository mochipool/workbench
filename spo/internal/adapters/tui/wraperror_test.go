package tui

import (
	"slices"
	"testing"
)

// A list in an error keeps its items apart, each wrapped under itself.
//
// spec: SPO-Xmail-OUT-890
func TestErrorListIsWrappedItemByItem(t *testing.T) {
	got := wrapError("spo: it needs:\n  - tip: there is no genesis file here\n  - utxos: none", 24)
	want := []string{"spo: it needs:", "  - tip: there is no", "    genesis file here", "  - utxos: none"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}
