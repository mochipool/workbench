package admit

import (
	"testing"

	"tailscale.com/types/key"
)

// A list is never empty, whatever is removed, and admits only what was added.
//
// spec: SPO-Xpeerlink-SEC-203
func TestAListIsNeverEmpty(t *testing.T) {
	a, stranger := key.NewNode().Public(), key.NewNode().Public()
	for _, l := range []*List{New(), New(a), New(key.NodePublic{})} {
		if l.Empty() {
			t.Fatal("a new list is empty")
		}
		if l.Contains(stranger) || l.Contains(key.NodePublic{}) {
			t.Fatal("a key that was never added is admitted")
		}
		l.Add(a)
		if !l.Contains(a) {
			t.Fatal("an added key is refused")
		}
		l.Remove(a)
		l.Remove(l.nobody)
		if l.Contains(a) || l.Empty() {
			t.Fatal("after every removal the list must refuse a and still not be empty")
		}
	}
}
