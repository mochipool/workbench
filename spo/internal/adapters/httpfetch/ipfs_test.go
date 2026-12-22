package httpfetch

import (
	"context"
	"errors"
	"testing"
)

type asked []string

func (a *asked) Fetch(_ context.Context, u string) ([]byte, error) {
	*a = append(*a, u)
	return []byte("doc"), nil
}

// An ipfs:// URL goes to the operator's gateway, every other URL as it is, and
// without a gateway nothing is asked.
//
// spec: SPO-21b-EXT-002, SPO-24a-EXT-001, SPO-Xhosts-IF-001, SPO-Xhosts-IF-002
func TestIPFSGoesThroughTheGateway(t *testing.T) {
	for _, c := range [][3]string{
		{"https://gw.example/ipfs/", "ipfs://Qm1/x", "https://gw.example/ipfs/Qm1/x"},
		{"https://gw.example/ipfs", "ipfs:///Qm1", "https://gw.example/ipfs/Qm1"},
		{"https://gw.example/ipfs/", "https://x.example/a", "https://x.example/a"},
		{"", "https://x.example/a", "https://x.example/a"},
	} {
		var a asked
		if _, err := (IPFS{Inner: &a, Gateway: c[0]}).Fetch(context.Background(), c[1]); err != nil || len(a) != 1 || a[0] != c[2] {
			t.Errorf("%v: asked %v, %v", c, a, err)
		}
	}
	var a asked
	if _, err := (IPFS{Inner: &a}).Fetch(context.Background(), "ipfs://Qm1"); !errors.Is(err, ErrNoGateway) || len(a) != 0 {
		t.Errorf("off: asked %v, %v", a, err)
	}
}
