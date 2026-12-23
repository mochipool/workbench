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

// The gateway, which the operator typed, is asked through its own fetcher (the
// one that may reach a local IPFS node over http); a URL the chain names never is.
//
// spec: SPO-Xhosts-SEC-994
func TestTheGatewayHasAFetcherOfItsOwn(t *testing.T) {
	var inner, through asked
	f := IPFS{Inner: &inner, Through: &through, Gateway: "http://127.0.0.1:8080/ipfs/"}
	for _, u := range []string{"ipfs://Qm1/x", "http://127.0.0.1:8080/ipfs/Qm2"} {
		if _, err := f.Fetch(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
	if len(through) != 1 || through[0] != "http://127.0.0.1:8080/ipfs/Qm1/x" || len(inner) != 1 || inner[0] != "http://127.0.0.1:8080/ipfs/Qm2" {
		t.Fatalf("through %v, inner %v", through, inner)
	}
}
