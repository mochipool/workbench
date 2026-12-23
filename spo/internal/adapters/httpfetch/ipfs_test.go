package httpfetch

import (
	"context"
	"errors"
	"strings"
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

// The path of an ipfs:// URL stays under the gateway's root: a CID of letters
// and digits, then plain path segments. A dot segment, an empty segment, a
// query, a fragment, an escape, a backslash, a control character or white space
// is refused before the gateway is asked, and the error quotes nothing of the
// URL. The forms real anchors use still go through.
//
// spec: SPO-Xhosts-SEC-997
func TestAnIPFSPathCannotLeaveTheGatewaysRoot(t *testing.T) {
	gw := "https://gw.example/ipfs/"
	for _, u := range []string{
		"ipfs://../../api/v0/version?arg=x", "ipfs://Qm1/../../api", "ipfs://Qm1/./x", "ipfs://./x", "ipfs://..",
		"ipfs://", "ipfs:///", "ipfs://Qm1/", "ipfs://Qm1//x", "ipfs:////Qm1",
		"ipfs://Qm1?arg=x", "ipfs://Qm1/x?arg=x", "ipfs://Qm1#frag", "ipfs://Qm1/x#f", "ipfs://Qm1/%2e%2e", "ipfs://Qm%31",
		`ipfs://Qm1\..\x`, "ipfs://Qm1/a\\b", "ipfs://Qm1/x\x1b[2J", "ipfs://Qm1\n", "ipfs://Qm1/a b", "ipfs://Qm1/\tx",
		"ipfs://Qm-1", "ipfs://Qm1:8080", "ipfs://user@Qm1", "ipfs://Qm1/é",
	} {
		var through asked
		_, err := (IPFS{Inner: &through, Through: &through, Gateway: gw}).Fetch(context.Background(), u)
		if !errors.Is(err, ErrIPFSPath) || len(through) != 0 {
			t.Errorf("%q: asked %v, %v", u, through, err)
			continue
		}
		if s := err.Error(); strings.Contains(s, "api") || strings.Contains(s, "Qm") || strings.ContainsAny(s, "?#%\\\x1b") {
			t.Errorf("%q: the error quotes the URL: %q", u, s)
		}
	}
	for u, want := range map[string]string{
		"ipfs://QmQAKo5dKzZkZ8wTBeULy4G1LvDVH54sEaoUgKt2gDNqZe":              gw + "QmQAKo5dKzZkZ8wTBeULy4G1LvDVH54sEaoUgKt2gDNqZe",
		"ipfs://bafkreifnwj6zpu3ixa4siz2lndqybyc5wnnt3jkwyutci4e2tmbnj3xrdm": gw + "bafkreifnwj6zpu3ixa4siz2lndqybyc5wnnt3jkwyutci4e2tmbnj3xrdm",
		"ipfs://Qm1/a.json":              gw + "Qm1/a.json",
		"ipfs://Qm1/dir/meta-1_v2~.json": gw + "Qm1/dir/meta-1_v2~.json",
		"ipfs:///Qm1":                    gw + "Qm1",
	} {
		var through asked
		if _, err := (IPFS{Inner: &through, Through: &through, Gateway: gw}).Fetch(context.Background(), u); err != nil || len(through) != 1 || through[0] != want {
			t.Errorf("%s: asked %v, %v", u, through, err)
		}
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
