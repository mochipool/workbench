package vaultkms

import (
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/wrapport"
)

// A key with a dot is a second spelling of a nested path. On the way to a value
// that is read it is refused, so a lookup cannot say ttl 0 and the root policy
// in one place and something else in the other; elsewhere, in the metadata a
// token's maker chooses, it is read past.
//
// spec: SPO-Xunlock-SEC-998
func TestADottedKeyCannotStandForANestedOne(t *testing.T) {
	for _, body := range []string{
		`{"data":{"ttl":0,"policies":["root"]},"data.ttl":3600,"data.policies":["default"]}`,
		`{"data.ttl":3600,"data":{"ttl":0,"policies":["root"]}}`,
		`{"data":{"ttl":3600,"policies":["default"]},"data.policies":["root"]}`,
	} {
		if _, _, err := parseVaultLookup([]byte(body)); !errors.Is(err, wrapport.ErrBackendResponse) {
			t.Errorf("%s: %v", body, err)
		}
	}
	ttl, root, err := parseVaultLookup([]byte(`{"data":{"ttl":3600,"policies":["default"],"meta":{"user.email":"a@b"}}}`))
	if err != nil || ttl != 3600 || root {
		t.Fatalf("a dotted key in the metadata: %d %v %v", ttl, root, err)
	}
	if _, err := scanJSON([]byte(`{"a":{"b.c":1}}`), "a.b.c"); !errors.Is(err, wrapport.ErrBackendResponse) {
		t.Fatalf("a nested dotted key on a wanted path: %v", err)
	}
}
