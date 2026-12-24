package proof

import (
	"bytes"
	"testing"

	"github.com/blinklabs-io/bursa"
)

// DecodeOpCert reads integers in a longer form than needed and
// indefinite-length arrays. The certificate here is made up; ocproof does the
// same with the certificate of a pool registered on preprod.
//
//	go test -run TestOpCertNonCanonical -v .
func TestOpCertNonCanonical(t *testing.T) {
	kes, sig, cold := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 64), bytes.Repeat([]byte{5}, 32)
	b := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	bstr := func(x []byte) []byte { return append([]byte{0x58, byte(len(x))}, x...) }
	cases := []struct {
		name string
		raw  []byte
	}{
		{"canonical", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), bstr(cold))},
		{"counter 5 as 18 05", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x18, 0x05, 0x0a}, bstr(sig), bstr(cold))},
		{"period 10 as 19 00 0a", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x05, 0x19, 0x00, 0x0a}, bstr(sig), bstr(cold))},
		{"indefinite outer array", b([]byte{0x9f, 0x84}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), bstr(cold), []byte{0xff})},
		{"indefinite inner array", b([]byte{0x82, 0x9f}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), []byte{0xff}, bstr(cold))},
	}
	for _, c := range cases {
		d, err := bursa.DecodeOpCert(c.raw)
		if err == nil {
			t.Logf("%-24s accepted: counter %d, period %d", c.name, d.IssueNumber, d.KESPeriod)
		} else {
			t.Logf("%-24s refused: %v", c.name, err)
		}
	}
}
