package keyfile

import (
	"bytes"
	"encoding/json"
	"testing"
)

// A signing key file is read by a scanner of our own, so that the key is not
// copied: no panic, what it accepts is JSON, and the key text it returns is a
// part of the file.
//
// spec: SPO-Ckey-PRE-003, SPO-Ckey-PRE-006
func FuzzKeyFiles(f *testing.F) {
	f.Add([]byte(`{"type":"PaymentSigningKeyShelley_ed25519","description":"Payment Signing Key","cborHex":"5820abcd"}`))
	f.Add([]byte(`{"type":"PaymentSigningKeyShelley_ed25519","description":"Encrypted Payment Signing Key","encrHex":"8c0d04090302"}`))
	f.Add([]byte("\x8c\x0d\x04\x09\x03\x02aaaaaaaaaaaa\xd2\x02\x01"))
	f.Add([]byte("\xc3\xff\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		_, plainErr := func() (Plain, error) { p, _, err := ParsePlain(b); return p, err }()
		_, encErr := ParseEncrypted(b)
		if (plainErr == nil || encErr == nil) && !json.Valid(b) {
			t.Fatalf("accepted what is not JSON: %q", b)
		}
		if plainErr == nil && encErr == nil {
			t.Fatalf("a file that is both plain and encrypted: %q", b)
		}
		if in, err := CborHexSpan(b); err == nil && !bytes.Contains(b, in) {
			t.Fatal("key text that is not in the file")
		}
		_, _ = CheckSymmetricMessage(b)
	})
}
