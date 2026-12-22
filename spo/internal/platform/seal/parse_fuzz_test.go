package seal

import (
	"bytes"
	"testing"
)

// The headers and wraps of a sealed record come with the workspace file or the
// bucket copy of it: parsing never panics, and what is accepted has exactly one
// encoding.
func FuzzParseSealedParts(f *testing.F) {
	rec := SealedRecord{Nonce: make([]byte, NonceSize), WrappedKey: make([]byte, wrappedKeyLen), Owner: make([]byte, NonceSize+tagSize), Ciphertext: make([]byte, tagSize)}
	f.Add(rec.Bytes())
	for _, h := range []ColdHeader{
		{Kind: ColdPassphrase, KDF: KDFParams{Passes: 3, MemoryKiB: 65536, Lanes: 4}, Salt: make([]byte, 16)},
		{Kind: ColdFIDO2, Credential: []byte{1}, Salt: make([]byte, 32), Next: make([]byte, 32)},
	} {
		b, err := h.Encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	blob, err := coldBlob{hdr: []byte{1}, outer: []byte{2}, rec: []byte{3}, left: true}.encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(blob)
	ref, err := EncodeOwnerRef([]byte{1}, "k", 2)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ref)
	f.Add([]byte{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<17 {
			return
		}
		if r, err := ParseSealed(b); err == nil && !bytes.Equal(r.Bytes(), b) {
			t.Fatalf("a sealed record has two encodings: %x", b)
		}
		if h, err := DecodeColdHeader(b); err == nil {
			again, err := h.Encode()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatalf("a cold header has two encodings: %x %x", b, again)
			}
		}
		if c, err := parseColdBlob(b); err == nil {
			again, err := c.encode()
			if err != nil || !bytes.Equal(again, b) {
				t.Fatalf("a cold record has two encodings: %x %x", b, again)
			}
		}
		if r, err := DecodeOwnerRef(b); err == nil {
			again, err := EncodeOwnerRef(r.Anchor, r.Kind, r.Num)
			if err != nil || !bytes.Equal(again, b) {
				t.Fatalf("an owner reference has two encodings: %x %x", b, again)
			}
		}
		if fs, err := DecodeFactors(b); err == nil {
			if len(fs) == 0 || len(fs) > maxFactors {
				t.Fatalf("%d factors accepted", len(fs))
			}
			if _, err := EncodeFactors(fs); err != nil {
				t.Fatalf("accepted factors do not encode: %v", err)
			}
		}
	})
}
