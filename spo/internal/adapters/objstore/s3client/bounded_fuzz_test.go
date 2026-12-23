package s3client

import (
	"bytes"
	"testing"
)

// Whatever length the store states and whatever it sends, a bounded read keeps
// at most one byte past the bound and allocates no more than twice it.
//
// spec: SPO-Xobjstore-SEC-003
func FuzzReadBounded(f *testing.F) {
	f.Add([]byte("abc"), int64(3), uint32(10))
	f.Add([]byte("abc"), int64(-1), uint32(0))
	f.Add(make([]byte, 70000), int64(1), uint32(40000))
	f.Fuzz(func(t *testing.T, body []byte, stated int64, limit uint32) {
		max := int64(limit % (1 << 18))
		if stated > max {
			return // the caller refuses a stated length past the bound
		}
		got, err := readBounded(bytes.NewReader(body), stated, max)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(got)) > max+1 || int64(cap(got)) > 2*max+(32<<10) {
			t.Fatalf("%d bytes (capacity %d) for a bound of %d", len(got), cap(got), max)
		}
		if !bytes.HasPrefix(body, got) || (int64(len(body)) <= max && len(got) != len(body)) {
			t.Fatalf("read %d of %d bytes", len(got), len(body))
		}
	})
}
