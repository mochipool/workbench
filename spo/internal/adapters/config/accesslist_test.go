package config

import (
	"encoding/binary"
	"testing"
)

// listAnswer is the answer of getattrlist for a file whose access control list
// has n entries (as accessListEntries documents it).
func listAnswer(n uint32) []byte {
	entries := n
	if n == filesecNoList {
		entries = 0
	}
	sec := make([]byte, filesecEntries+8+24*int(entries))
	binary.LittleEndian.PutUint32(sec[0:4], filesecMagic)
	binary.LittleEndian.PutUint32(sec[filesecEntries:], n)
	buf := make([]byte, 12, 12+len(sec))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(12+len(sec)))
	binary.LittleEndian.PutUint32(buf[4:8], 8)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(len(sec)))
	return append(buf, sec...)
}

// spec: SPO-Xunlock-PRE-050
func TestAccessListAnswerIsReadExactlyOrRefused(t *testing.T) {
	none := make([]byte, 12)
	binary.LittleEndian.PutUint32(none[0:4], 12)
	binary.LittleEndian.PutUint32(none[4:8], 8)
	for name, c := range map[string]struct {
		buf  []byte
		want int
	}{
		"no list (an empty reference)":        {none, 0},
		"no list, in a larger buffer":         {append(append([]byte{}, none...), make([]byte, 500)...), 0},
		"a record that says it holds no list": {listAnswer(filesecNoList), 0},
		"a list without entries":              {listAnswer(0), 0},
		"one entry":                           {listAnswer(1), 1},
		"three entries, in a larger buffer":   {append(listAnswer(3), make([]byte, 100)...), 3},
		"the most entries a list can have":    {listAnswer(maxListEntries), maxListEntries},
	} {
		if got, err := accessListEntries(c.buf); err != nil || got != c.want {
			t.Errorf("%s: %d, %v", name, got, err)
		}
	}

	// What is not exactly an answer is an error, never "no list".
	one := listAnswer(1)
	bad := map[string][]byte{
		"nothing":                   nil,
		"a header cut short":        none[:11],
		"a length below the header": func() []byte { b := append([]byte{}, none...); b[0] = 11; return b }(),
		"a length past the buffer":  func() []byte { b := append([]byte{}, none...); b[0] = 13; return b }(),
		"a reference into the header": func() []byte {
			b := append([]byte{}, one...)
			binary.LittleEndian.PutUint32(b[4:8], 4)
			return b
		}(),
		"a negative offset": func() []byte {
			b := append([]byte{}, one...)
			binary.LittleEndian.PutUint32(b[4:8], 0xfffffff8)
			return b
		}(),
		"a record longer than the answer": func() []byte {
			b := append([]byte{}, one...)
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(one)))
			return b
		}(),
		"a record shorter than its header": func() []byte {
			b := append([]byte{}, one[:12+filesecEntries+4]...)
			binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(b)-12))
			return b
		}(),
		"another magic number": func() []byte { b := append([]byte{}, one...); b[12] ^= 1; return b }(),
		"more entries than a list can have": func() []byte {
			b := append([]byte{}, one...)
			binary.LittleEndian.PutUint32(b[12+filesecEntries:], maxListEntries+1)
			return b
		}(),
	}
	for name, b := range bad {
		if n, err := accessListEntries(b); err == nil {
			t.Errorf("%s was read as %d entries", name, n)
		}
	}
	// an answer with a list, cut anywhere, is never read as a file without one
	for cut := 0; cut < len(one); cut++ {
		if n, err := accessListEntries(one[:cut]); err == nil {
			t.Errorf("the answer cut at %d bytes was read as %d entries", cut, n)
		}
	}
}
