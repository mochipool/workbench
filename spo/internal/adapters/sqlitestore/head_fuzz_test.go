package sqlitestore

import (
	"bytes"
	"testing"

	"github.com/mochipool/workbench/spo/internal/platform/seal"
)

// The head record beside the workspace file (which also travels with a copy of
// it): parsing is strict, so an accepted record has one encoding.
//
// spec: SPO-Xstate-SEC-001
func FuzzDecodeHead(f *testing.F) {
	f.Add(encodeHead(make([]byte, seal.IDSize), Head{Seq: 7, MAC: make([]byte, seal.MACSize)}))
	f.Add([]byte("spo-head 1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > headMaxSize {
			return
		}
		ws, h, err := decodeHead(b)
		if err == nil && !bytes.Equal(encodeHead(ws, h), b) {
			t.Fatalf("a head record has two encodings: %q", b)
		}
	})
}
