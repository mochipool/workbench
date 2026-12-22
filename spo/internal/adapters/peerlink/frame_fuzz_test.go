package peerlink

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The frames of the link, from a peer that has proved a node key only (the
// first frame) or more (the rest): no panic, no payload beyond the type's limit,
// and what is read is exactly what was sent.
//
// spec: SPO-Xpeerlink-SEC-205
func FuzzReadFrame(f *testing.F) {
	frame := func(t byte, n uint32, p []byte) []byte {
		b := []byte{t, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], n)
		return append(b, p...)
	}
	f.Add(true, frame(frameHello, 3, []byte("abc")))
	f.Add(false, frame(frameEnvelope, 3, []byte("abc")))
	f.Add(false, frame(frameAck, 32, make([]byte, 32)))
	f.Add(false, frame(framePing, 0, nil))
	f.Add(false, frame(frameEnvelope, 1<<32-1, nil))
	f.Add(true, frame(frameHello, maxHello+1, nil))
	f.Fuzz(func(t *testing.T, hello bool, stream []byte) {
		limit := frameLimit
		if hello {
			limit = onlyHello
		}
		r := bytes.NewReader(stream)
		for {
			rest := stream[len(stream)-r.Len():]
			typ, b, err := readFrame(r, limit)
			if len(b) > party.MaxEnvelopeBytes || (hello && len(b) > maxHello) {
				t.Fatalf("a payload of %d bytes", len(b))
			}
			if err != nil {
				return
			}
			lim, exact, ok := limit(typ)
			if !ok || len(b) > lim || (exact && len(b) != lim) || (typ == frameEnvelope && len(b) == 0) {
				t.Fatalf("frame type %d of %d bytes was accepted", typ, len(b))
			}
			if !bytes.Equal(rest[:headerLen+len(b)], frame(typ, uint32(len(b)), b)) {
				t.Fatal("what was read is not what was sent")
			}
		}
	})
}
