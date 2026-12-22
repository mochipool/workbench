package n2c

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/protocol/localstatequery"
)

// The bytes of a reply. gouroboros v0.219.0 decodes the replies about the
// constitution, the committee's members and the ratify state in a shape a
// cardano-node does not send (real node 11.0.1 and 10.5.3,
// docs/development/real-service-tests.md), and gives no way to the bytes. So the
// connection keeps a copy of what the state-query protocol receives while such a
// query runs, and the reply is decoded here (govreply.go).
//
// v0.227.3 of the library decodes them right. With it, this file and govreply.go
// can go (register, DEV2).

// maxReply bounds the copy. The ratify state holds two sets of protocol
// parameters and the actions that were ratified: tens of kilobytes.
const maxReply = 16 << 20

// tap is a connection that copies the segments of the state-query protocol while
// it is on.
type tap struct {
	net.Conn

	mu      sync.Mutex
	on      bool
	got     []byte
	header  []byte // of the segment being read, until it is whole
	left    int    // payload bytes of the segment still to come
	queried bool   // the segment is of the state-query protocol
}

func (t *tap) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	for p := b[:n]; len(p) > 0; {
		if t.left == 0 { // a header: time (4), protocol (2), length (2)
			k := min(8-len(t.header), len(p))
			t.header, p = append(t.header, p[:k]...), p[k:]
			if len(t.header) == 8 {
				t.queried = binary.BigEndian.Uint16(t.header[4:])&0x7fff == localstatequery.ProtocolId
				t.left = int(binary.BigEndian.Uint16(t.header[6:]))
				t.header = t.header[:0]
			}
			continue
		}
		k := min(t.left, len(p))
		if t.on && t.queried && len(t.got) <= maxReply {
			t.got = append(t.got, p[:k]...)
		}
		t.left, p = t.left-k, p[k:]
	}
	return n, err
}

func (t *tap) start() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.on, t.got = true, nil
}

func (t *tap) stop() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.got
	t.on, t.got = false, nil
	return b
}

// rawReply runs one era-specific query of the library and returns the bytes of
// its result without the one-element array the node wraps it in. What the
// library makes of the reply is not used.
func (c *Client) rawReply(ctx context.Context, op string, ask func(q *localstatequery.Client) error) ([]byte, error) {
	var out []byte
	err := c.do(ctx, op, func(q *localstatequery.Client) error {
		// Both now, so that the only message while the copy is taken is the reply:
		// the library keeps the era it was told.
		if err := q.AcquireVolatileTip(); err != nil {
			return err
		}
		if _, err := q.GetCurrentEra(); err != nil {
			return err
		}
		c.tap.start()
		asked := ask(q)
		got := c.tap.stop()
		if cerr := c.usable(); cerr != nil {
			return cerr
		}
		var err error
		if out, err = eraResult(got); err != nil {
			return errors.Join(asked, err)
		}
		return nil
	})
	return out, err
}

// eraResult takes the result out of the messages received: exactly one, which is
// [4, [result]].
func eraResult(got []byte) ([]byte, error) {
	if len(got) > maxReply {
		return nil, errors.New("the reply is too large")
	}
	var msg, wrapped []cbor.RawMessage
	n, err := cbor.Decode(got, &msg)
	if err != nil || n != len(got) || len(msg) != 2 || len(msg[0]) != 1 || msg[0][0] != localstatequery.MessageTypeResult {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("not one reply to a query: %w", err)
	}
	if _, err := cbor.Decode(msg[1], &wrapped); err != nil || len(wrapped) != 1 {
		return nil, errors.New("the result is not in the array of one that a node wraps the results of an era in")
	}
	return wrapped[0], nil
}
