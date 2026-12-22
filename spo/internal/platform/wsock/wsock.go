// Package wsock is the client side of the WebSocket protocol (RFC 6455) that a
// JSON-RPC conversation needs: text messages over one connection, and no
// extension, subprotocol or compression.
//
// The hard parts of a WebSocket are not here. net/http makes the connection: it
// sends the upgrade over HTTP/1.1 with the caller's transport, so the proxy, TLS,
// the headers and the redirect policy are those of every other request, and hands
// the connection over after a 101. What is left is the framing of section 5,
// which is small enough to read and to fuzz; that is why there is no module for
// it (the standard library has none).
//
// What the server sends is not trusted: a frame that breaks the protocol, or a
// message larger than the limit, ends the connection.
package wsock

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // the handshake of RFC 6455, section 1.3; no security rests on it
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"unicode/utf8"
)

// ErrClosed: the server ended the conversation.
var ErrClosed = errors.New("websocket: the server closed the connection")

// ErrTooLarge: a message is larger than the limit of Dial.
var ErrTooLarge = errors.New("websocket: a message exceeds the size limit")

// StatusError is an answer to the upgrade that is not an upgrade.
type StatusError struct {
	Status int
	Body   []byte // its first bytes, as the server sent them
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("websocket: the server did not switch to a WebSocket: HTTP %d", e.Status)
}

const (
	opContinuation = 0x0
	opText         = 0x1
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xa

	maxControl    = 125
	maxErrorBody  = 1 << 10
	handshakeGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// Conn is one conversation. Read is for one goroutine at a time; Write may run
// beside it.
type Conn struct {
	rwc  io.ReadWriteCloser
	br   *bufio.Reader
	max  int64
	stop func() bool

	mu sync.Mutex // guards writes
}

// Dial upgrades a request to u (http or https) and returns the conversation. The
// end of ctx closes it, at any time. header is sent with the request. A message
// longer than max is refused.
func Dial(ctx context.Context, hc *http.Client, u string, header http.Header, max int64) (*Conn, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("websocket: the address is not usable")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	// A client timeout would wrap the body and take its writer away; ctx bounds
	// the conversation instead.
	c := *hc
	c.Timeout = 0
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address
		}
		return nil, fmt.Errorf("websocket: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, &StatusError{Status: resp.StatusCode, Body: b}
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		resp.Body.Close()
		return nil, errors.New("websocket: the transport gives no connection after the upgrade")
	}
	sum := sha1.Sum([]byte(key + handshakeGUID))
	h := resp.Header
	switch {
	case !strings.EqualFold(h.Get("Upgrade"), "websocket"), !hasToken(h.Get("Connection"), "upgrade"),
		h.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]):
		rwc.Close()
		return nil, errors.New("websocket: the server's handshake is not valid")
	case h.Get("Sec-WebSocket-Extensions") != "" || h.Get("Sec-WebSocket-Protocol") != "":
		rwc.Close()
		return nil, errors.New("websocket: the server chose an extension or subprotocol that was not offered")
	}
	w := newConn(rwc, max)
	w.stop = context.AfterFunc(ctx, func() { rwc.Close() })
	return w, nil
}

func newConn(rwc io.ReadWriteCloser, max int64) *Conn {
	return &Conn{rwc: rwc, br: bufio.NewReader(rwc), max: max}
}

func hasToken(list, want string) bool {
	for _, t := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// Close says goodbye and closes the connection. It does not wait for an answer.
func (c *Conn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	_ = c.frame(opClose, []byte{0x03, 0xe8}) // 1000: a normal end
	return c.rwc.Close()
}

// Write sends one text message.
func (c *Conn) Write(msg []byte) error { return c.frame(opText, msg) }

// frame sends one whole frame, masked as section 5.3 asks of a client.
func (c *Conn) frame(op byte, payload []byte) error {
	b := make([]byte, 0, len(payload)+14)
	b = append(b, 0x80|op)
	switch n := len(payload); {
	case n <= maxControl:
		b = append(b, 0x80|byte(n))
	case n <= 0xffff:
		b = binary.BigEndian.AppendUint16(append(b, 0x80|126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 0x80|127), uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	b = append(b, mask[:]...)
	for i, p := range payload {
		b = append(b, p^mask[i&3])
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.rwc.Write(b); err != nil {
		return fmt.Errorf("websocket: write: %w", err)
	}
	return nil
}

// Read returns the next text message, whole. Pings are answered on the way.
// After an error the conversation is over.
func (c *Conn) Read() ([]byte, error) {
	var msg []byte
	started := false
	for {
		fin, op, payload, err := c.next(int64(len(msg)))
		if err != nil {
			return nil, err
		}
		switch op {
		case opPing:
			if err := c.frame(opPong, payload); err != nil {
				return nil, err
			}
			continue
		case opPong:
			continue
		case opClose:
			_ = c.frame(opClose, payload[:min(2, len(payload))])
			return nil, ErrClosed
		case opText:
			if started {
				return nil, errors.New("websocket: a message began inside another")
			}
			started = true
		case opContinuation:
			if !started {
				return nil, errors.New("websocket: a continuation of no message")
			}
		default:
			return nil, fmt.Errorf("websocket: a frame of kind %#x, which is not text", op)
		}
		msg = append(msg, payload...)
		if fin {
			if !utf8.Valid(msg) {
				return nil, errors.New("websocket: a text message is not UTF-8")
			}
			return msg, nil
		}
	}
}

// next reads one frame. have is how much of the message was read already.
func (c *Conn) next(have int64) (fin bool, op byte, payload []byte, err error) {
	fail := func(err error) (bool, byte, []byte, error) {
		return false, 0, nil, fmt.Errorf("websocket: read: %w", err)
	}
	var h [2]byte
	if _, err := io.ReadFull(c.br, h[:]); err != nil {
		return fail(err)
	}
	fin, op = h[0]&0x80 != 0, h[0]&0x0f
	if h[0]&0x70 != 0 {
		return fail(errors.New("reserved bits are set"))
	}
	if h[1]&0x80 != 0 {
		return fail(errors.New("a frame from the server is masked"))
	}
	n := uint64(h[1])
	control := op >= opClose
	if control && (!fin || n > maxControl) {
		return fail(errors.New("a control frame is fragmented or too long"))
	}
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return fail(err)
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return fail(err)
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if !control && (n > uint64(c.max) || int64(n) > c.max-have) {
		return false, 0, nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, c.max)
	}
	// Read as it arrives: the length is the server's claim.
	payload, err = io.ReadAll(io.LimitReader(c.br, int64(n)))
	if err != nil {
		return fail(err)
	}
	if uint64(len(payload)) != n {
		return fail(io.ErrUnexpectedEOF)
	}
	return fin, op, payload, nil
}
