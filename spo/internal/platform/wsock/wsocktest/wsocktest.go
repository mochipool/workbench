// Package wsocktest is the server side of a WebSocket for tests: whole text
// messages, no fragments. Nothing outside _test.go files imports it.
package wsocktest

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
)

// Conn is a conversation with a client under test.
type Conn struct {
	c  net.Conn
	rw *bufio.ReadWriter
}

// Asked reports that a request wants a WebSocket.
func Asked(r *http.Request) bool { return r.Header.Get("Upgrade") == "websocket" }

// Upgrade answers the request with a 101 and takes the connection over.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	w.Header().Set("Connection", "Upgrade")
	w.Header().Set("Upgrade", "websocket")
	w.Header().Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(sum[:]))
	w.WriteHeader(http.StatusSwitchingProtocols)
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return nil, err
	}
	return &Conn{c, rw}, nil
}

// Read returns the client's next text message; io.EOF is its goodbye.
func (c *Conn) Read() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(c.rw, h[:]); err != nil {
		return nil, err
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(c.rw, b[:]); err != nil {
			return nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		return nil, errors.New("wsocktest: a message too long for a test")
	}
	b := make([]byte, 4+n)
	if _, err := io.ReadFull(c.rw, b); err != nil {
		return nil, err
	}
	for i := range b[4:] {
		b[4+i] ^= b[i&3]
	}
	if h[0] == 0x88 {
		return nil, io.EOF
	}
	if h[0] != 0x81 || h[1]&0x80 == 0 {
		return nil, errors.New("wsocktest: not a whole, masked text message")
	}
	return b[4:], nil
}

// Write sends one text message.
func (c *Conn) Write(msg []byte) error {
	b := []byte{0x81, byte(len(msg))}
	if len(msg) > 125 {
		b = binary.BigEndian.AppendUint16([]byte{0x81, 126}, uint16(len(msg)))
	}
	_, err := c.c.Write(append(b, msg...))
	return err
}

// Close ends the connection.
func (c *Conn) Close() error { return c.c.Close() }
