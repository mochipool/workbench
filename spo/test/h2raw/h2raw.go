// Package h2raw writes HTTP/2 by hand, for the tests of a gRPC server that a hostile
// peer talks to: a gRPC client library does not send what these tests need.
package h2raw

import (
	"encoding/binary"
	"io"
	"strings"
)

// The frame types and flags that the tests use (RFC 9113 section 6).
const (
	Data, Headers, RST, Settings, Ping, WindowUpdate byte = 0, 1, 3, 4, 6, 8

	EndStream, EndHeaders byte = 1, 4
)

// Preface opens a client's connection, with empty settings behind it.
func Preface() []byte {
	return append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), Frame(Settings, 0, 0, nil)...)
}

func Frame(typ, flags byte, stream uint32, payload []byte) []byte {
	n := len(payload)
	b := []byte{byte(n >> 16), byte(n >> 8), byte(n), typ, flags}
	return append(binary.BigEndian.AppendUint32(b, stream), payload...)
}

func text(b []byte, s string) []byte { // a string of HPACK, not Huffman coded
	n := len(s)
	if n < 127 {
		b = append(b, byte(n))
	} else {
		b = append(b, 127)
		for n -= 127; n >= 128; n >>= 7 {
			b = append(b, byte(n)|0x80)
		}
		b = append(b, byte(n))
	}
	return append(b, s...)
}

// Call opens a gRPC call: the headers of the method, with a deadline of a minute
// unless extra has its own grpc-timeout ("" for none), and name, value pairs more.
func Call(stream uint32, method string, extra ...string) []byte {
	h := []string{":method", "POST", ":scheme", "http", ":path", method, ":authority", "peer", "content-type", "application/grpc", "te", "trailers"}
	timeout := []string{"grpc-timeout", "1M"}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i] == "grpc-timeout" {
			timeout = nil
			if extra[i+1] == "" {
				continue
			}
		}
		h = append(h, extra[i], extra[i+1])
	}
	var b []byte
	for h = append(h, timeout...); len(h) > 0; h = h[2:] {
		b = text(text(append(b, 0), strings.ToLower(h[0])), h[1])
	}
	return Frame(Headers, EndHeaders, stream, b)
}

// Refusal ends a call as a server does that says no: the headers alone.
func Refusal(stream uint32, code, message string) []byte {
	b := []byte{0x88} // :status 200
	for _, h := range [][2]string{{"content-type", "application/grpc"}, {"grpc-status", code}, {"grpc-message", message}} {
		b = text(text(append(b, 0), h[0]), h[1])
	}
	return Frame(Headers, EndHeaders|EndStream, stream, b)
}

// Message is one gRPC message in DATA frames.
func Message(stream uint32, msg []byte) []byte { return Prefixed(stream, 0, uint32(len(msg)), msg) }

// Prefixed is what Message sends with a compression flag and a length of the test's.
func Prefixed(stream uint32, flag byte, length uint32, msg []byte) (out []byte) {
	b := append(binary.BigEndian.AppendUint32([]byte{flag}, length), msg...)
	for len(b) > 0 {
		n := min(len(b), 16<<10)
		out = append(out, Frame(Data, 0, stream, b[:n])...)
		b = b[n:]
	}
	return out
}

// Read is the next frame.
func Read(r io.Reader) (typ, flags byte, stream uint32, payload []byte, err error) {
	var h [9]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	payload = make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
	_, err = io.ReadFull(r, payload)
	return h[3], h[4], binary.BigEndian.Uint32(h[5:]) & (1<<31 - 1), payload, err
}
