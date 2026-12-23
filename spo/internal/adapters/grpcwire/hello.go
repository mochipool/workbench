package grpcwire

import (
	"errors"
	"io"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/mochipool/workbench/spo/internal/adapters/grpcwire/hellov1"
)

const (
	// preface opens a connection. It starts with a byte that neither of the older
	// protocols could start with, so each side knows the other for what it is.
	preface = "SPO-HELLO/1\n"
	// MaxHello bounds the sealed hello: it comes from a peer that has proved only a
	// tunnel key.
	MaxHello = 8 << 10
	// maxService bounds the name in a hello.
	maxService = 64
)

var (
	// ErrOldPeer: the peer speaks the protocol from before ADR 0018.
	ErrOldPeer = errors.New("the peer runs an older version of spo, which speaks another protocol: both need the new version, so update spo there")
	// ErrOtherService: the peer speaks this hello and wants something else.
	ErrOtherService = errors.New("the peer speaks another version of the protocol than this one: both devices need the same version of spo")
	// ErrNoHello: what arrived is no hello of any version.
	ErrNoHello = errors.New("the peer did not begin with a hello")
)

// WriteHello says hello for a service. sealed goes as it is.
func WriteHello(w io.Writer, service string, sealed []byte) error {
	if len(sealed) == 0 || len(sealed) > MaxHello {
		return ErrMessage
	}
	return WriteDelimited(w, preface, &hellov1.Hello{Service: service, Sealed: sealed})
}

// ReadHello reads a hello for the service and nothing beyond it. Every length is
// checked before anything of that length is kept.
//
// spec: SPO-Xpeerlink-SEC-902, SPO-Xpeerlink-SEC-907
func ReadHello(r io.Reader, service string) ([]byte, error) {
	var p [len(preface)]byte
	if _, err := io.ReadFull(r, p[:1]); err != nil {
		return nil, err
	}
	switch p[0] { // the type of its first frame; the top byte of the length of one
	case 1, 0:
		return nil, ErrOldPeer
	case preface[0]:
	default:
		return nil, ErrNoHello
	}
	if _, err := io.ReadFull(r, p[1:]); err != nil {
		return nil, err
	}
	if string(p[:]) != preface {
		if string(p[:len("SPO-HELLO/")]) == "SPO-HELLO/" {
			return nil, ErrOtherService
		}
		return nil, ErrNoHello
	}
	var h hellov1.Hello
	if err := ReadDelimited(r, MaxHello+maxService+16, &h); err != nil {
		return nil, err
	}
	if h.Service != service {
		return nil, ErrOtherService
	}
	if len(h.Sealed) == 0 || len(h.Sealed) > MaxHello {
		return nil, ErrMessage
	}
	return h.Sealed, nil
}

// WriteDelimited writes first and one message with its length before it, in one
// Write.
func WriteDelimited(w io.Writer, first string, m proto.Message) error {
	b, err := proto.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(protowire.AppendVarint([]byte(first), uint64(len(b))), b...))
	return err
}

// ReadDelimited reads a message that WriteDelimited wrote, of at most limit bytes,
// and not a byte more.
func ReadDelimited(r io.Reader, limit int, m proto.Message) error {
	var head []byte
	n := uint64(0)
	for {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		head = append(head, b[0])
		if b[0] < 0x80 {
			v, k := protowire.ConsumeVarint(head)
			if k != len(head) || v > uint64(limit) {
				return ErrMessage
			}
			n = v
			break
		}
		if len(head) == 3 { // no limit here needs more
			return ErrMessage
		}
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return Decode(body, m)
}
