package peertunnel

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"sync"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// dialInfo separates the dial keys from every other use of the node key.
const dialInfo = "spo/peerlink/dial/v1"

// deriveDial is the private node key a device dials the peer with listen key
// peer under: HKDF-SHA256 over the device's own node private key, with the
// peer's listen key in the info. The caller clears the result.
func deriveDial(node []byte, peer party.NodeKey) (k [32]byte, err error) {
	if len(node) != len(k) {
		return k, errors.New("peer tunnel: a node key is 32 bytes")
	}
	if peer == (party.NodeKey{}) {
		return k, errors.New("peer tunnel: the peer has no node key")
	}
	out, err := hkdf.Key(sha256.New, node, nil, dialInfo+string(peer[:]), len(k))
	if err != nil {
		return k, err
	}
	copy(k[:], out)
	clear(out)
	return k, nil
}

// live is the node keys that an engine of this process holds. Two engines with
// one key displace each other at the DERP server, silently, so a second one is
// refused here (SPO-Xpeerlink-INV-205, SPO-Xpeerlink-INV-203).
var live = struct {
	sync.Mutex
	keys map[party.NodeKey]bool
}{keys: map[party.NodeKey]bool{}}

// ErrKeyLive: an engine with that node key runs in this process, or did not stop.
var ErrKeyLive = errors.New("a tunnel under this node key is already running")

// Claim takes a node key for one engine. release gives it back, once the engine
// has stopped; it may be called more than once. Every engine of the program
// claims its key, those of `spo party serve` and `spo party connect` included.
func Claim(k party.NodeKey) (release func(), err error) {
	live.Lock()
	defer live.Unlock()
	if live.keys[k] {
		return nil, ErrKeyLive
	}
	live.keys[k] = true
	return sync.OnceFunc(func() {
		live.Lock()
		delete(live.keys, k)
		live.Unlock()
	}), nil
}
