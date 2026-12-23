package peertunnel

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"sync"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// dialInfo separates the dial keys from every other use of the node keys.
const dialInfo = "spo/peerlink/dial/v2"

// deriveDial is the private node key under which one of two devices dials the
// other: HKDF-SHA256 over the X25519 secret that only the two of them can
// compute from their node keys, with the info, then the dialler's listen key,
// then the listener's. With fromPeer false this device (node) is the dialler and
// peer the listener; with fromPeer true it is the other way round, which is how
// a device knows whom to admit from the peer's identity document alone, without
// having been told (a card that is not sealed to it).
//
// The listener can compute the key its peer dials it under. That lets it dial
// itself under that name, and nothing else: a key is admitted only by the device
// it was derived for, and the Hello is signed by the party's identity
// (SPO-Xpeerlink-SEC-202). The caller clears the result.
func deriveDial(node []byte, peer party.NodeKey, fromPeer bool) (k [32]byte, err error) {
	if len(node) != len(k) {
		return k, errors.New("peer tunnel: a node key is 32 bytes")
	}
	if peer == (party.NodeKey{}) {
		return k, errors.New("peer tunnel: the peer has no node key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(node)
	if err != nil {
		return k, errors.New("peer tunnel: not a node key")
	}
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	if err != nil {
		return k, errors.New("peer tunnel: not a node key")
	}
	shared, err := priv.ECDH(pub) // refuses a key of low order
	if err != nil {
		return k, errors.New("peer tunnel: the peer's node key is not usable")
	}
	defer clear(shared)
	own := priv.PublicKey().Bytes()
	info := dialInfo + string(own) + string(peer[:])
	if fromPeer {
		info = dialInfo + string(peer[:]) + string(own)
	}
	out, err := hkdf.Key(sha256.New, shared, nil, info, len(k))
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
