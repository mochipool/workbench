// Package walletprooftest makes throwaway wallet keys, device keys and the
// wallet-signed statements of package walletproof, for tests.
package walletprooftest

import (
	"crypto/ed25519"
	"fmt"
	"strconv"
	"sync"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
)

// Wallet is a software wallet key for tests: it signs binding and revoke
// statements the way the software signing path does (CIP-8, the payload
// embedded and not hashed, protected header {1: -8, "address": K}), with a
// deterministic seed. It is a throwaway key, never a real one.
type Wallet struct {
	priv ed25519.PrivateKey
	pub  [32]byte
	// Key is the wallet key hash K, Blake2b-224 of the verification key.
	Key walletproof.KeyHash
}

// NewWallet derives a wallet from one byte.
func NewWallet(n byte) *Wallet {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = n + byte(i)*3
	}
	w := &Wallet{priv: ed25519.NewKeyFromSeed(seed)}
	copy(w.pub[:], w.priv.Public().(ed25519.PublicKey))
	h, _ := blake2b.New(28, nil)
	h.Write(w.pub[:])
	copy(w.Key[:], h.Sum(nil))
	return w
}

type deviceKeys struct {
	ed party.Ed25519Public
	x  party.X25519Public
	fp party.Fingerprint
}

var devices sync.Map // byte -> deviceKeys

func deviceOf(n byte) deviceKeys {
	if v, ok := devices.Load(n); ok {
		return v.(deviceKeys)
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0xd0 ^ n + byte(i)*5
	}
	var k deviceKeys
	copy(k.ed[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	for i := range k.x {
		k.x[i] = n + byte(i)*7 + 1
	}
	k.fp = party.FingerprintOf(k.ed, k.x)
	devices.Store(n, k)
	return k
}

// Device is the fingerprint of a device made from one byte.
func Device(n byte) party.Fingerprint { return deviceOf(n).fp }

// DeviceKeysOf are the two public keys of Device(n): their fingerprint is
// Device(n).
func DeviceKeysOf(n byte) (party.Ed25519Public, party.X25519Public) {
	k := deviceOf(n)
	return k.ed, k.x
}

func head(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 256:
		return []byte{m | 24, byte(n)}
	default:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	}
}

func bstr(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }

// protectedFlipped is the protected header with its two keys in the other order.
func (w *Wallet) protected(flip bool) []byte { return w.protectedAt(w.Key[:], flip) }

func (w *Wallet) protectedAt(addr []byte, flip bool) []byte {
	alg := []byte{0x01, 0x27}
	adr := append(append([]byte{0x67}, "address"...), bstr(addr)...)
	if flip {
		return append([]byte{0xa2}, append(adr, alg...)...)
	}
	return append([]byte{0xa2}, append(alg, adr...)...)
}

// EnterpriseAddress is the 29-byte enterprise address of the wallet key on the
// network id given (0 for a test network, 1 for mainnet).
func (w *Wallet) EnterpriseAddress(network byte) []byte {
	return append([]byte{0x60 | network&0x0f}, w.Key[:]...)
}

// BindingStatementAt signs a binding of device from..until whose protected
// header carries addr (a form an external CIP-30 wallet writes) instead of the
// bare key hash.
func (w *Wallet) BindingStatementAt(addr []byte, device party.Fingerprint, from, until int64) Statements {
	p := []byte(fmt.Sprintf("spo-relay-binding-v1 device %x from %s until %s", device[:], strconv.FormatInt(from, 10), strconv.FormatInt(until, 10)))
	return Statements{Sign1: w.sign1(w.protectedAt(addr, false), p), COSEKey: w.COSEKey()}
}

// Sign1 signs payload and returns the COSE_Sign1 bytes. With flip the protected
// header has its keys in the other order: another valid signature over the same
// statement (the same StatementID, another full hash).
func (w *Wallet) Sign1(payload []byte, flip bool) []byte {
	return w.sign1(w.protected(flip), payload)
}

// Sign1At is Sign1 with addr in the protected header.
func (w *Wallet) Sign1At(addr, payload []byte) []byte {
	return w.sign1(w.protectedAt(addr, false), payload)
}

func (w *Wallet) sign1(prot, payload []byte) []byte {
	sigStruct := []byte{0x84, 0x6a}
	sigStruct = append(sigStruct, "Signature1"...)
	sigStruct = append(sigStruct, bstr(prot)...)
	sigStruct = append(sigStruct, 0x40)
	sigStruct = append(sigStruct, bstr(payload)...)
	sig := ed25519.Sign(w.priv, sigStruct)
	out := []byte{0x84}
	out = append(out, bstr(prot)...)
	out = append(out, 0xa1, 0x66)
	out = append(out, "hashed"...)
	out = append(out, 0xf4)
	out = append(out, bstr(payload)...)
	return append(out, bstr(sig)...)
}

// COSEKey is the COSE_Key of the verification key, as cose.EncodeKey writes it.
func (w *Wallet) COSEKey() []byte {
	out := []byte{0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21}
	return append(out, bstr(w.pub[:])...)
}

// Statements is a wallet-signed statement with its COSE_Key.
type Statements struct {
	Sign1, COSEKey []byte
}

// BindingStatement signs a binding of device from..until.
func (w *Wallet) BindingStatement(device party.Fingerprint, from, until int64, flip bool) Statements {
	p := []byte(fmt.Sprintf("spo-relay-binding-v1 device %x from %s until %s", device[:], strconv.FormatInt(from, 10), strconv.FormatInt(until, 10)))
	return Statements{Sign1: w.Sign1(p, flip), COSEKey: w.COSEKey()}
}

// RevokeStatement signs a revoke of device (all when all is true).
func (w *Wallet) RevokeStatement(device party.Fingerprint, all bool, notBefore int64) Statements {
	d := fmt.Sprintf("%x", device[:])
	if all {
		d = "all"
	}
	p := []byte(fmt.Sprintf("spo-relay-revoke-v1 device %s not-before %d", d, notBefore))
	return Statements{Sign1: w.Sign1(p, false), COSEKey: w.COSEKey()}
}

// ChallengeAnswer signs the statement s with the bare key hash in the header.
// The payload is rendered by the package under test; the golden text of
// TestChallengeTextIsPinned holds it to the specification.
func (w *Wallet) ChallengeAnswer(s walletproof.ChallengeStatement) Statements {
	p, err := s.Render()
	if err != nil {
		panic(err)
	}
	return Statements{Sign1: w.Sign1(p, false), COSEKey: w.COSEKey()}
}
