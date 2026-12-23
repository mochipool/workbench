package walletproof

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The answer to a fresh challenge (ADR 0016 decision 5): a peer that wants to
// know that the wallet key is held NOW sends 32 random bytes in a sealed
// envelope, and the answer is a CIP-8 signature over them. The text has its own
// label and is another line than a binding, so neither can stand in for the
// other; it names the network, and both devices, so an answer given to one peer cannot be
// shown to another, nor presented by another device.

// ChallengeLabel is the first word of the statement. Version 2, which did not
// name the network, was never released and is not accepted: taking both would
// let an answer without a network stand where one with it is asked for.
const ChallengeLabel = "spo-wallet-proof-v3"

// Bounds of a challenge.
const (
	// NonceSize is the size of the verifier's random bytes.
	NonceSize = 32
	// MaxChallengePayloadBytes bounds the payload: 315 bytes with the largest
	// network magic, times and a script. With a base address the whole COSE_Sign1 stays below
	// MaxSign1Bytes.
	MaxChallengePayloadBytes = 320
	// DefaultChallengeSeconds, MinChallengeSeconds and MaxChallengeSeconds are how
	// long a challenge may be answered: an hour unless asked otherwise, a day at
	// most. A signature round among several people needs more than minutes.
	DefaultChallengeSeconds int64 = 3600
	MinChallengeSeconds     int64 = 60
	MaxChallengeSeconds     int64 = 24 * 3600
)

// Refusals of a challenge and of its answer.
var (
	// ErrNonce means the nonce is all zero, which no verifier draws.
	ErrNonce = errors.New("walletproof: the nonce of the challenge is zero")
	// ErrNetwork means a challenge names no network.
	ErrNetwork = errors.New("walletproof: a challenge names a network")
	// ErrDevices means the two devices of a challenge are not two devices.
	ErrDevices = errors.New("walletproof: a challenge names two different devices")
	// ErrChallengeWindow means the window of a challenge is out of range.
	ErrChallengeWindow = errors.New("walletproof: the challenge's window is out of range")
	// ErrNotThisChallenge means the signed text is a wallet proof for another
	// challenge, device or wallet than the one asked about.
	ErrNotThisChallenge = errors.New("walletproof: the statement answers another challenge, device or wallet")
)

// Challenge is what a verifier asks: the magic of its network, its random nonce, its own device and the
// device asked, and the window in which the answer counts (unix seconds).
type Challenge struct {
	Network  uint32
	Nonce    [NonceSize]byte
	Verifier party.Fingerprint
	Device   party.Fingerprint
	From     int64
	Until    int64
}

// Validate refuses a challenge no verifier makes.
func (c Challenge) Validate() error {
	switch {
	case c.Network == 0:
		return ErrNetwork
	case c.Nonce == [NonceSize]byte{}:
		return ErrNonce
	case c.Verifier == c.Device || c.Verifier == (party.Fingerprint{}) || c.Device == (party.Fingerprint{}):
		return ErrDevices
	}
	return CheckChallengeWindow(c.From, c.Until)
}

// CheckChallengeWindow is the window rule of a challenge.
func CheckChallengeWindow(from, until int64) error {
	if from < 0 || until < 0 || from > MaxTime || until > MaxTime {
		return fmt.Errorf("%w: %w: %d and %d are not 0 to %d", ErrChallengeWindow, ErrRange, from, until, MaxTime)
	}
	if d := until - from; d < MinChallengeSeconds || d > MaxChallengeSeconds {
		return fmt.Errorf("%w: %d seconds, want %d to %d", ErrChallengeWindow, d, MinChallengeSeconds, MaxChallengeSeconds)
	}
	return nil
}

// OpenAt refuses a time outside the window. The skew is allowed before from
// only: a late answer is refused at until on the verifier's own clock, which set
// it.
func (c Challenge) OpenAt(now int64) error {
	if now < c.From-SkewSeconds {
		return ErrNotYetValid
	}
	if now > c.Until {
		return ErrExpired
	}
	return nil
}

// Credential is the wallet an answer is about: the hash of a payment or stake
// key, or the hash of a script.
type Credential struct {
	Script bool
	Hash   KeyHash
}

// word is how the statement names the kind.
func (c Credential) word() string {
	if c.Script {
		return "script"
	}
	return "key"
}

func (c Credential) String() string { return fmt.Sprintf("%s %x", c.word(), c.Hash[:]) }

// ChallengeStatement is the text a wallet key signs to answer a challenge.
//
//	spo-wallet-proof-v3 network <magic> nonce <64 hex> verifier <40 hex> device <40 hex> wallet key|script <56 hex> from <unix> until <unix>
//
// It is wholly determined by the challenge and the wallet: an external wallet's
// answer needs no stored request, only the same challenge.
type ChallengeStatement struct {
	Challenge Challenge
	Wallet    Credential
}

// Render is the one line. It refuses what ParseChallengeText refuses.
func (s ChallengeStatement) Render() ([]byte, error) {
	if err := s.Challenge.Validate(); err != nil {
		return nil, err
	}
	if s.Wallet.Hash == (KeyHash{}) {
		return nil, fmt.Errorf("%w: no wallet", ErrRange)
	}
	return s.render(), nil
}

func (s ChallengeStatement) render() []byte {
	c := s.Challenge
	out := make([]byte, 0, MaxChallengePayloadBytes)
	out = append(out, ChallengeLabel...)
	out = append(out, " network "...)
	out = strconv.AppendUint(out, uint64(c.Network), 10)
	out = append(out, " nonce "...)
	out = appendHex(out, c.Nonce[:])
	out = append(out, " verifier "...)
	out = appendHex(out, c.Verifier[:])
	out = append(out, " device "...)
	out = appendHex(out, c.Device[:])
	out = append(out, " wallet "...)
	out = append(out, s.Wallet.word()...)
	out = append(out, ' ')
	out = appendHex(out, s.Wallet.Hash[:])
	out = append(out, " from "...)
	out = strconv.AppendInt(out, c.From, 10)
	out = append(out, " until "...)
	return strconv.AppendInt(out, c.Until, 10)
}

// ParseChallengeText accepts only the byte-exact canonical rendering of a
// statement with a valid challenge. A co-signer of a script reads what it is
// asked to sign with it.
func ParseChallengeText(p []byte) (ChallengeStatement, error) {
	f, ok := fieldsWithin(p, 16, MaxChallengePayloadBytes)
	if !ok || f[0] != ChallengeLabel || f[1] != "network" || f[3] != "nonce" || f[5] != "verifier" || f[7] != "device" || f[9] != "wallet" || f[12] != "from" || f[14] != "until" {
		return ChallengeStatement{}, notCanonical("not a wallet proof line")
	}
	var s ChallengeStatement
	c := &s.Challenge
	magic, merr := strconv.ParseUint(f[2], 10, 32)
	c.Network = uint32(magic)
	okn := parseHex(c.Nonce[:], f[4])
	okv := parseHex(c.Verifier[:], f[6])
	okd := parseHex(c.Device[:], f[8])
	okh := parseHex(s.Wallet.Hash[:], f[11])
	s.Wallet.Script = f[10] == "script"
	var okf, oku bool
	c.From, okf = parseTime(f[13])
	c.Until, oku = parseTime(f[15])
	if merr != nil || !okn || !okv || !okd || !okh || !okf || !oku || !bytes.Equal(s.render(), p) {
		return ChallengeStatement{}, notCanonical("does not re-render to itself")
	}
	if _, err := s.Render(); err != nil {
		return ChallengeStatement{}, err
	}
	return s, nil
}

// parseHex reads exactly len(dst) bytes of lower-case hex.
func parseHex(dst []byte, s string) bool {
	if len(s) != 2*len(dst) {
		return false
	}
	for i := range dst {
		hi, ok1 := hexVal(s[2*i])
		lo, ok2 := hexVal(s[2*i+1])
		if !ok1 || !ok2 {
			return false
		}
		dst[i] = hi<<4 | lo
	}
	return true
}

// ParseChallengeStatement is ParseStatement for a COSE_Sign1 that carries a
// ChallengeStatement: the same strict encoding, with the longer payload bound.
func ParseChallengeStatement(b []byte) (Statement, error) {
	return parseStatement(b, MaxChallengePayloadBytes)
}

// VerifiedChallenge is what a successful VerifyChallenge says: this key signed
// this statement. Its fields are unexported and only VerifyChallenge fills them.
type VerifiedChallenge struct {
	ok        bool
	key       KeyHash
	statement ChallengeStatement
	part      AddressPart
}

// Key is the hash of the key that signed.
func (v VerifiedChallenge) Key() KeyHash { return v.key }

// Statement is what was signed.
func (v VerifiedChallenge) Statement() ChallengeStatement { return v.statement }

// AddressPart says which part of the protected-header address named the key.
func (v VerifiedChallenge) AddressPart() AddressPart { return v.part }

// IsZero reports whether v is the zero value, which no verification made.
func (v VerifiedChallenge) IsZero() bool { return !v.ok }

// VerifyChallenge verifies one signature over the statement want, which the
// verifier builds from the challenge it stored itself: the key, the signature
// and the address (checkSigned, as for a binding), then the payload byte for byte
// against want's rendering, then the window at now. When the wallet is a key, the
// signer must be that key. When it is a script, whether the signer counts is the
// script's to say: the caller looks for Key in it.
//
// spec: SPO-Xwalletproof-SEC-101, SPO-Xwalletproof-PRE-101
func VerifyChallenge(st Statement, vkey [32]byte, want ChallengeStatement, now int64) (VerifiedChallenge, error) {
	payload, err := want.Render()
	if err != nil {
		return VerifiedChallenge{}, err
	}
	k, part, err := checkSigned(st, vkey)
	if err != nil {
		return VerifiedChallenge{}, err
	}
	if !bytes.Equal(st.payload, payload) {
		if _, perr := ParseChallengeText(st.payload); perr != nil {
			return VerifiedChallenge{}, perr
		}
		return VerifiedChallenge{}, ErrNotThisChallenge
	}
	if !want.Wallet.Script && k != want.Wallet.Hash {
		return VerifiedChallenge{}, ErrWrongKey
	}
	if err := want.Challenge.OpenAt(now); err != nil {
		return VerifiedChallenge{}, err
	}
	return VerifiedChallenge{ok: true, key: k, statement: want, part: part}, nil
}
