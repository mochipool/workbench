package ownproof

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/peerproof"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Bounds of the record (SPO-Xwalletproof-OUT-097).
const (
	// MaxRecordBytes bounds the stored record; it is checked before it is parsed.
	MaxRecordBytes = 64 << 10
	// MaxNotBefores bounds the devices with a stored not-before.
	MaxNotBefores = 64
	recordVersion = 1
)

// ErrCorrupt: the stored record does not decode strictly, is over a bound, or
// holds a statement that does not verify; nothing is decided from it.
var ErrCorrupt = errors.New("ownproof: the stored wallet proof state is corrupt")

// Binding is this device's current binding, as stored: the bytes and what they
// say.
type Binding struct {
	Statement, Key []byte
	WalletKey      party.WalletKey
	Device         party.Fingerprint
	From, Until    int64
}

// State is this device's stored state (SPO-Xwalletproof-OUT-097).
type State struct {
	Binding  *Binding
	Prepared *proofsign.Prepared
	// NotBefore is the latest revoke not-before this device made, per device, of
	// a record of an earlier version: this version makes no revoke. The entry of
	// this device still keeps the next binding later than its revoke.
	NotBefore map[party.Fingerprint]int64
	// Foreign is a stored binding that verifies, but for another device than
	// this one (a record written before a rotation cleared it): it is not this
	// device's binding, so it is dropped at the next write and shown to the
	// operator until then. ForeignPrepared says the same of a prepared binding
	// request. Neither is ever encoded.
	Foreign         *Binding
	ForeignPrepared bool
}

type recordJSON struct {
	V        int           `json:"v"`
	Binding  *bindingJSON  `json:"binding,omitempty"`
	Prepared *preparedJSON `json:"prepared,omitempty"`
	// Revokes are the revokes an earlier version kept for its relays (removed by
	// ADR 0016). They are accepted unread and never written: the next write drops
	// them (SPO-Xparty-INV-043).
	Revokes   json.RawMessage `json:"revokes,omitempty"`
	NotBefore []notBeforeRec  `json:"not_before,omitempty"`
}

type bindingJSON struct {
	Statement string `json:"statement"`
	COSEKey   string `json:"cose_key"`
}

type preparedJSON struct {
	Kind       uint8  `json:"kind"`
	WalletKey  string `json:"wallet_key"`
	SignFor    string `json:"sign_for"`
	Payload    string `json:"payload"`
	PreparedAt int64  `json:"prepared_at"`
	ExpiresAt  int64  `json:"expires_at"`
	ID         string `json:"id"`
}

type notBeforeRec struct {
	Device string `json:"device"`
	At     int64  `json:"at"`
}

func hx(b []byte) string { return hex.EncodeToString(b) }

// unhx decodes lower-case, even-length hex of min to max bytes, the length
// checked before anything is decoded.
func unhx(s string, minLen, maxLen int) ([]byte, error) {
	if len(s) < 2*minLen || len(s) > 2*maxLen || len(s)%2 != 0 {
		return nil, fmt.Errorf("%w: hex of %d characters, want %d to %d bytes", ErrCorrupt, len(s), minLen, maxLen)
	}
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return nil, fmt.Errorf("%w: hex is not lower-case canonical", ErrCorrupt)
	}
	return b, nil
}

func fixed(dst []byte, s string) error {
	b, err := unhx(s, len(dst), len(dst))
	if err != nil {
		return err
	}
	copy(dst, b)
	return nil
}

// Encode is the stored form of a state.
func Encode(s State) ([]byte, error) {
	j := recordJSON{V: recordVersion}
	if b := s.Binding; b != nil {
		j.Binding = &bindingJSON{Statement: hx(b.Statement), COSEKey: hx(b.Key)}
	}
	if p := s.Prepared; p != nil {
		j.Prepared = &preparedJSON{Kind: uint8(p.Kind), WalletKey: hx(p.WalletKey[:]), SignFor: hx(p.SignFor), Payload: hx(p.Payload),
			PreparedAt: p.PreparedAt, ExpiresAt: p.ExpiresAt, ID: hx(p.ID[:])}
	}
	if len(s.NotBefore) > MaxNotBefores {
		return nil, fmt.Errorf("ownproof: %d not-befores over the bound", len(s.NotBefore))
	}
	devs := make([]party.Fingerprint, 0, len(s.NotBefore))
	for d := range s.NotBefore {
		devs = append(devs, d)
	}
	slices.SortFunc(devs, func(a, b party.Fingerprint) int { return slices.Compare(a[:], b[:]) })
	for _, d := range devs {
		j.NotBefore = append(j.NotBefore, notBeforeRec{Device: hx(d[:]), At: s.NotBefore[d]})
	}
	return json.Marshal(j)
}

// Decode reads the stored record of the device with fingerprint self strictly
// (SPO-Xwalletproof-OUT-097): the size first; strict JSON (no duplicate or unknown
// key, version 1); every count within its bound; hex canonical; the binding
// verifies for self at its own from; the prepared request is well formed (its
// binding hash is checked at import).
func Decode(b []byte, self party.Fingerprint) (State, error) {
	if len(b) > MaxRecordBytes {
		return State{}, fmt.Errorf("%w: %d bytes, at most %d", ErrCorrupt, len(b), MaxRecordBytes)
	}
	var j recordJSON
	if err := ports.UnmarshalStrict(b, &j); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if j.V != recordVersion {
		return State{}, fmt.Errorf("%w: version %d", ErrCorrupt, j.V)
	}
	if len(j.NotBefore) > MaxNotBefores {
		return State{}, fmt.Errorf("%w: %d not-befores, at most %d", ErrCorrupt, len(j.NotBefore), MaxNotBefores)
	}
	var s State
	if jb := j.Binding; jb != nil {
		st, err := unhx(jb.Statement, 1, walletproof.MaxSign1Bytes)
		if err != nil {
			return State{}, err
		}
		key, err := unhx(jb.COSEKey, 1, walletproof.MaxKeyBytes)
		if err != nil {
			return State{}, err
		}
		bd, err := bindingOf(st, key, self)
		switch {
		case err == nil:
			s.Binding = &bd
		default:
			// A binding that verifies for the device it names, another than this
			// one, is a record from before a rotation: dropped with a notice. Anything
			// else is corrupt.
			fd, ferr := foreignBindingOf(st, key, self)
			if ferr != nil {
				return State{}, fmt.Errorf("%w: the binding: %v", ErrCorrupt, err)
			}
			s.Foreign = &fd
		}
	}
	if jp := j.Prepared; jp != nil {
		p, err := preparedOf(*jp)
		if err != nil {
			return State{}, err
		}
		if p.Kind == proofsign.PreparedBindingKind && p.Binding.Device != self {
			s.ForeignPrepared = true // a request for another device: never imported here
		} else {
			s.Prepared = &p
		}
	}
	if len(j.NotBefore) > 0 {
		s.NotBefore = make(map[party.Fingerprint]int64, len(j.NotBefore))
	}
	for _, n := range j.NotBefore {
		var d party.Fingerprint
		if err := fixed(d[:], n.Device); err != nil {
			return State{}, err
		}
		if _, dup := s.NotBefore[d]; dup || n.At < 0 || n.At > walletproof.MaxTime {
			return State{}, fmt.Errorf("%w: a not-before entry", ErrCorrupt)
		}
		s.NotBefore[d] = n.At
	}
	return s, nil
}

// bindingOf verifies a binding for self at its own from (the stored binding may
// have ended since) and returns what it says.
func bindingOf(st, key []byte, self party.Fingerprint) (Binding, error) {
	sm, err := walletproof.ParseStatement(st)
	if err != nil {
		return Binding{}, err
	}
	pb, err := walletproof.ParseBinding(sm.Payload())
	if err != nil {
		return Binding{}, err
	}
	ev, err := peerproof.Verify(st, key, self, pb.From, walletproof.DefaultPolicy(), peerproof.NetworkAny)
	if err != nil {
		return Binding{}, err
	}
	r := ev.Proof
	return Binding{Statement: r.Statement, Key: r.Key, WalletKey: r.WalletKey, Device: r.Device, From: r.From, Until: r.Until}, nil
}

// foreignBindingOf is a stored binding that names another device than self and
// verifies for that device at its own from; any other binding is an error.
func foreignBindingOf(st, key []byte, self party.Fingerprint) (Binding, error) {
	sm, err := walletproof.ParseStatement(st)
	if err != nil {
		return Binding{}, err
	}
	pb, err := walletproof.ParseBinding(sm.Payload())
	if err != nil {
		return Binding{}, err
	}
	if pb.Device == self {
		return Binding{}, errors.New("the binding names this device and does not verify")
	}
	return bindingOf(st, key, pb.Device)
}

func preparedOf(jp preparedJSON) (proofsign.Prepared, error) {
	p := proofsign.Prepared{Kind: proofsign.PreparedKind(jp.Kind), PreparedAt: jp.PreparedAt, ExpiresAt: jp.ExpiresAt}
	if p.Kind != proofsign.PreparedBindingKind && p.Kind != proofsign.PreparedRevokeKind {
		return p, fmt.Errorf("%w: a prepared request of kind %d", ErrCorrupt, jp.Kind)
	}
	if err := errors.Join(fixed(p.WalletKey[:], jp.WalletKey), fixed(p.ID[:], jp.ID)); err != nil {
		return p, fmt.Errorf("%w: the prepared request", ErrCorrupt)
	}
	var err error
	if p.SignFor, err = unhx(jp.SignFor, walletproof.KeyHashSize, walletproof.MaxAddressBytes); err != nil {
		return p, err
	}
	if p.Payload, err = unhx(jp.Payload, 1, walletproof.MaxPayloadBytes); err != nil {
		return p, err
	}
	if p.Kind == proofsign.PreparedBindingKind {
		p.Binding, err = walletproof.ParseBinding(p.Payload)
	} else {
		p.Revoke, err = walletproof.ParseRevoke(p.Payload)
	}
	if err != nil {
		return p, fmt.Errorf("%w: the prepared payload: %v", ErrCorrupt, err)
	}
	return p, nil
}
