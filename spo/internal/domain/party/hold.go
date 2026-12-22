package party

import (
	"bytes"
	"time"
)

// The messages between a holder peer and the two parties it holds mail for
// (ADR 0017; SPO-Xmail-IF-030 to IF-033). What they mean is domain/mail's.

const (
	// MaxHoldPeers bounds each list of a HoldTerms.
	MaxHoldPeers = 64
	// MaxHeldEnvelopeBytes bounds an envelope that is given to a holder. It leaves
	// room in MaxEnvelopeBytes for the envelope around it.
	MaxHeldEnvelopeBytes = 256 << 10
	// HoldWrapLifetime is how long a HoldCarry or a HoldHandover may live: each is
	// made when it is sent.
	HoldWrapLifetime = time.Hour
)

// HoldTerms is the sender's whole word to the recipient on holding mail.
// [serial, may, holds]. May: the peers whose mail with the sender the recipient
// may hold. Holds: the peers whose mail with the recipient the sender holds. The
// higher serial is the newer. Both lists are in strictly ascending order.
type HoldTerms struct {
	Serial     uint64
	May, Holds []Fingerprint
}

func (HoldTerms) Type() Type { return TypeHoldTerms }
func (m HoldTerms) Validate() error {
	for _, l := range [][]Fingerprint{m.May, m.Holds} {
		if len(l) > MaxHoldPeers {
			return bad("hold terms for %d peers, at most %d", len(l), MaxHoldPeers)
		}
		for i := range l {
			if i > 0 && bytes.Compare(l[i-1][:], l[i][:]) >= 0 {
				return bad("hold terms out of order")
			}
		}
	}
	return nil
}

// HoldCarry gives a holder a sealed envelope for another party, to keep until
// a unix time. [for, until, envelope].
type HoldCarry struct {
	For      Fingerprint
	Until    int64
	Envelope []byte
}

func (HoldCarry) Type() Type { return TypeHoldCarry }
func (m HoldCarry) Validate() error {
	if m.Until <= 0 {
		return bad("an envelope to hold with no end")
	}
	return checkHeld(m.For, m.Envelope)
}

// HoldAnswer is the holder's word on the envelope with that SHA-256: it holds it,
// or it has no room now. [hash, held].
type HoldAnswer struct {
	Hash [32]byte
	Held bool
}

func (HoldAnswer) Type() Type      { return TypeHoldAnswer }
func (HoldAnswer) Validate() error { return nil }

// HoldHandover is an envelope that the sender held for the recipient, with the
// party that gave it. [from, envelope].
type HoldHandover struct {
	From     Fingerprint
	Envelope []byte
}

func (HoldHandover) Type() Type        { return TypeHoldHandover }
func (m HoldHandover) Validate() error { return checkHeld(m.From, m.Envelope) }

// HoldReceipt says that the sender's device is done with a message of the
// recipient that a holder handed over: it took it, or refused it for good. [id].
type HoldReceipt struct{ Message MessageID }

func (HoldReceipt) Type() Type { return TypeHoldReceipt }
func (m HoldReceipt) Validate() error {
	if m.Message == (MessageID{}) {
		return bad("a receipt for no message")
	}
	return nil
}

func checkHeld(fp Fingerprint, env []byte) error {
	if fp == (Fingerprint{}) {
		return bad("a held envelope of no party")
	}
	if len(env) == 0 || len(env) > MaxHeldEnvelopeBytes {
		return bad("a held envelope of %d bytes, want 1 to %d", len(env), MaxHeldEnvelopeBytes)
	}
	return nil
}
