package envelope

import (
	"bytes"
	"fmt"
	"math"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// Wire forms of the message bodies, each a CBOR array in the order of the
// table in spec/extensions/Xparty.md.

type signingRequestWire struct {
	_          struct{} `cbor:",toarray"`
	Collection []byte
	Slot       uint16
	KeyRole    string
	KeyHash    []byte
	Operation  string
	TxBody     []byte
	BodyHash   []byte
	TTLSlot    uint64
	Magic      uint32
	Purpose    string
	AuxData    []byte
}

type signingResponseWire struct {
	_          struct{} `cbor:",toarray"`
	Collection []byte
	Slot       uint16
	Request    []byte
	Witness    []byte
}

type signingRefusalWire struct {
	_          struct{} `cbor:",toarray"`
	Collection []byte
	Slot       uint16
	Request    []byte
	Reason     uint8
}

type collectionClosedWire struct {
	_          struct{} `cbor:",toarray"`
	Collection []byte
	Outcome    string
	TxID       []byte
}

type inviteWire struct {
	_       struct{} `cbor:",toarray"`
	Address string
	Node    []byte
}

type helloWire struct {
	_ struct{} `cbor:",toarray"`
}

type attachmentWire struct {
	_    struct{} `cbor:",toarray"`
	Name string
	Data []byte
}

type bundleWire struct {
	_            struct{} `cbor:",toarray"`
	Snapshot     []byte
	Transactions [][]byte
	Attachments  []attachmentWire
}

type proofChallengeWire struct {
	_     struct{} `cbor:",toarray"`
	Nonce []byte
	From  uint64
	Until uint64
}

type proofSignatureWire struct {
	_         struct{} `cbor:",toarray"`
	Statement []byte
	Key       []byte
}

type proofAnswerWire struct {
	_          struct{} `cbor:",toarray"`
	Nonce      []byte
	IsScript   bool
	Wallet     []byte
	Address    []byte
	Language   uint8
	Script     []byte
	Claim      uint8
	Signatures []proofSignatureWire
}

type linkCardWire struct {
	_       struct{} `cbor:",toarray"`
	Address string
	Node    []byte
	Dial    []byte
}

type linkHelloWire struct {
	_        struct{} `cbor:",toarray"`
	Listener bool
	Dial     []byte
	Listen   []byte
	Answers  []byte
}

type noteWire struct {
	_    struct{} `cbor:",toarray"`
	Text string
}

// walletStatementWire is the body of a WalletBinding and of a WalletRevoke.
type walletStatementWire struct {
	_         struct{} `cbor:",toarray"`
	Statement []byte
	Key       []byte
}

type deviceRevokeWire struct {
	_         struct{} `cbor:",toarray"`
	NotBefore uint64
	Signature []byte
}

type proofRenewalWire struct {
	_     struct{} `cbor:",toarray"`
	Until uint64
}

type holdTermsWire struct {
	_      struct{} `cbor:",toarray"`
	Serial uint64
	May    [][]byte
	Holds  [][]byte
}

type holdCarryWire struct {
	_        struct{} `cbor:",toarray"`
	For      []byte
	Until    uint64
	Envelope []byte
}

type holdAnswerWire struct {
	_    struct{} `cbor:",toarray"`
	Hash []byte
	Held bool
}

type holdHandoverWire struct {
	_        struct{} `cbor:",toarray"`
	From     []byte
	Envelope []byte
}

type holdReceiptWire struct {
	_       struct{} `cbor:",toarray"`
	Message []byte
}

func fpList(l []party.Fingerprint) (out [][]byte) {
	for _, f := range l {
		out = append(out, bytes.Clone(f[:]))
	}
	return out
}

func fpsOf(l [][]byte) (out []party.Fingerprint, err error) {
	for _, b := range l {
		var f party.Fingerprint
		if err := fixed(f[:], b); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// encodeBody validates and encodes a body.
func encodeBody(b party.Body) ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	switch m := b.(type) {
	case party.SigningRequest:
		return marshal(signingRequestWire{Collection: m.Collection[:], Slot: uint16(m.Slot), KeyRole: string(m.KeyRole),
			KeyHash: m.KeyHash[:], Operation: m.Operation, TxBody: m.TxBody, BodyHash: m.BodyHash[:], TTLSlot: m.TTLSlot,
			Magic: m.NetworkMagic, Purpose: m.Purpose, AuxData: m.AuxData})
	case party.SigningResponse:
		return marshal(signingResponseWire{Collection: m.Collection[:], Slot: uint16(m.Slot), Request: m.Request[:], Witness: m.Witness})
	case party.SigningRefusal:
		return marshal(signingRefusalWire{Collection: m.Collection[:], Slot: uint16(m.Slot), Request: m.Request[:], Reason: uint8(m.Reason)})
	case party.CollectionClosed:
		if m.Outcome == party.OutcomeWithdrawn {
			return marshal(collectionClosedWire{Collection: m.Collection[:], Outcome: string(m.Outcome), TxID: m.Request[:]})
		}
		return marshal(collectionClosedWire{Collection: m.Collection[:], Outcome: string(m.Outcome), TxID: m.TxID})
	case party.Invite:
		return marshal(inviteWire{Address: m.Address, Node: m.Node[:]})
	case party.Hello:
		return marshal(helloWire{})
	case party.LinkCard:
		return marshal(linkCardWire{Address: m.Address, Node: m.Node[:], Dial: m.Dial[:]})
	case party.LinkHello:
		return marshal(linkHelloWire{Listener: m.Listener, Dial: m.Dial[:], Listen: m.Listen[:], Answers: m.Answers[:]})
	case party.RotationAnnouncement:
		return marshal(rotationAnnouncementWire{Statement: m.Statement})
	case party.ProofChallenge:
		return marshal(proofChallengeWire{Nonce: m.Nonce[:], From: uint64(m.From), Until: uint64(m.Until)})
	case party.ProofAnswer:
		w := proofAnswerWire{Nonce: m.Nonce[:], IsScript: m.IsScript, Wallet: m.Wallet[:], Address: m.Address,
			Language: m.Language, Script: m.Script, Claim: uint8(m.Claim)}
		for _, g := range m.Signatures {
			w.Signatures = append(w.Signatures, proofSignatureWire{Statement: g.Statement, Key: g.Key})
		}
		return marshal(w)
	case party.Note:
		return marshal(noteWire{Text: m.Text})
	case party.WalletBinding:
		return marshal(walletStatementWire{Statement: m.Statement, Key: m.Key})
	case party.WalletRevoke:
		return marshal(walletStatementWire{Statement: m.Statement, Key: m.Key})
	case party.DeviceRevoke:
		return marshal(deviceRevokeWire{NotBefore: uint64(m.NotBefore), Signature: m.Signature[:]})
	case party.ProofRenewal:
		return marshal(proofRenewalWire{Until: uint64(m.Until)})
	case party.HoldTerms:
		return marshal(holdTermsWire{Serial: m.Serial, May: fpList(m.May), Holds: fpList(m.Holds)})
	case party.HoldCarry:
		return marshal(holdCarryWire{For: m.For[:], Until: uint64(m.Until), Envelope: m.Envelope})
	case party.HoldAnswer:
		return marshal(holdAnswerWire{Hash: m.Hash[:], Held: m.Held})
	case party.HoldHandover:
		return marshal(holdHandoverWire{From: m.From[:], Envelope: m.Envelope})
	case party.HoldReceipt:
		return marshal(holdReceiptWire{Message: m.Message[:]})
	case party.Bundle:
		w := bundleWire{Snapshot: m.Snapshot, Transactions: m.Transactions}
		for _, a := range m.Attachments {
			w.Attachments = append(w.Attachments, attachmentWire{Name: a.Name, Data: a.Data})
		}
		return marshal(w)
	}
	return nil, fmt.Errorf("%w: unsupported body type %T", ErrMalformed, b)
}

// ErrUnknownType: the payload names a message type we do not define.
var ErrUnknownType = fmt.Errorf("%w: unknown message type", ErrMalformed)

// decodeBody decodes and validates the body of a message of type t.
func decodeBody(t party.Type, raw []byte) (party.Body, error) {
	var body party.Body
	var err error
	switch t {
	case party.TypeSigningRequest:
		var w signingRequestWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.SigningRequest{Slot: party.SlotID(w.Slot), KeyRole: custody.Role(w.KeyRole), Operation: w.Operation,
			TxBody: w.TxBody, TTLSlot: w.TTLSlot, NetworkMagic: w.Magic, Purpose: w.Purpose, AuxData: w.AuxData}
		if err = firstErr(fixed(m.Collection[:], w.Collection), fixed(m.KeyHash[:], w.KeyHash), fixed(m.BodyHash[:], w.BodyHash)); err != nil {
			return nil, err
		}
		body = m
	case party.TypeSigningResponse:
		var w signingResponseWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.SigningResponse{Slot: party.SlotID(w.Slot), Witness: w.Witness}
		if err = firstErr(fixed(m.Collection[:], w.Collection), fixed(m.Request[:], w.Request)); err != nil {
			return nil, err
		}
		body = m
	case party.TypeSigningRefusal:
		var w signingRefusalWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.SigningRefusal{Slot: party.SlotID(w.Slot), Reason: party.RefusalReason(w.Reason)}
		if err = firstErr(fixed(m.Collection[:], w.Collection), fixed(m.Request[:], w.Request)); err != nil {
			return nil, err
		}
		body = m
	case party.TypeCollectionClosed:
		var w collectionClosedWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.CollectionClosed{Outcome: party.Outcome(w.Outcome), TxID: w.TxID}
		if m.Outcome == party.OutcomeWithdrawn {
			if err = fixed(m.Request[:], w.TxID); err != nil {
				return nil, err
			}
			m.TxID = nil
		}
		if err = fixed(m.Collection[:], w.Collection); err != nil {
			return nil, err
		}
		body = m
	case party.TypeInvite:
		var w inviteWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.Invite{Address: w.Address}
		if err = fixed(m.Node[:], w.Node); err != nil {
			return nil, err
		}
		body = m
	case party.TypeHello:
		var w helloWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		body = party.Hello{}
	case party.TypeLinkCard:
		var w linkCardWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.LinkCard{Address: w.Address}
		if err = firstErr(fixed(m.Node[:], w.Node), fixed(m.Dial[:], w.Dial)); err != nil {
			return nil, err
		}
		body = m
	case party.TypeLinkHello:
		var w linkHelloWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.LinkHello{Listener: w.Listener}
		if err = firstErr(fixed(m.Dial[:], w.Dial), fixed(m.Listen[:], w.Listen), fixed(m.Answers[:], w.Answers)); err != nil {
			return nil, err
		}
		body = m
	case party.TypeRotation:
		var w rotationAnnouncementWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		body = party.RotationAnnouncement{Statement: w.Statement}
	case party.TypeProofChallenge:
		var w proofChallengeWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		if w.From > math.MaxInt64 || w.Until > math.MaxInt64 {
			return nil, fmt.Errorf("%w: time out of range", ErrMalformed)
		}
		m := party.ProofChallenge{From: int64(w.From), Until: int64(w.Until)}
		if err = fixed(m.Nonce[:], w.Nonce); err != nil {
			return nil, err
		}
		body = m
	case party.TypeProofAnswer:
		var w proofAnswerWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.ProofAnswer{IsScript: w.IsScript, Address: w.Address, Language: w.Language, Script: w.Script, Claim: party.KeyClaim(w.Claim)}
		if err = firstErr(fixed(m.Nonce[:], w.Nonce), fixed(m.Wallet[:], w.Wallet)); err != nil {
			return nil, err
		}
		for _, g := range w.Signatures {
			m.Signatures = append(m.Signatures, party.ProofSignature{Statement: g.Statement, Key: g.Key})
		}
		body = m
	case party.TypeNote:
		var w noteWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		body = party.Note{Text: w.Text}
	case party.TypeWalletBinding, party.TypeWalletRevoke:
		var w walletStatementWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		if t == party.TypeWalletBinding {
			body = party.WalletBinding{Statement: w.Statement, Key: w.Key}
		} else {
			body = party.WalletRevoke{Statement: w.Statement, Key: w.Key}
		}
	case party.TypeDeviceRevoke:
		var w deviceRevokeWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		if w.NotBefore > math.MaxInt64 {
			return nil, fmt.Errorf("%w: time out of range", ErrMalformed)
		}
		m := party.DeviceRevoke{NotBefore: int64(w.NotBefore)}
		if err = fixed(m.Signature[:], w.Signature); err != nil {
			return nil, err
		}
		body = m
	case party.TypeProofRenewal:
		var w proofRenewalWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		if w.Until > math.MaxInt64 {
			return nil, fmt.Errorf("%w: time out of range", ErrMalformed)
		}
		body = party.ProofRenewal{Until: int64(w.Until)}
	case party.TypeHoldTerms:
		var w holdTermsWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.HoldTerms{Serial: w.Serial}
		if m.May, err = fpsOf(w.May); err != nil {
			return nil, err
		}
		if m.Holds, err = fpsOf(w.Holds); err != nil {
			return nil, err
		}
		body = m
	case party.TypeHoldCarry:
		var w holdCarryWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		if w.Until > math.MaxInt64 {
			return nil, fmt.Errorf("%w: time out of range", ErrMalformed)
		}
		m := party.HoldCarry{Until: int64(w.Until), Envelope: w.Envelope}
		if err = fixed(m.For[:], w.For); err != nil {
			return nil, err
		}
		body = m
	case party.TypeHoldAnswer:
		var w holdAnswerWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.HoldAnswer{Held: w.Held}
		if err = fixed(m.Hash[:], w.Hash); err != nil {
			return nil, err
		}
		body = m
	case party.TypeHoldHandover:
		var w holdHandoverWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.HoldHandover{Envelope: w.Envelope}
		if err = fixed(m.From[:], w.From); err != nil {
			return nil, err
		}
		body = m
	case party.TypeHoldReceipt:
		var w holdReceiptWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		var m party.HoldReceipt
		if err = fixed(m.Message[:], w.Message); err != nil {
			return nil, err
		}
		body = m
	case party.TypeBundle:
		var w bundleWire
		if err = unmarshal(raw, &w); err != nil {
			return nil, err
		}
		m := party.Bundle{Snapshot: w.Snapshot, Transactions: w.Transactions}
		for _, a := range w.Attachments {
			m.Attachments = append(m.Attachments, party.Attachment{Name: a.Name, Data: a.Data})
		}
		body = m
	default:
		return nil, ErrUnknownType
	}
	if err := body.Validate(); err != nil {
		return nil, err
	}
	return body, nil
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
