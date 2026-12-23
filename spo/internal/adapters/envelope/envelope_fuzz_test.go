package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

var fuzzTypes = []party.Type{
	party.TypeSigningRequest, party.TypeSigningResponse, party.TypeSigningRefusal, party.TypeCollectionClosed,
	party.TypeInvite, party.TypeHello, party.TypeLinkCard, party.TypeLinkHello, party.TypeRotation,
	party.TypeProofChallenge, party.TypeProofAnswer, party.TypeNote, party.TypeWalletBinding, party.TypeWalletRevoke,
	party.TypeHoldTerms, party.TypeHoldCarry, party.TypeHoldAnswer, party.TypeHoldHandover, party.TypeHoldReceipt, party.TypeHoldPadded,
	party.TypeDeviceRevoke, party.TypeProofRenewal,
}

// Every message body a peer can send: decoding never panics, and a body that is
// accepted is valid and re-encodes to exactly the bytes that were signed, so
// there is one reading of a signed payload.
//
// spec: SPO-Xparty-OUT-002, SPO-Xparty-PRE-002
func FuzzDecodeBody(f *testing.F) {
	for _, b := range []party.Body{
		sampleRequest(),
		party.SigningResponse{Collection: party.CollectionID{1}, Slot: 1, Request: party.MessageID{2}, Witness: []byte{0x82, 0x40, 0x40}},
		party.SigningRefusal{Collection: party.CollectionID{1}, Slot: 1, Request: party.MessageID{2}, Reason: party.RefuseDeclined},
		party.CollectionClosed{Collection: party.CollectionID{1}, Outcome: party.OutcomeSubmitted, TxID: bytes.Repeat([]byte{4}, 32)},
		party.CollectionClosed{Collection: party.CollectionID{1}, Outcome: party.OutcomeWithdrawn, Request: party.MessageID{5}},
		party.Invite{Address: "tcAbC", Node: party.NodeKey{3}},
		party.HoldPadded{Envelope: []byte{1, 2, 3}},
		party.DeviceRevoke{NotBefore: 7, Signature: [64]byte{1}},
		party.ProofRenewal{Until: 9},
		party.ProofChallenge{Nonce: [32]byte{1}, From: 10, Until: 3610},
		party.ProofAnswer{Nonce: [32]byte{1}, Wallet: [28]byte{2}, Claim: party.ClaimHardware, Signatures: []party.ProofSignature{{Statement: []byte{1}, Key: []byte{2}}}},
		party.ProofAnswer{Nonce: [32]byte{1}, IsScript: true, Wallet: [28]byte{2}, Address: make([]byte, 29), Script: []byte{0x82, 0, 0}},
		party.Note{Text: "two\nlines"},
		party.WalletBinding{Statement: []byte{1}, Key: []byte{2}},
		party.WalletRevoke{Statement: []byte{1}, Key: []byte{2}},
		party.HoldTerms{Serial: 8, May: []party.Fingerprint{{1}, {2}}, Holds: []party.Fingerprint{{3}}},
		party.HoldCarry{For: party.Fingerprint{1}, Until: 5, Envelope: []byte{9}},
		party.HoldAnswer{Hash: [32]byte{1}, Held: true},
		party.HoldHandover{From: party.Fingerprint{1}, Envelope: []byte{1}},
		party.HoldReceipt{Message: party.MessageID{1}},
		party.RotationAnnouncement{Statement: []byte{1}},
		party.RotationAnnouncement{Statement: []byte{1}, Address: "tcAbC", AddressSig: [64]byte{1}},
	} {
		raw, err := encodeBody(b)
		if err != nil {
			f.Fatal(err)
		}
		for i, t := range fuzzTypes {
			if t == b.Type() {
				f.Add(uint8(i), raw)
			}
		}
	}
	f.Fuzz(func(t *testing.T, i uint8, raw []byte) {
		if len(raw) > party.MaxEnvelopeBytes {
			return
		}
		typ := fuzzTypes[int(i)%len(fuzzTypes)]
		body, err := decodeBody(typ, raw)
		if err != nil {
			if body != nil {
				t.Fatalf("%s: a refused body is returned", typ)
			}
			return
		}
		if body.Type() != typ {
			t.Fatalf("a %s decoded as %s", typ, body.Type())
		}
		if err := body.Validate(); err != nil {
			t.Fatalf("%s: accepted an invalid body: %v", typ, err)
		}
		again, err := encodeBody(body)
		if err != nil {
			t.Fatalf("%s: an accepted body does not encode: %v", typ, err)
		}
		if !bytes.Equal(again, raw) {
			t.Fatalf("%s: %x was accepted and encodes as %x", typ, raw, again)
		}
	})
}

// The payload of an envelope, signed by an enrolled sender and sealed to us (the
// worst a party peer can make): Open and Admit never panic, and never show a
// body of another type or one that was not addressed to us.
//
// spec: SPO-Xparty-PRE-002
func FuzzOpenSignedPayload(f *testing.F) {
	ta := &testing.T{}
	a, b := newID(ta, 1, "a"), newID(ta, 2, "b")
	body, _ := encodeBody(sampleRequest())
	spec := payloadSpec{version: Version, typ: "SigningRequest", sender: a.Fingerprint(), recipient: b.Fingerprint(),
		id: party.MessageID{5}, created: t0, expires: t0.Add(time.Hour), body: body}
	good := spec.bytes(ta)
	f.Add(good)
	spec.typ = "Nonsense"
	f.Add(spec.bytes(ta))
	spec.version = 2
	f.Add(spec.bytes(ta))
	known := lookupOf(enrolled(a, "a", party.RoleCoordinator))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<16 {
			return
		}
		o, err := Open(b, sealed(t, a, b.Identity(), payload), known, t0)
		if err != nil {
			var r *Refusal
			if o != nil || !errors.As(err, &r) {
				t.Fatalf("a refusal came with a message, or is not a Refusal: %v", err)
			}
			return
		}
		if o.Recipient() != b.Fingerprint() || o.Sender().Fingerprint != a.Fingerprint() {
			t.Fatal("accepted a message of another sender or recipient")
		}
		got, err := o.Admit(never, func(party.Party, party.Type, party.Body) error { return nil })
		if err != nil {
			if got != nil {
				t.Fatal("a refused message has a body")
			}
			return
		}
		if got.Type() != o.Type() {
			t.Fatalf("a %s holds a %s", o.Type(), got.Type())
		}
	})
}

// Raw envelope bytes, as they arrive over the link or in a file: no panic, and
// nothing is accepted that was not sealed to us.
//
// spec: SPO-Xparty-PRE-002, SPO-Xparty-INV-008
func FuzzOpenEnvelope(f *testing.F) {
	ta := &testing.T{}
	a, b := newID(ta, 1, "a"), newID(ta, 2, "b")
	env, _, err := Seal(a, b.Identity(), sampleRequest(), t0, t0.Add(time.Hour), det(9))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(env)
	f.Add(env[:len(env)/2])
	f.Add([]byte("age-encryption.org/v1\n-> X25519 AAAA\nAAAA\n--- AAAA\n"))
	known := lookupOf(enrolled(a, "a", party.RoleCoordinator))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if o, err := Open(b, raw, known, t0); (err == nil) != (o != nil) {
			t.Fatalf("message %v with error %v", o, err)
		}
	})
}

// Identity documents, rotation statements and witnesses from a file or a peer:
// no panic, and what is accepted has exactly one encoding.
//
// spec: SPO-Xparty-INV-003, SPO-Xparty-INV-030, SPO-Xparty-PRE-001
func FuzzParseIdentityFiles(f *testing.F) {
	ta := &testing.T{}
	a, b := newID(ta, 1, "a"), newID(ta, 2, "b")
	doc, err := EncodeDocument(a)
	if err != nil {
		f.Fatal(err)
	}
	rot, err := NewRotation(a, b, t0)
	if err != nil {
		f.Fatal(err)
	}
	w, err := EncodeWitness([32]byte{1}, [64]byte{2})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(doc)
	f.Add(rot)
	f.Add(w)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		if d, err := ParseDocument(raw); err == nil {
			if err := d.Identity.Validate(); err != nil {
				t.Fatalf("accepted an invalid identity: %v", err)
			}
			again, err := marshal(documentWire{Content: d.Content, Signature: d.Signature[:]})
			if err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("a document has two encodings: %x %x", raw, again)
			}
			_ = d.Verify()
		}
		if r, err := ParseRotation(raw); err == nil {
			again, err := marshal(rotationWire{Content: r.Content, OldSig: r.OldSig[:], NewSig: r.NewSig[:]})
			if err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("a statement has two encodings: %x %x", raw, again)
			}
			_ = r.Verify(a.Identity().Ed25519, t0)
		}
		v1, s1, e1 := DecodeWitness(raw)
		v2, s2, e2 := party.DecodeWitness(raw)
		if (e1 == nil) != (e2 == nil) || (e1 == nil && (v1 != v2 || s1 != s2)) {
			t.Fatalf("the two witness decoders disagree on %x: %v, %v", raw, e1, e2)
		}
		if e2 == nil && !bytes.Equal(party.EncodeWitness(v2, s2), raw) {
			t.Fatalf("a witness has two encodings: %x", raw)
		}
	})
}

// A link card file, from anyone: no panic, size first, and every accepted card
// is signed by the identity in it and within its bounds.
//
// spec: SPO-Xpeerlink-INV-207, SPO-Xpeerlink-IF-202
func FuzzReadCard(f *testing.F) {
	ta := &testing.T{}
	a := newID(ta, 1, "a")
	doc, err := EncodeDocument(a)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"spoLinkCard":1,"identity":"`+b64(doc)+`","card":"c2VhbGVk"}`), []byte(`{}`))
	f.Add([]byte(`{"spoLinkCard":2}`), []byte(`{"created":1,"stake":[{"name":"owner-1","key":"aw=="}]}`))
	f.Fuzz(func(t *testing.T, file, body []byte) {
		if len(file) > 2*peerlink.MaxCardFile || len(body) > peerlink.MaxCardFile {
			return
		}
		now := t0
		check := func(file []byte) {
			c, err := peerlink.ReadCard(Kit{}, file, now)
			if err != nil {
				return
			}
			if len(file) > peerlink.MaxCardFile || c.Document.Verify() != nil {
				t.Fatalf("accepted an oversized or unsigned card: %q", file)
			}
			if len(c.Stake) > party.MaxCardStakeKeys || len(c.Address) > party.MaxAddressBytes || (c.Sealed() && c.Address != "") {
				t.Fatalf("accepted a card beyond its bounds: %q", file)
			}
		}
		check(file)
		// the same with a body that the maker really signed: the content parser
		sig, err := (&Local{p: a}).SignCard(body)
		if err != nil {
			t.Fatal(err)
		}
		check([]byte(`{"spoLinkCard":2,"identity":"` + b64(doc) + `","body":"` + b64(body) + `","sig":"` + b64(sig[:]) + `"}`))
	})
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
