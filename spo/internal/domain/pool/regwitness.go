package pool

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// The signing session of a registration is kept where the upstream scripts keep it, in
// the descriptor under `regWitness` (SPO-05c-OUT-002), so that 05c and 05d can go on
// with it. This is only its form: the rules of a session are in domain/signing.

type slotJSON struct {
	Witness json.RawMessage `json:"witness"`
	Role    string          `json:"role,omitempty"`
	KeyHash string          `json:"keyHash,omitempty"`
	// Holder is read and ignored: who signs is decided at planning time.
	Holder string `json:"holder,omitempty"`
	// Party is the legacy party name: read only, never written.
	Party            string `json:"party,omitempty"`
	PartyFingerprint string `json:"partyFingerprint,omitempty"`
	Unauthenticated  bool   `json:"unauthenticated,omitempty"`
}

// EncodeSession renders a signing session as upstream's `regWitness`.
// The keys of SPO-05c-OUT-002 come first, in upstream's names; `version`,
// `bodyHash` and the per-slot role, key hash and party fingerprint are this port's
// additions, which the upstream scripts read past.
func EncodeSession(c signing.Session) json.RawMessage {
	// The order is the one upstream's `jq` updates leave: the keys of the
	// in-memory start (id, type, ttl, regPayName, txBody, witnesses), then
	// the ones set afterwards.
	o := newODoc()
	o.setAny("id", c.ID)
	o.setAny("type", string(c.Type))
	o.setAny("ttl", c.TTL)
	o.setAny("regPayName", c.PayName)
	env, _ := parseODoc(TxEnvelope(c.Body.CBOR))
	o.set("txBody", env.renderCompact())
	ws := newODoc()
	for _, s := range c.Slots {
		sj := slotJSON{Witness: json.RawMessage("{}"), Role: string(s.Role), KeyHash: hex.EncodeToString(s.KeyHash[:]),
			Unauthenticated: s.Unauthenticated}
		if s.Assigned() {
			sj.PartyFingerprint = hex.EncodeToString(s.PartyFingerprint[:])
		}
		if s.Witness != nil {
			e, _ := parseODoc(WitnessEnvelope(*s.Witness))
			sj.Witness = e.renderCompact()
		}
		b, _ := marshalNoEscape(sj)
		ws.set(s.Name, b)
	}
	o.set("witnesses", ws.renderCompact())
	o.setAny("regPayAmount", uint64(c.PayAmount))
	o.setAny("regPayReturn", uint64(c.PayReturn))
	hw := "no"
	if c.HardwareWalletIncluded {
		hw = "yes"
	}
	o.setAny("hardwareWalletIncluded", hw)
	o.setAny("metadataFilesList", c.MetadataFiles)
	o.setAny("version", c.Version)
	o.setAny("bodyHash", c.Body.ID.String())
	return o.renderCompact()
}

// Collection reads the signing session of the registration from `regWitness`: one
// that this program opened, or one of the upstream scripts. A missing, null or empty
// value is no session (nil).
func (d *Descriptor) Collection(idOf func(cbor []byte) (chain.TxID, error)) (*signing.Session, error) {
	return DecodeSession(d.doc.vals[FieldRegWitness], nil, idOf)
}

// DecodeSession reads the value of `regWitness`. idOf computes a transaction id from
// its CBOR, so the body hash is recomputed, not trusted. about is what is kept beside a
// session of its own (nil for none): it tells the members of a script, whose slots
// follow rules of their own.
//
// spec: SPO-Xparty-INV-840
func DecodeSession(raw json.RawMessage, about *signing.Collected, idOf func(cbor []byte) (chain.TxID, error)) (*signing.Session, error) {
	raw = bytes.TrimSpace(raw)
	if string(raw) == "null" || string(raw) == "{}" || len(raw) == 0 {
		return nil, nil
	}
	o, err := parseODoc(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", signing.ErrMalformed, err)
	}
	var c signing.Session
	num := func(k string) (uint64, error) {
		var n uint64
		if err := json.Unmarshal(o.vals[k], &n); err != nil {
			return 0, fmt.Errorf("%w: %s", signing.ErrMalformed, k)
		}
		return n, nil
	}
	if c.ID, err = num("id"); err != nil {
		return nil, err
	}
	if c.ID == 0 {
		return nil, nil // open means id exists and is not 0 (SPO-05c-INV-001)
	}
	if c.TTL, err = num("ttl"); err != nil {
		return nil, err
	}
	t, _ := o.text("type")
	c.Type = signing.Type(t)
	rn, err := o.registrationNames()
	if err != nil {
		return nil, err
	}
	c.PayName = rn.Pay
	pa, _ := num("regPayAmount")
	pr, _ := num("regPayReturn")
	c.PayAmount, c.PayReturn = chain.Lovelace(pa), chain.Lovelace(pr)
	hw, _ := o.text("hardwareWalletIncluded")
	c.HardwareWalletIncluded = hw == "yes"
	c.MetadataFiles = rn.MetadataFiles
	cbor, err := ParseTxEnvelope(o.vals["txBody"])
	if err != nil {
		return nil, fmt.Errorf("%w: txBody: %v", signing.ErrMalformed, err)
	}
	id, err := idOf(cbor)
	if err != nil {
		return nil, fmt.Errorf("%w: txBody: %v", signing.ErrMalformed, err)
	}
	c.Body = txbuild.TxBody{CBOR: cbor, ID: id}
	if bh, ok := o.text("bodyHash"); ok && bh != id.String() {
		return nil, fmt.Errorf("%w: bodyHash does not match txBody", signing.ErrMalformed)
	}
	c.Version = 1
	if v, err := num("version"); err == nil && v > 0 {
		c.Version = v
	}
	ws, err := parseODoc(o.vals["witnesses"])
	if err != nil {
		return nil, fmt.Errorf("%w: witnesses", signing.ErrMalformed)
	}
	for _, name := range ws.keys {
		var sj slotJSON
		if err := json.Unmarshal(ws.vals[name], &sj); err != nil {
			return nil, fmt.Errorf("%w: slot %q", signing.ErrMalformed, name)
		}
		s := signing.Slot{Name: name, Role: custody.Role(sj.Role), LegacyParty: sj.Party, Unauthenticated: sj.Unauthenticated}
		if sj.PartyFingerprint != "" {
			fp, err := hex.DecodeString(sj.PartyFingerprint)
			if err != nil || len(fp) != len(s.PartyFingerprint) {
				return nil, fmt.Errorf("%w: slot %q partyFingerprint", signing.ErrMalformed, name)
			}
			copy(s.PartyFingerprint[:], fp)
		}
		if kh, err := hex.DecodeString(sj.KeyHash); err == nil && len(kh) == 28 {
			copy(s.KeyHash[:], kh)
		} else if sj.KeyHash != "" {
			return nil, fmt.Errorf("%w: slot %q key hash", signing.ErrMalformed, name)
		}
		if w := bytes.TrimSpace(sj.Witness); len(w) > 0 && string(w) != "{}" && string(w) != "null" {
			wit, err := ParseWitnessEnvelope(w)
			if err != nil {
				return nil, fmt.Errorf("%w: slot %q: %v", signing.ErrMalformed, name, err)
			}
			s.Witness = &wit
		}
		c.Slots = append(c.Slots, s)
	}
	if len(c.Slots) == 0 {
		return nil, fmt.Errorf("%w: no slots", signing.ErrMalformed)
	}
	if about != nil {
		if c, err = c.MarkScripts(*about); err != nil {
			return nil, err
		}
	}
	for _, s := range c.Slots {
		if err := s.CheckParty(s.PartyFingerprint); err != nil {
			return nil, fmt.Errorf("%w: %w", signing.ErrMalformed, err)
		}
	}
	return &c, nil
}

// SetCollection stores the session under `regWitness`.
func (d *Descriptor) SetCollection(c signing.Session) { d.doc.set(FieldRegWitness, EncodeSession(c)) }

// ClearCollection removes `regWitness` (a discard).
func (d *Descriptor) ClearCollection() { d.doc.del(FieldRegWitness) }
