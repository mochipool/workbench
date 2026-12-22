package mail

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The records of a holder peer (ADR 0017): who may hold whose mail, and what this
// device holds. The use cases are app/multisig's.

var (
	holdsRef = ports.NamedRef{Name: "all", Kind: ports.MailHolds}
	heldRef  = ports.NamedRef{Name: "all", Kind: ports.MailHeld}
)

func heldItemRef(id string) ports.NamedRef { return ports.NamedRef{Name: id, Kind: ports.MailHeldItem} }

type storedGrant struct {
	Keeper string `json:"holder"`
	One    string `json:"one"`
	Other  string `json:"other"`
}

type storedTerms struct {
	Serial uint64   `json:"serial"`
	May    []string `json:"may,omitempty"`
	Holds  []string `json:"holds,omitempty"`
	At     int64    `json:"at,omitempty"`
}

type storedBook struct {
	Self   string                 `json:"self"`
	Grants []storedGrant          `json:"grants,omitempty"`
	Heard  map[string]storedTerms `json:"heard,omitempty"`
	Said   map[string]storedTerms `json:"said,omitempty"`
}

type storedHeld struct {
	ID    string `json:"id"`
	Hash  string `json:"hash"`
	From  string `json:"from"`
	To    string `json:"to"`
	Size  int    `json:"size"`
	Since int64  `json:"since"`
	Until int64  `json:"until"`
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func fixedHex(dst []byte, s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(dst) {
		return errors.New("a record of held mail is corrupt")
	}
	copy(dst, b)
	return nil
}

func fpsToHex(l []party.Fingerprint) (out []string) {
	for _, f := range l {
		out = append(out, hexOf(f[:]))
	}
	return out
}

func fpsFromHex(l []string) (out []party.Fingerprint, err error) {
	for _, s := range l {
		var f party.Fingerprint
		if err := fixedHex(f[:], s); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func termsOut(t party.HoldTerms, at time.Time) storedTerms {
	s := storedTerms{Serial: t.Serial, May: fpsToHex(t.May), Holds: fpsToHex(t.Holds)}
	if !at.IsZero() {
		s.At = at.Unix()
	}
	return s
}

func (s storedTerms) in() (t party.HoldTerms, err error) {
	t.Serial = s.Serial
	if t.May, err = fpsFromHex(s.May); err != nil {
		return t, err
	}
	t.Holds, err = fpsFromHex(s.Holds)
	return t, err
}

// HoldBook reads who may hold whose mail. With no record it is an empty book:
// nothing may be held.
func HoldBook(r ports.NamedReader) (mail.HoldBook, error) {
	b := mail.HoldBook{Heard: map[party.Fingerprint]party.HoldTerms{}, Said: map[party.Fingerprint]mail.SaidTerms{}}
	var s storedBook
	if err := readRecord(r, holdsRef, &s); err != nil {
		return b, err
	}
	if s.Self != "" {
		if err := fixedHex(b.Self[:], s.Self); err != nil {
			return b, err
		}
	}
	for _, g := range s.Grants {
		var h, one, other party.Fingerprint
		if err := errors.Join(fixedHex(h[:], g.Keeper), fixedHex(one[:], g.One), fixedHex(other[:], g.Other)); err != nil {
			return b, err
		}
		x, err := mail.NewHoldGrant(h, one, other)
		if err != nil {
			return b, fmt.Errorf("the record of the hold grants is corrupt: %w", err)
		}
		b.Grants = append(b.Grants, x)
	}
	for k, v := range s.Heard {
		var fp party.Fingerprint
		if err := fixedHex(fp[:], k); err != nil {
			return b, err
		}
		t, err := v.in()
		if err != nil {
			return b, err
		}
		b.Heard[fp] = t
	}
	for k, v := range s.Said {
		var fp party.Fingerprint
		if err := fixedHex(fp[:], k); err != nil {
			return b, err
		}
		t, err := v.in()
		if err != nil {
			return b, err
		}
		b.Said[fp] = mail.SaidTerms{Terms: t, At: time.Unix(v.At, 0).UTC()}
	}
	return b, nil
}

// SaveHoldBook writes the book.
func SaveHoldBook(w ports.NamedWriter, b mail.HoldBook) error {
	s := storedBook{Self: hexOf(b.Self[:]), Heard: map[string]storedTerms{}, Said: map[string]storedTerms{}}
	for _, g := range b.Grants {
		s.Grants = append(s.Grants, storedGrant{Keeper: hexOf(g.Keeper[:]), One: hexOf(g.One[:]), Other: hexOf(g.Other[:])})
	}
	for fp, t := range b.Heard {
		s.Heard[hexOf(fp[:])] = termsOut(t, time.Time{})
	}
	for fp, t := range b.Said {
		s.Said[hexOf(fp[:])] = termsOut(t.Terms, t.At)
	}
	return writeRecord(w, holdsRef, s)
}

// Held lists what this device holds for others, oldest first.
func Held(r ports.NamedReader) ([]mail.HeldItem, error) {
	var all []storedHeld
	if err := readRecord(r, heldRef, &all); err != nil {
		return nil, err
	}
	var out []mail.HeldItem
	for _, s := range all {
		h := mail.HeldItem{ID: s.ID, Size: s.Size, Since: time.Unix(s.Since, 0).UTC(), Until: time.Unix(s.Until, 0).UTC()}
		if err := errors.Join(fixedHex(h.Hash[:], s.Hash), fixedHex(h.From[:], s.From), fixedHex(h.To[:], s.To)); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

func saveHeld(w ports.NamedWriter, all []mail.HeldItem) error {
	out := []storedHeld{}
	for _, h := range all {
		out = append(out, storedHeld{ID: h.ID, Hash: hexOf(h.Hash[:]), From: hexOf(h.From[:]), To: hexOf(h.To[:]), Size: h.Size,
			Since: h.Since.Unix(), Until: h.Until.Unix()})
	}
	return writeRecord(w, heldRef, out)
}

// PutHeld keeps an envelope beside what is held already.
func PutHeld(w ports.NamedWriter, held []mail.HeldItem, n mail.HeldItem, envelope []byte) error {
	if err := w.Put(heldItemRef(n.ID), envelope); err != nil {
		return err
	}
	return saveHeld(w, append(held, n))
}

// HeldEnvelope is the envelope of a held item.
func HeldEnvelope(r ports.NamedReader, id string) ([]byte, error) { return r.Get(heldItemRef(id)) }

// DropHeld deletes the held items for which gone is true, with their envelopes, and
// returns them.
func DropHeld(w ports.NamedWriter, gone func(mail.HeldItem) bool) ([]mail.HeldItem, error) {
	all, err := Held(w)
	if err != nil {
		return nil, err
	}
	var out []mail.HeldItem
	kept := slices.DeleteFunc(all, func(h mail.HeldItem) bool {
		if gone(h) {
			out = append(out, h)
			return true
		}
		return false
	})
	if len(out) == 0 {
		return nil, nil
	}
	for _, h := range out {
		if err := w.Delete(heldItemRef(h.ID)); err != nil && !errors.Is(err, ports.ErrNotFound) {
			return nil, err
		}
	}
	return out, saveHeld(w, kept)
}
