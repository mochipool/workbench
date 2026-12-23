package native

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
	"unicode"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// cat joins byte strings.
func cat(p ...[]byte) []byte { return bytes.Join(p, nil) }

// bodySeeds are valid bodies from the native builder, with the keys the builder
// does not write added by hand.
func bodySeeds(f *testing.F) [][]byte {
	bodyOf := func(cbor []byte) []byte {
		b, err := TxViewer{}.BodyOf(cbor)
		if err != nil {
			f.Fatal(err)
		}
		return b
	}
	plain := oneInputSpec()
	plain.Message = []string{"hello"}
	certs := oneInputSpec()
	for _, s := range []stake.Spec{
		{Kind: stake.CertRegistration, Stake: stake.KeyHash{1}, Deposit: 2_000_000},
		{Kind: stake.CertPoolDelegation, Stake: stake.KeyHash{1}, Pool: chain.PoolID{9}},
	} {
		c, err := Ledger{}.BuildCertificate(s)
		if err != nil {
			f.Fatal(err)
		}
		certs.Certificates = append(certs.Certificates, c)
	}
	var out [][]byte
	for _, s := range []func() []byte{
		func() []byte {
			b, err := Ledger{}.BuildBody(plain)
			if err != nil {
				f.Fatal(err)
			}
			return bodyOf(b.CBOR)
		},
		func() []byte {
			b, err := Ledger{}.BuildBody(certs)
			if err != nil {
				f.Fatal(err)
			}
			return bodyOf(b.CBOR)
		},
	} {
		out = append(out, s())
	}
	b, err := Ledger{}.BuildBody(oneInputSpec())
	if err != nil {
		f.Fatal(err)
	}
	good := bodyOf(b.CBOR)
	h28 := func(x byte) []byte { return cat([]byte{0x58, 28}, bytes.Repeat([]byte{x}, 28)) }
	acct := cat([]byte{0x58, 29, 0xe0}, bytes.Repeat([]byte{1}, 28))
	for _, extra := range [][]byte{
		cat([]byte{0x05, 0xa1}, acct, []byte{0x01}),
		cat([]byte{0x09, 0xa1}, h28(7), []byte{0xa1, 0x41, 'a', 0x20}),
		cat([]byte{0x0e, 0xd9, 0x01, 0x02, 0x81}, h28(3)),
		cat([]byte{0x13, 0xa1, 0x82, 0x04}, h28(4), []byte{0xa1, 0x82, 0x58, 32}, bytes.Repeat([]byte{5}, 32), []byte{0x00, 0x82, 0x01, 0xf6}),
		{0x16, 0x1a, 0x00, 0x0f, 0x42, 0x40},
	} {
		out = append(out, withKeys(good, extra))
	}
	return out
}

// checkView is what an accepted body owes the person who reads it: nothing is
// there twice (another decoder would keep one of the two), every byte string
// shown as an address is in the body as shown, and no text holds a rune that a
// terminal acts on.
func checkView(t *testing.T, body []byte, v txview.TxView) {
	t.Helper()
	seen := map[string]bool{}
	once := func(what string, parts ...any) {
		k := what + fmt.Sprint(parts...)
		if seen[k] {
			t.Errorf("%s shown twice (%v) from %x", what, parts, body)
		}
		seen[k] = true
	}
	text := func(s string) {
		for _, r := range s {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
				t.Errorf("text %q holds U+%04X", s, r)
			}
		}
	}
	for _, in := range v.Inputs {
		once("input", in)
	}
	for _, in := range v.CollateralInputs {
		once("collateral input", in)
	}
	for _, in := range v.ReferenceInputs {
		once("reference input", in)
	}
	for _, s := range v.RequiredSigners {
		once("required signer", s)
	}
	for _, m := range v.Mint {
		once("minted asset", m.Policy, m.Name)
	}
	outs := v.Outputs
	if v.CollateralReturn != nil {
		outs = append(outs[:len(outs):len(outs)], *v.CollateralReturn)
	}
	for _, o := range outs {
		as := map[string]bool{}
		for _, a := range o.Assets {
			k := fmt.Sprint(a.Policy, a.Name)
			if as[k] {
				t.Errorf("an output shows an asset twice, from %x", body)
			}
			as[k] = true
		}
		addressInBody(t, body, o.Address)
	}
	for _, w := range v.Withdrawals {
		once("withdrawal", w.Account)
		addressInBody(t, body, w.Account)
	}
	for _, vt := range v.Votes {
		once("vote", vt.Voter, vt.ActionTx, vt.ActionIx)
		if vt.Anchor != nil {
			text(vt.Anchor.URL)
		}
	}
	for _, c := range v.Certificates {
		if c.Anchor != nil {
			text(c.Anchor.URL)
		}
		if r := c.PoolReg; r != nil {
			once2 := map[[28]byte]bool{}
			for _, o := range r.Owners {
				if once2[o] {
					t.Errorf("an owner twice, from %x", body)
				}
				once2[o] = true
			}
			for _, rl := range r.Relays {
				text(rl.Host)
			}
			text(r.MetaURL)
			addressInBody(t, body, r.RewardAccount)
		}
	}
}

// addressInBody: a bech32 address that is shown is the bytes of the body, so
// that nothing was cut off or added on the way (Byron addresses are base58 and
// not checked here).
func addressInBody(t *testing.T, body []byte, a string) {
	t.Helper()
	hrp, data, err := chain.Bech32Decode(a)
	if err != nil || hrp == "" {
		return
	}
	head := []byte{0x40 | byte(len(data))}
	if len(data) >= 24 {
		head = []byte{0x58, byte(len(data))}
	}
	if len(data) > 255 {
		head = []byte{0x59, byte(len(data) >> 8), byte(len(data))}
	}
	if !bytes.Contains(body, cat(head, data)) && !bytes.Contains(body, data) {
		t.Errorf("the address %s (%s) is not in the body %x", a, hex.EncodeToString(data), body)
	}
}

// The body a signer reviews, as a coordinator chose it: no panic, and an
// accepted body is shown whole and once.
//
// spec: SPO-Xparty-PR-002, SPO-Xparty-PRE-006
func FuzzViewBody(f *testing.F) {
	for _, s := range bodySeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<16 {
			return
		}
		v, err := TxViewer{}.View(body)
		if err != nil {
			return
		}
		checkView(t, body, v)
		_ = v.Undisplayable()
		_ = party.FeaturesOf(v)
		_ = party.ScopePartsOf("stake", v)
		// the body is hashed and signed as it came: a transaction around it
		// gives back the same bytes
		tx := cat([]byte{0x84}, body, []byte{0xa0, 0xf5, 0xf6})
		got, err := TxViewer{}.BodyOf(tx)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("BodyOf gives other bytes than were viewed: %x, %v", got, err)
		}
	})
}

// A whole transaction and its auxiliary data: no panic, and what is taken out
// is a part of the input.
//
// spec: SPO-Xparty-PR-002, SPO-Xparty-INV-020
func FuzzTransactionParts(f *testing.F) {
	s := oneInputSpec()
	s.Message = []string{"hello"}
	b, err := Ledger{}.BuildBody(s)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b.CBOR)
	aux, err := TxViewer{}.AuxOf(b.CBOR)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(aux)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		if body, err := (TxViewer{}).BodyOf(raw); err == nil && !bytes.Contains(raw, body) {
			t.Fatal("a body that is not in the transaction")
		}
		if a, err := (TxViewer{}).AuxOf(raw); err == nil && !bytes.Contains(raw, a) {
			t.Fatal("auxiliary data that is not in the transaction")
		}
		_, _ = TxViewer{}.Witnesses(raw)
		if av, err := (TxViewer{}).ViewAux(raw); err == nil {
			labels := map[uint64]bool{}
			for _, l := range av.Labels {
				if labels[l.Label] {
					t.Fatalf("label %d twice from %x", l.Label, raw)
				}
				labels[l.Label] = true
				for _, s := range append([]string{l.Value}, l.Messages...) {
					for _, r := range s {
						if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
							t.Fatalf("metadata text %q holds U+%04X", s, r)
						}
					}
				}
			}
		}
	})
}

// A key written with a longer integer or length than it needs is the same key:
// a body that repeats a member that way is refused like one that repeats it byte
// for byte, or the review would show two entries of which the ledger keeps one.
//
// spec: SPO-Xparty-PR-002
func TestViewRefusesDuplicatesInAnotherEncoding(t *testing.T) {
	body := goodBody(t)
	h := func(x byte) []byte { return bytes.Repeat([]byte{x}, 28) }
	id := bytes.Repeat([]byte{5}, 32)
	acct := append([]byte{0xe0}, h(1)...)
	proc := []byte{0x82, 0x01, 0xf6}
	for name, extra := range map[string][]byte{
		"a withdrawal":  cat([]byte{0x05, 0xa2, 0x58, 29}, acct, []byte{0x01, 0x59, 0, 29}, acct, []byte{0x02}),
		"a policy":      cat([]byte{0x09, 0xa2, 0x58, 28}, h(7), []byte{0xa1, 0x41, 'a', 0x01, 0x59, 0, 28}, h(7), []byte{0xa1, 0x41, 'a', 0x20}),
		"an asset name": cat([]byte{0x09, 0xa1, 0x58, 28}, h(7), []byte{0xa2, 0x41, 'a', 0x01, 0x58, 1, 'a', 0x02}),
		"a signer":      cat([]byte{0x0e, 0x82, 0x58, 28}, h(3), []byte{0x59, 0, 28}, h(3)),
		"a voter": cat([]byte{0x13, 0xa2, 0x82, 0x04, 0x58, 28}, h(4), []byte{0xa1, 0x82, 0x58, 32}, id, []byte{0x00}, proc,
			[]byte{0x82, 0x18, 0x04, 0x58, 28}, h(4), []byte{0xa1, 0x82, 0x58, 32}, id, []byte{0x00}, proc),
		"an action": cat([]byte{0x13, 0xa1, 0x82, 0x04, 0x58, 28}, h(4), []byte{0xa2, 0x82, 0x58, 32}, id, []byte{0x00}, proc,
			[]byte{0x82, 0x58, 32}, id, []byte{0x18, 0x00}, proc),
	} {
		if v, err := (TxViewer{}).View(withKeys(body, extra)); err == nil {
			t.Errorf("%s twice was displayed: %+v", name, v)
		}
	}
	// the same input twice, once with a longer index
	twice := cat([]byte{0x0d, 0x82, 0x82, 0x58, 32}, id, []byte{0x00, 0x82, 0x58, 32}, id, []byte{0x18, 0x00})
	if _, err := (TxViewer{}).View(withKeys(body, twice)); err == nil {
		t.Error("an input twice was displayed")
	}
	if _, err := (TxViewer{}).ViewAux([]byte{0xa2, 0x01, 0x01, 0x18, 0x01, 0x02}); err == nil {
		t.Error("a label twice was displayed")
	}
}
