package cli

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"unicode"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// reviewSeedBody is a body with a certificate of several kinds, a pool
// registration, a withdrawal, a mint, a vote, required signers, a treasury
// value and a donation.
func reviewSeedBody() []byte {
	rep := func(b byte, n int) []byte { return []byte(strings.Repeat(string([]byte{b}), n)) }
	cat := func(p ...[]byte) []byte {
		var out []byte
		for _, x := range p {
			out = append(out, x...)
		}
		return out
	}
	h28 := func(b byte) []byte { return cat([]byte{0x58, 28}, rep(b, 28)) }
	h32 := func(b byte) []byte { return cat([]byte{0x58, 32}, rep(b, 32)) }
	addr := func(head byte) []byte { return cat([]byte{0x58, 29, head}, rep(1, 28)) }
	cred := func(b byte) []byte { return cat([]byte{0x82, 0x00}, h28(b)) }
	url := func(s string) []byte { return cat([]byte{0x60 + byte(len(s))}, []byte(s)) }
	pool := cat([]byte{0x8a, 0x03}, h28(2), h32(3), []byte{0x01, 0x02, 0xd8, 0x1e, 0x82, 0x01, 0x02}, addr(0xe0),
		[]byte{0x81}, h28(4), []byte{0x81, 0x83, 0x01, 0x19, 0x0b, 0xb9}, url("r.example"), []byte{0x82}, url("https://p.example"), h32(5))
	anchor := cat([]byte{0x82}, url("https://a.example"), h32(6))
	return cat([]byte{0xab},
		[]byte{0x00, 0x81, 0x82}, h32(9), []byte{0x00},
		[]byte{0x01, 0x81, 0x82}, addr(0x60), []byte{0x01},
		[]byte{0x02, 0x01},
		[]byte{0x04, 0x84},
		cat([]byte{0x83, 0x02}, cred(7), h28(8)),
		cat([]byte{0x85, 0x0d}, cred(7), h28(8), []byte{0x82, 0x00}, h28(10), []byte{0x02}),
		cat([]byte{0x83, 0x0f}, cred(11), anchor),
		pool,
		[]byte{0x05, 0xa1}, addr(0xe0), []byte{0x05},
		[]byte{0x09, 0xa1}, h28(12), []byte{0xa1, 0x41, 'a', 0x20},
		[]byte{0x0e, 0x81}, h28(13),
		[]byte{0x0f, 0x00},
		[]byte{0x13, 0xa1, 0x82, 0x04}, h28(14), []byte{0xa1, 0x82}, h32(15), []byte{0x00, 0x82, 0x01}, anchor,
		[]byte{0x15, 0x07},
		[]byte{0x16, 0x08},
	)
}

func viewMentions(v txview.TxView) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	anchor := func(a *txview.ViewAnchor) {
		if a != nil {
			add("hash %x", a.Hash[:])
		}
	}
	for _, in := range v.Inputs {
		add("%x#%d", in.TxID[:], in.Index)
	}
	for _, o := range v.Outputs {
		add("%s", o.Address)
		for _, a := range o.Assets {
			add("%d %x.%x", a.Quantity, a.Policy[:], a.Name)
		}
	}
	for _, c := range v.Certificates {
		out = append(out, c.Kind, c.Credential, c.DRep, c.HotCredential)
		anchor(c.Anchor)
		if c.HasPool {
			add("%x", c.Pool[:])
		}
		if c.Deposit != nil {
			add("%s", lovelaceText(chainLovelace(*c.Deposit)))
		}
		if c.Epoch != nil {
			add("epoch %d", *c.Epoch)
		}
		if r := c.PoolReg; r != nil {
			add("%x", r.Operator[:])
			add("%x", r.VRFKeyHash[:])
			add("%d/%d", r.MarginNum, r.MarginDen)
			out = append(out, r.RewardAccount)
			for _, o := range r.Owners {
				add("%x", o[:])
			}
			if r.HasMeta {
				add("%x", r.MetaHash[:])
			}
		}
	}
	for _, w := range v.Withdrawals {
		add("%s  %s", w.Account, lovelaceText(chainLovelace(w.Lovelace)))
	}
	for _, m := range v.Mint {
		add("mint         %d %x.%x", m.Quantity, m.Policy[:], m.Name)
	}
	for _, vt := range v.Votes {
		add("%s on %x#%d: %s", vt.Voter, vt.ActionTx[:], vt.ActionIx, vt.Vote)
	}
	for _, s := range v.RequiredSigners {
		add("must sign    %x", s[:])
	}
	if v.TreasuryValue != nil {
		add("treasury     %s", lovelaceText(chainLovelace(*v.TreasuryValue)))
	}
	if v.Donation != nil {
		add("donation     %s", lovelaceText(chainLovelace(*v.Donation)))
	}
	return out
}

// Whatever body decodes, the full review and the question of a witness file
// name every certificate, withdrawal, vote, mint and required signer in it, and
// hold no rune a terminal acts on. A body with a part that they do not show is
// refused before a review exists (TxView.Undisplayable).
//
// spec: SPO-Xparty-PR-002
func FuzzReviewNamesEveryPart(f *testing.F) {
	seed := reviewSeedBody()
	if v, err := (native.TxViewer{}).View(seed); err != nil || len(v.Certificates) != 4 || len(v.Votes) != 1 {
		f.Fatalf("the seed does not decode: %v", err)
	}
	f.Add(seed)
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 4096 {
			return
		}
		v, err := native.TxViewer{}.View(body)
		if err != nil {
			return
		}
		fl := party.Flow{}
		for _, o := range v.Outputs {
			fl.Outputs = append(fl.Outputs, party.FlowOutput{Address: o.Address, Lovelace: o.Lovelace, Assets: o.Assets})
		}
		rv := multisig.Review{Coordinator: "c", Via: "file", Role: custody.RoleStake, View: v, Flow: fl}
		var review, witness strings.Builder
		printAlerts(&review, reviewAlerts(factsOf(rv, party.OwnedKeys{})), 80)
		if folded := printReview(&review, rv, true); folded != 0 {
			t.Fatalf("the full review folds %d lines", folded)
		}
		printSummary(&review, rv, true, summaryOpts{cols: 80, full: true})
		printTxView(&witness, v)
		for name, text := range map[string]string{"review": review.String(), "witness": witness.String()} {
			for _, r := range text {
				if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029) {
					t.Fatalf("the %s holds U+%04X, body %x", name, r, body)
				}
			}
			if len(v.Undisplayable()) != 0 {
				continue // refused before it is shown to anybody who can sign
			}
			for _, want := range viewMentions(v) {
				if !strings.Contains(text, want) {
					t.Fatalf("the %s does not say %q of body %s", name, want, hex.EncodeToString(body))
				}
			}
			if n := strings.Count(text, "\n  certificate  "); n != len(v.Certificates) {
				t.Fatalf("the %s lists %d of %d certificates, body %x", name, n, len(v.Certificates), body)
			}
		}
	})
}
