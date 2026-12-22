package multisig_test

import (
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/parties"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof/walletprooftest"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Security review, round two, open: accepted messages of one enrolled party are
// each a security event, so that enough of them push the operator's own history
// out of the audit log, which SPO-Xparty-INV-023 rules out for refused ones.
func TestReviewAcceptedMessagesDoNotFloodTheAuditLog(t *testing.T) {
	t.Skip("review finding S4: accepted envelopes of one sender are not coalesced in the audit log; see docs/development/security-review-2026-12.md")
	s := newScene(t, sceneOpt{})
	w, bob, now := walletprooftest.NewWallet(1), s.fp("bob"), s.clock.Now().Unix()
	b := w.BindingStatement(bob, now, now+86400*30, false)
	s.mails(party.WalletBinding{Statement: b.Sign1, Key: b.COSEKey})
	r := w.RevokeStatement(s.fp("xav"), false, now)
	count := func() (n int) {
		if err := s.C.Store.View(ctx, func(rd ports.NamedReader) error {
			ev, err := parties.Events(rd)
			for _, e := range ev {
				if e.Peer == bob.String() {
					n++
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	for range 40 { // one revoke, which changes nothing, in forty envelopes
		if h := s.mails(party.WalletRevoke{Statement: r.Sign1, Key: r.COSEKey}); h.Refused {
			t.Fatalf("%+v", h)
		}
	}
	if n := count() - before; n > parties.MaxRefusalEntriesPerSender+1 {
		t.Errorf("%d events from 40 envelopes that changed nothing", n)
	}
}
