package proofsign_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/proofsign"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/proofkey"
	"github.com/mochipool/workbench/spo/internal/domain/walletproof"
	"github.com/mochipool/workbench/spo/internal/ports/proofport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

func freshStatement(w walletproof.Credential) walletproof.ChallengeStatement {
	return walletproof.ChallengeStatement{
		Challenge: walletproof.Challenge{Network: 2, Nonce: [32]byte{1, 2, 3}, Verifier: devFP(9), Device: devFP(5), From: now0, Until: now0 + 600},
		Wallet:    w,
	}
}

// What the signer returns to a challenge is verified as the peer will verify it.
//
// spec: SPO-Xwalletproof-IF-101
func TestSignChallenge(t *testing.T) {
	h, other := newHolder(t, 7, custody.RolePayment), newHolder(t, 8, custody.RolePayment)
	mine := freshStatement(walletproof.Credential{Hash: h.w.KeyHash()})
	render := func(s walletproof.ChallengeStatement) []byte {
		p, err := s.Render()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	signs := func(k keyHolder, change func(*stmt), of walletproof.ChallengeStatement) *signer {
		return &signer{fresh: func(proofkey.WalletKey, walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
			s := stmt{h: k, payload: render(of)}
			if change != nil {
				change(&s)
			}
			return build(s), nil
		}}
	}
	otherNonce := mine
	otherNonce.Challenge.Nonce[0]++
	script := freshStatement(walletproof.Credential{Script: true, Hash: walletproof.KeyHash{4}})
	swapped := cat(head(5, 2), tstr("address"), bstr(h.k[:]), []byte{0x01, 0x27})
	for name, c := range map[string]struct {
		sg    *signer
		key   keyHolder
		stmt  walletproof.ChallengeStatement
		clock int64
		want  error
		calls int
	}{
		"its own key":               {signs(h, nil, mine), h, mine, now0, nil, 1},
		"a key of a script":         {signs(h, nil, script), h, script, now0, nil, 1},
		"another key signed":        {signs(other, nil, mine), h, mine, now0, proofsign.ErrSelfVerify, 1},
		"another nonce was signed":  {signs(h, nil, otherNonce), h, mine, now0, proofsign.ErrSelfVerify, 1},
		"another header encoding":   {signs(h, func(s *stmt) { s.protected = swapped }, mine), h, mine, now0, proofsign.ErrSelfVerify, 1},
		"the wallet is another key": {signs(h, nil, mine), h, freshStatement(walletproof.Credential{Hash: other.w.KeyHash()}), now0, proofsign.ErrPolicy, 0},
		"the challenge has passed":  {signs(h, nil, mine), h, mine, now0 + 5000, proofsign.ErrPolicy, 0},
		"the signer refuses": {&signer{fresh: func(proofkey.WalletKey, walletproof.ChallengeStatement) (signatureport.SignedMessage, error) {
			return signatureport.SignedMessage{}, proofport.ErrProofUnsupported
		}}, h, mine, now0, proofport.ErrProofUnsupported, 1},
	} {
		sm, err := svc(c.sg, at(c.clock)).SignChallenge(context.Background(), c.key.w, c.stmt)
		if !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (sm.Sign1 != nil || sm.Key != nil) {
			t.Errorf("%s: a refused statement was returned", name)
		}
		if c.sg.calls != c.calls {
			t.Errorf("%s: the signer was asked %d times", name, c.sg.calls)
		}
	}
}
