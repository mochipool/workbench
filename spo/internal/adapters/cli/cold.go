package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// COLD-ROLE SUB-KEY FACTORS (ADR 0011 decision 6).
//
// Records of a key whose identity has a cold role are sealed so that the
// unlocked workspace alone does not open them. What opens one is a fresh
// presentation: under standard a sub-key passphrase (--cold-passphrase-fd, or a
// prompt) that is not the workspace passphrase and not any slot's passphrase,
// under hardware and strict the daily authenticator again (a touch, and its PIN
// as for the unlock). The store asks for it at the moment a cold record is
// written, opened (signing) or carried across a rotation, never otherwise.

// coldOpen is what this command presents of the cold sub-key factor.
func (a *app) coldOpen() ColdOpen {
	c := ColdOpen{Passphrase: a.coldPassphrase}
	// A recovery-composite session unlocks with the RECOVERY authenticator, which is
	// never a cold sub-key factor (ADR 0011: no cold record is bound to it); the
	// cold records of such a session are reached through their recovery wraps.
	if a.d.Factors != nil && a.unlock != "recovery-composite" {
		f := a.factorOpenFor(false)
		c.Factors = &f
	}
	return c
}

// coldPassphrase reads the sub-key passphrase: once per command from
// --cold-passphrase-fd (held in guarded memory, a fresh copy for each caller), or
// from the terminal, twice when a new one is made.
func (a *app) coldPassphrase(ctx context.Context, create bool) (*secret.Buffer, error) {
	if a.coldPass == nil {
		var p *secret.Buffer
		var err error
		if a.coldFD >= 0 {
			p, err = readFDSecret(a.coldFD, "the cold-key passphrase")
		} else {
			p, err = a.askColdPassphrase(ctx, create, "Cold-key passphrase (the sub-key that opens cold keys; not the workspace passphrase)", "--cold-passphrase-fd N")
		}
		if err != nil {
			return nil, err
		}
		a.coldPass = p
	}
	return secret.Fill(a.coldPass.Len(), func(dst []byte) error {
		return a.coldPass.Use(func(b []byte) error { copy(dst, b); return nil })
	})
}

// newColdPassphrase reads the sub-key passphrase of the table a rotation writes:
// --new-cold-passphrase-fd, or two prompts.
func (a *app) newColdPassphrase(ctx context.Context, _ bool) (*secret.Buffer, error) {
	if a.newColdPass == nil {
		var p *secret.Buffer
		var err error
		if a.newColdFD >= 0 {
			p, err = readFDSecret(a.newColdFD, "the new cold-key passphrase")
		} else {
			p, err = a.askColdPassphrase(ctx, true, "NEW cold-key passphrase", "--new-cold-passphrase-fd N")
		}
		if err != nil {
			return nil, err
		}
		a.newColdPass = p
	}
	return secret.Fill(a.newColdPass.Len(), func(dst []byte) error {
		return a.newColdPass.Use(func(b []byte) error { copy(dst, b); return nil })
	})
}

func (a *app) askColdPassphrase(ctx context.Context, create bool, what, flag string) (*secret.Buffer, error) {
	p, err := a.term.ReadSecret(ctx, what+": ")
	if errors.Is(err, ErrNoTerminal) {
		return nil, fmt.Errorf("no terminal to ask for the cold-key passphrase on; give it on a file descriptor with %s", flag)
	}
	if err != nil {
		return nil, err
	}
	if p.Len() == 0 {
		p.Destroy()
		return nil, errors.New("the cold-key passphrase is empty")
	}
	if create {
		again, err := a.term.ReadSecret(ctx, "Repeat it: ")
		if err != nil {
			p.Destroy()
			return nil, err
		}
		same := equalSecrets(p, again)
		again.Destroy()
		if !same {
			p.Destroy()
			return nil, errors.New("the two entries differ; nothing was changed")
		}
	}
	return p, nil
}

// destroyCold wipes the cold-key passphrases this command held.
func (a *app) destroyCold() {
	if a.coldPass != nil {
		a.coldPass.Destroy()
		a.coldPass = nil
	}
	if a.newColdPass != nil {
		a.newColdPass.Destroy()
		a.newColdPass = nil
	}
}

// coldNoWrapLine is what `store slots` prints for cold records with no recovery
// wrap (`store verify` prints the same fact as a note, from the store).
func coldNoWrapLine(n int) string {
	return fmt.Sprintf("%d cold records without a recovery wrap: the recovery key does not reach them; `spo store passphrase change` (or `spo store recovery-key new`) binds a recovery key and adds the wraps, and asks for the cold factor once", n)
}
