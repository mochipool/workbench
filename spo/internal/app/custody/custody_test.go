package custody

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

var ctx = context.Background()

func buf(t *testing.T, s string) *ports.Secret {
	t.Helper()
	b, err := ports.TakeSecret([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func text(b *ports.Secret) (s string) {
	if b == nil {
		return ""
	}
	_ = b.Use(func(x []byte) error { s = string(x); return nil })
	return s
}

// bare is a store without the optional interfaces.
type bare struct{ custodyport.SealedStore }

// store writes down what it is asked, with the secrets it is given.
type store struct {
	custodyport.SealedStore
	t         *testing.T
	log       []string
	policy    string
	refuse    error
	uncertain error
}

func (s *store) add(l string) { s.log = append(s.log, l) }
func (s *store) key(name string) (*ports.Secret, error) {
	if s.uncertain != nil || s.refuse == nil {
		return buf(s.t, name), s.uncertain
	}
	return nil, s.refuse
}
func (s *store) Policy(context.Context) (string, error) { return s.policy, nil }
func (s *store) ColdWithoutWrap(context.Context) (int, int, error) {
	return 5, 2, nil
}
func (s *store) PresentRecovery(c context.Context, in custodyport.FactorOpen) error {
	b, err := in.Recovery(c)
	if err != nil {
		return err
	}
	defer b.Destroy()
	s.add("present " + text(b))
	return s.refuse
}
func (s *store) DiscardRecovery() { s.add("discard") }
func (s *store) ChangePassphraseKeepRecovery(_ context.Context, np, rec *ports.Secret) error {
	s.add("change " + text(np) + " " + text(rec))
	return nil
}
func (s *store) RekeyKeepPassphrase(_ context.Context, p *ports.Secret) (*ports.Secret, error) {
	s.add("rekey " + text(p))
	return s.key("K2")
}
func (s *store) ChangePassphraseRekeyCold(_ context.Context, np *ports.Secret, c custodyport.ColdOpen) (*ports.Secret, error) {
	s.add("recover " + text(np) + " " + strings.Join(c.LeaveUnreachable, ","))
	return s.key("K2")
}
func (s *store) AddFIDO2Slot(_ context.Context, in custodyport.FactorOpen) ([]byte, error) {
	s.add("add " + in.Device)
	return []byte{1}, nil
}
func (s *store) Rotate(_ context.Context, r custodyport.RotateRequest) (*ports.Secret, string, error) {
	s.add("rotate " + r.Policy + " " + text(r.Passphrase))
	k, err := s.key("K2")
	return k, r.KeepCopy, err
}
func (s *store) RemoveSlot(_ context.Context, r custodyport.RemoveSlotRequest) (*ports.Secret, string, error) {
	s.add("remove")
	return nil, r.KeepCopy, nil
}
func (s *store) AddBackendSlot(_ context.Context, r custodyport.AddBackendRequest) ([]byte, error) {
	s.add("backend " + text(r.Passphrase))
	return []byte{2}, nil
}

// asked gives a secret and writes down the question; given holds what was handed out.
func (s *store) asked(name string, given *[]*ports.Secret) Ask {
	return func(context.Context) (*ports.Secret, error) {
		s.add("ask " + name)
		b := buf(s.t, name)
		*given = append(*given, b)
		return b, nil
	}
}

func wiped(t *testing.T, given []*ports.Secret) {
	t.Helper()
	for _, b := range given {
		if b.Use(func([]byte) error { return nil }) == nil {
			t.Error("a secret the use case asked for was not destroyed")
			b.Destroy()
		}
	}
}

func same(t *testing.T, what string, s *store, want ...string) {
	t.Helper()
	if !slices.Equal(s.log, want) {
		t.Errorf("%s: %q, want %q", what, s.log, want)
	}
}

// The recovery key is checked before a new passphrase is asked for, and an abort leaves
// no presentation behind.
//
// spec: SPO-Xunlock-INV-805
func TestThePassphraseChangesOnlyAfterTheOldOneAndTheRecoveryKey(t *testing.T) {
	var given []*ports.Secret
	run := func(s *store, old error, stop error) error {
		uc := ChangePassphrase{Store: s, Old: func(context.Context) error { s.add("old"); return old }, Recovery: s.asked("REC", &given), New: s.asked("NEW", &given)}
		if stop != nil {
			uc.New = func(context.Context) (*ports.Secret, error) { return nil, stop }
		}
		return uc.Run(ctx)
	}
	no := errors.New("no")
	s := &store{t: t}
	if err := run(s, nil, nil); err != nil {
		t.Fatal(err)
	}
	same(t, "a change", s, "old", "ask REC", "present REC", "ask NEW", "change NEW REC", "discard")
	s = &store{t: t}
	if err := run(s, no, nil); !errors.Is(err, no) {
		t.Error(err)
	}
	same(t, "another old passphrase", s, "old")
	s = &store{t: t, refuse: no}
	if err := run(s, nil, nil); !errors.Is(err, no) {
		t.Error(err)
	}
	same(t, "a wrong recovery key", s, "old", "ask REC", "present REC")
	s = &store{t: t}
	if err := run(s, nil, no); !errors.Is(err, no) {
		t.Error(err)
	}
	same(t, "an abort", s, "old", "ask REC", "present REC", "discard")
	wiped(t, given)
	if err := (ChangePassphrase{Store: bare{}}).Run(ctx); !errors.Is(err, ErrNoRecoveryCheck) {
		t.Error(err)
	}
}

// A key whose storing could not be confirmed reaches the caller beside the error.
//
// spec: SPO-Xunlock-INV-805
func TestANewRecoveryKeyNeedsTheCurrentOne(t *testing.T) {
	var given []*ports.Secret
	pass := buf(t, "PASS")
	defer pass.Destroy()
	for _, uncertain := range []error{nil, errors.New("outcome unknown")} {
		s := &store{t: t, uncertain: uncertain}
		key, err := NewRecoveryKey{Store: s, Recovery: s.asked("REC", &given)}.Run(ctx, pass)
		if !errors.Is(err, uncertain) || text(key) != "K2" {
			t.Errorf("%v %q", err, text(key))
		}
		key.Destroy()
		same(t, "a new key", s, "ask REC", "present REC", "rekey PASS", "discard")
	}
	s := &store{t: t, refuse: errors.New("no")}
	if key, err := (NewRecoveryKey{Store: s, Recovery: s.asked("REC", &given)}).Run(ctx, pass); err == nil || key != nil {
		t.Error("a wrong recovery key made a new one")
	}
	same(t, "a wrong key", s, "ask REC", "present REC")
	wiped(t, given)
	if text(pass) != "PASS" {
		t.Error("the caller's passphrase was destroyed")
	}
}

func TestTheOtherChangesOfTheSlotTable(t *testing.T) {
	var given []*ports.Secret
	s := &store{t: t, policy: "standard"}
	key, err := Recover{Store: s, New: s.asked("NEW", &given), Cold: custodyport.ColdOpen{LeaveUnreachable: []string{"x/y"}}}.Run(ctx)
	if err != nil || text(key) != "K2" {
		t.Fatal(err)
	}
	key.Destroy()
	for _, policy := range []string{"standard", "hardware"} {
		key, path, err := Rotate{Store: s, New: s.asked("NEW", &given)}.Run(ctx, custodyport.RotateRequest{Policy: policy, KeepCopy: "copy"})
		if err != nil || path != "copy" {
			t.Fatal(err)
		}
		key.Destroy()
	}
	if _, path, err := (RemoveSlot{Store: s}).Run(ctx, custodyport.RemoveSlotRequest{KeepCopy: "c"}); err != nil || path != "c" {
		t.Error(err)
	}
	if id, err := (AddAuthenticator{Store: s}).Run(ctx, custodyport.FactorOpen{Device: "d"}); err != nil || !bytes.Equal(id, []byte{1}) {
		t.Error(err)
	}
	for _, ask := range []Ask{s.asked("SLOT", &given), nil} {
		if id, err := (AddBackend{Store: s, New: ask}).Run(ctx, nil); err != nil || !bytes.Equal(id, []byte{2}) {
			t.Error(err)
		}
	}
	same(t, "changes", s, "ask NEW", "recover NEW x/y", "ask NEW", "rotate standard NEW", "rotate hardware ", "remove", "add d", "ask SLOT", "backend SLOT", "backend ")
	wiped(t, given)

	for policy, want := range map[string]int{"standard": 2, "hardware": 2, "strict": 0} {
		if n := OutOfRecoverysReach(ctx, &store{policy: policy}); n != want {
			t.Errorf("%s: %d", policy, n)
		}
	}
	// a store that can do none of it is refused before anything is asked for
	if _, ok := Policy(ctx, bare{}); ok || OutOfRecoverysReach(ctx, bare{}) != 0 {
		t.Error("a bare store has a policy")
	}
	never := func(context.Context) (*ports.Secret, error) { t.Error("asked"); return nil, errors.New("asked") }
	_, _, rot := Rotate{Store: bare{}, New: never}.Run(ctx, custodyport.RotateRequest{Policy: "standard"})
	_, _, rem := RemoveSlot{Store: bare{}}.Run(ctx, custodyport.RemoveSlotRequest{})
	_, add := AddAuthenticator{Store: bare{}}.Run(ctx, custodyport.FactorOpen{})
	_, back := AddBackend{Store: bare{}, New: never}.Run(ctx, nil)
	if !errors.Is(rot, ErrNoSlotChange) || !errors.Is(rem, ErrNoSlotChange) || !errors.Is(add, ErrNoSlotChange) || !errors.Is(back, ErrNoBackendSlot) {
		t.Error(rot, rem, add, back)
	}
}
