package party

import (
	"errors"
	"testing"
	"time"
)

// Access for a time ends by itself, can be given again, and is no way back for a
// party that was revoked.
//
// spec: SPO-Xparty-INV-404
func TestAccessForATime(t *testing.T) {
	g := regWith(t, enrolledOf(mk(1, "a"), "alice", RoleSigner))
	end := t0.Add(2 * time.Hour)
	for name, until := range map[string]time.Time{"past": t0.Add(-time.Hour), "seconds": t0.Add(time.Second), "too long": t0.Add(MaxAccess + time.Hour)} {
		if _, err := g.SetUntil("alice", until, t0); !errors.Is(err, ErrUntil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, err := g.SetUntil("alice", end, t0)
	if err != nil || p.State != StateActive || !p.Until.Equal(end) {
		t.Fatalf("%+v %v", p, err)
	}
	for at, want := range map[time.Time]State{t0: StateActive, end.Add(-time.Second): StateActive, end: StateEnded, end.Add(time.Hour): StateEnded} {
		if s := p.At(at).State; s != want {
			t.Errorf("at %s: %s", at, s)
		}
	}
	if FindActive([]Party{p.At(end)}, p.Fingerprint) != nil {
		t.Error("a party whose time is over is found as active")
	}
	if p, err = g.SetUntil("alice", time.Time{}, end.Add(time.Hour)); err != nil || p.At(end.Add(MaxAccess*2)).State != StateActive {
		t.Errorf("with no end: %+v %v", p, err)
	}
	if _, err := g.Revoke("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.SetUntil(g.Parties()[0].Name, end, t0); !errors.Is(err, ErrAlreadyRevoked) {
		t.Errorf("a revoked party: %v", err)
	}
	if s := revoked(p, "x").At(t0).State; s != StateRevoked {
		t.Errorf("a revoked party is %s", s)
	}
}
