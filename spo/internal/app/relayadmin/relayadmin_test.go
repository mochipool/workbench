package relayadmin

import (
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
)

type memory struct{ s *relay.State }

func (m *memory) Create(s relay.State) error {
	if m.s != nil {
		return errors.New("there is one")
	}
	m.s = &s
	return nil
}

func (m *memory) Load() (relay.State, error) { return *m.s, nil }

func (m *memory) Update(change func(*relay.State) error) error {
	next := *m.s
	if err := change(&next); err != nil {
		return err
	}
	m.s = &next
	return nil
}

// spec: SPO-Xrelay-IF-003, SPO-Xrelay-IF-002
func TestARelayFromItsStartToAMemberLess(t *testing.T) {
	made := 0
	f := &memory{}
	s := Service{File: f, Certificate: func(string) (string, string, [32]byte, error) { made++; return "C", "K", [32]byte{7}, nil }}
	if _, err := s.Init("UP.example.org", 443, 3478); err == nil || made != 0 || f.s != nil {
		t.Errorf("a host that is none: %v, %d certificates", err, made)
	}
	a, err := s.Init("relay.example.org", 443, 3478)
	if err != nil || a != f.s.Address || a.Cert != [32]byte{7} || f.s.CertPEM != "C" || f.s.KeyPEM != "K" || len(f.s.Members) != 0 {
		t.Fatalf("%+v %+v %v", a, f.s, err)
	}
	if _, err := s.Init("relay.example.org", 443, 3478); err == nil {
		t.Error("a relay over a relay")
	}
	pass := func(ks ...party.NodeKey) []byte {
		p, err := relay.NewPass("al", ks)
		if err != nil {
			t.Fatal(err)
		}
		return p.Encode()
	}
	if p, replaced, err := s.Allow("alice", pass(party.NodeKey{1})); err != nil || replaced || p.Label != "al" {
		t.Errorf("%v %v %v", p, replaced, err)
	}
	if _, replaced, err := s.Allow("alice", pass(party.NodeKey{2})); err != nil || !replaced || f.s.Allowed()[party.NodeKey{1}] || !f.s.Allowed()[party.NodeKey{2}] {
		t.Errorf("a new pass: %v %v", replaced, err)
	}
	if _, _, err := s.Allow("bob", []byte("no pass")); err == nil || len(f.s.Members) != 1 {
		t.Errorf("nonsense: %v", err)
	}
	if _, _, err := s.Allow("a b", pass(party.NodeKey{3})); err == nil || len(f.s.Members) != 1 {
		t.Errorf("a name that is none: %v", err)
	}
	if err := s.Deny("bob"); err == nil {
		t.Error("nobody was denied")
	}
	if err := s.Deny("alice"); err != nil || len(f.s.Members) != 0 {
		t.Errorf("%v %v", err, f.s.Members)
	}
}
