package partystore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/partyport"
)

// memStore is a transactional ports.NamedStore in memory. The real stores' kind
// catalogues are owned elsewhere: plainstore maps kinds to upstream file names
// and has no entry for the party kinds yet, so it cannot back these tests.
type memStore struct {
	mu   sync.Mutex
	data map[ports.NamedRef][]byte
}

func newMem() *memStore { return &memStore{data: map[ports.NamedRef][]byte{}} }

type memTx struct {
	data map[ports.NamedRef][]byte
}

func (t *memTx) Get(r ports.NamedRef) ([]byte, error) {
	if b, ok := t.data[r]; ok {
		return append([]byte(nil), b...), nil
	}
	return nil, ports.ErrNotFound
}
func (t *memTx) Exists(r ports.NamedRef) (bool, error) { _, ok := t.data[r]; return ok, nil }
func (t *memTx) Put(r ports.NamedRef, b []byte) error {
	if err := r.Validate(); err != nil {
		return err
	}
	t.data[r] = append([]byte(nil), b...)
	return nil
}
func (t *memTx) PutSecret(ports.NamedRef, *secret.Buffer) error { return ports.ErrSecretKind }
func (t *memTx) Delete(r ports.NamedRef) error                  { delete(t.data, r); return nil }

func (m *memStore) View(_ context.Context, fn func(ports.NamedReader) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(&memTx{data: m.data})
}

func (m *memStore) Update(_ context.Context, fn func(ports.NamedWriter) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make(map[ports.NamedRef][]byte, len(m.data))
	for k, v := range m.data {
		cp[k] = v
	}
	if err := fn(&memTx{data: cp}); err != nil {
		return err // nothing committed
	}
	m.data = cp
	return nil
}

var snd = party.Fingerprint{0xaa}

var t0 = time.Unix(1_800_000_000, 0).UTC()

func mkParty(seed byte, name string) party.Party {
	id := party.Identity{Label: "l", Ed25519: party.Ed25519Public{seed}, X25519: party.X25519Public{seed, 2}, Created: t0}
	if seed%2 == 0 {
		n := party.NodeKey{seed, 9}
		id.Node = &n
	}
	return party.Party{Identity: id, Fingerprint: id.Fingerprint(), Name: name,
		Roles: []party.Role{party.RoleCoordinator, party.RoleSigner}, Scope: party.Scope{Pools: []string{"p1"}, KeyRoles: []custody.Role{custody.RoleStake}, Unscoped: true}, State: party.StateActive, EnrolledAt: t0}
}

// spec: SPO-Xparty-OUT-001, SPO-Xparty-IF-003, SPO-Xparty-INV-005
func TestRegistry(t *testing.T) {
	ctx := context.Background()
	s, reg := newMem(), Registry{}
	a, b := mkParty(1, "alice"), mkParty(2, "bob")
	if err := s.Update(ctx, func(w ports.NamedWriter) error {
		if err := reg.Put(w, a); err != nil {
			return err
		}
		return reg.Put(w, b)
	}); err != nil {
		t.Fatal(err)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		got, err := reg.ByName(r, "bob")
		if err != nil || got.Fingerprint != b.Fingerprint || got.Identity.Node == nil || *got.Identity.Node != *b.Identity.Node || !got.EnrolledAt.Equal(t0) {
			t.Fatalf("ByName = %+v, %v", got, err)
		}
		got, err = reg.ByFingerprint(r, a.Fingerprint)
		if err != nil || got.Name != "alice" || got.Identity.Node != nil || len(got.Roles) != 2 || got.Scope.Pools[0] != "p1" || got.Scope.KeyRoles[0] != custody.RoleStake || !got.Scope.Unscoped {
			t.Fatalf("ByFingerprint = %+v, %v", got, err)
		}
		if _, err := reg.ByName(r, "carol"); !errors.Is(err, ports.ErrNotFound) {
			t.Fatal(err)
		}
		if _, err := reg.ByFingerprint(r, party.Fingerprint{}); !errors.Is(err, ports.ErrNotFound) {
			t.Fatal(err)
		}
		if l, _ := reg.List(r); len(l) != 2 || l[0].Name != "alice" {
			t.Fatalf("List = %+v", l)
		}
		return nil
	})
	// Duplicates change nothing.
	err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, mkParty(3, "alice")) })
	if !errors.Is(err, party.ErrNameTaken) {
		t.Fatal(err)
	}
	err = s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, mkParty(1, "other")) })
	if !errors.Is(err, party.ErrAlreadyEnrolled) {
		t.Fatal(err)
	}
	// Revoke.
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.Revoke(w, "alice"); return err }); err != nil {
		t.Fatal(err)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		got, _ := reg.ByName(r, "alice")
		if got.State != party.StateRevoked {
			t.Fatal("not revoked")
		}
		return nil
	})
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.Revoke(w, "alice"); return err }); !errors.Is(err, party.ErrAlreadyRevoked) {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.Revoke(w, "zed"); return err }); !errors.Is(err, ports.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestRegistryDetectsTampering(t *testing.T) {
	ctx := context.Background()
	s := newMem()
	s.Update(ctx, func(w ports.NamedWriter) error { return Registry{}.Put(w, mkParty(1, "alice")) })
	// Change a public key in the stored record without the fingerprint.
	b := s.data[recordsRef]
	for i := range b {
		if string(b[i:min(i+7, len(b))]) == `ed25519` {
			b[i+11] = 'f'
			break
		}
	}
	err := s.View(ctx, func(r ports.NamedReader) error { _, err := Registry{}.List(r); return err })
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
}

// spec: SPO-Xparty-INV-007
func TestReplayLog(t *testing.T) {
	ctx := context.Background()
	s, log := newMem(), Replay{}
	id := party.MessageID{1}
	exp := t0.Add(time.Hour)
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, snd, id, exp, t0) }); err != nil {
		t.Fatal(err)
	}
	seen := func(at time.Time) bool {
		var got bool
		s.View(ctx, func(r ports.NamedReader) error { got, _ = log.Seen(r, id, at); return nil })
		return got
	}
	if !seen(t0) || !seen(exp) {
		t.Fatal("recorded id not seen until expiry")
	}
	if seen(exp.Add(time.Second)) {
		t.Fatal("expired id still seen")
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, snd, id, exp, t0) }); !errors.Is(err, partyport.ErrReplay) {
		t.Fatalf("second record: %v", err)
	}
	// Expired entries are dropped by the next write; the id may be recorded
	// again after expiry (it cannot arrive again: the envelope is expired).
	if err := s.Update(ctx, func(w ports.NamedWriter) error {
		return log.Record(w, snd, party.MessageID{2}, exp.Add(2*time.Hour), exp.Add(time.Minute))
	}); err != nil {
		t.Fatal(err)
	}
	if len(s.data[replayRef]) != len(replayMagic)+entryLen {
		t.Fatalf("log holds %d bytes, want one entry", len(s.data[replayRef]))
	}
}

// The id and the effect commit together or not at all.
// spec: SPO-Xparty-INV-007
func TestReplayAtomicWithEffect(t *testing.T) {
	ctx := context.Background()
	s, log := newMem(), Replay{}
	id := party.MessageID{7}
	effect := ports.NamedRef{Name: "x", Kind: ports.NodeCounter}
	boom := errors.New("effect failed")
	err := s.Update(ctx, func(w ports.NamedWriter) error {
		if err := log.Record(w, snd, id, t0.Add(time.Hour), t0); err != nil {
			return err
		}
		if err := w.Put(effect, []byte("1")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		if seen, _ := log.Seen(r, id, t0); seen {
			t.Fatal("id recorded although the effect failed")
		}
		return nil
	})
	// Two transactions for one id: the second is refused inside its own transaction.
	ok := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, snd, id, t0.Add(time.Hour), t0) })
	dup := s.Update(ctx, func(w ports.NamedWriter) error {
		if err := log.Record(w, snd, id, t0.Add(time.Hour), t0); err != nil {
			return err
		}
		return w.Put(effect, []byte("2"))
	})
	if ok != nil || !errors.Is(dup, partyport.ErrReplay) {
		t.Fatal(ok, dup)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		if _, err := r.Get(effect); !errors.Is(err, ports.ErrNotFound) {
			t.Fatal("duplicate's effect was applied")
		}
		return nil
	})
}

func TestReplayFullAndCorrupt(t *testing.T) {
	ctx := context.Background()
	s, log := newMem(), Replay{}
	big := []byte(replayMagic)
	big = append(big, make([]byte, party.MaxReplayEntries*entryLen)...)
	for i := 0; i < party.MaxReplayEntries; i++ {
		o := len(replayMagic) + i*entryLen
		big[o] = byte(i) // a different sender every 256 entries: no quota is hit
		big[o+1] = byte(i >> 8)
		big[o+2] = 1
		big[o+20] = byte(i)
		big[o+21] = byte(i >> 8)
		big[o+22] = 1
		big[o+36+3] = 0x7f // far-future expiry
	}
	s.data[replayRef] = big
	err := s.Update(ctx, func(w ports.NamedWriter) error {
		return log.Record(w, snd, party.MessageID{0xee}, t0.Add(time.Hour), t0)
	})
	if !errors.Is(err, partyport.ErrReplayFull) {
		t.Fatalf("err = %v", err)
	}
	s.data[replayRef] = []byte(replayMagic + "\x01\x02\x03")
	err = s.View(ctx, func(r ports.NamedReader) error { _, err := log.Seen(r, party.MessageID{}, t0); return err })
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v", err)
	}
}

// One sender over its quota is refused and another is not.
// spec: SPO-Xparty-INV-022
func TestReplayQuotaIsPerSender(t *testing.T) {
	ctx := context.Background()
	s, log := newMem(), Replay{}
	far := t0.Add(time.Hour)
	for i := 0; i < party.MaxReplayPerSender; i++ {
		id := party.MessageID{byte(i), byte(i >> 8), 1}
		if err := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, snd, id, far, t0) }); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	err := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, snd, party.MessageID{0xff, 0xff, 2}, far, t0) })
	if !errors.Is(err, partyport.ErrReplayFull) {
		t.Fatalf("over quota: %v", err)
	}
	other := party.Fingerprint{0xbb}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return log.Record(w, other, party.MessageID{0xff, 0xff, 3}, far, t0) }); err != nil {
		t.Fatalf("another sender was refused: %v", err)
	}
	// The quota frees as entries expire.
	if err := s.Update(ctx, func(w ports.NamedWriter) error {
		return log.Record(w, snd, party.MessageID{0xff, 0xff, 4}, far.Add(2*time.Hour), far.Add(time.Minute))
	}); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

// A record written before scopes existed reads as the most restrictive scope.
// spec: SPO-Xparty-INV-010
func TestOldRecordReadsAsEmptyScope(t *testing.T) {
	ctx := context.Background()
	s := newMem()
	p := party.Party{Identity: party.Identity{Label: "old", Created: t0}, Name: "old", Roles: []party.Role{party.RoleCoordinator},
		State: party.StateActive, EnrolledAt: t0}
	p.Identity.Ed25519[0], p.Identity.X25519[0] = 1, 1
	p.Fingerprint = p.Identity.Fingerprint()
	j := toJSON(p)
	j.Scope = nil // as an older record: no scope, and the older list of pools
	j.Roles = []string{"coordinator"}
	raw, _ := json.Marshal([]map[string]any{{"name": j.Name, "label": j.Label, "ed25519": j.Ed25519, "x25519": j.X25519, "created": j.Created,
		"fingerprint": j.Fingerprint, "roles": j.Roles, "pools": []string{"pool1x"}, "state": j.State, "enrolled_at": j.EnrolledAt}})
	s.data[recordsRef] = raw
	var got party.Party
	if err := s.View(ctx, func(r ports.NamedReader) error { var err error; got, err = Registry{}.ByName(r, "old"); return err }); err != nil {
		t.Fatal(err)
	}
	if len(got.Scope.KeyRoles) != 0 || len(got.Scope.Pools) != 0 || got.Scope.Unscoped {
		t.Fatalf("scope = %+v", got.Scope)
	}
	if party.CheckScope(got.Scope, custody.RoleStake, txview.TxView{Certificates: []txview.ViewCert{{Kind: txview.CertStakeDelegation, HasPool: true}}}) == nil {
		t.Fatal("an old record's coordinator may ask for something")
	}
}

// The registry refuses a second party with a node key already enrolled, and
// can change a party's scope.
// spec: SPO-Xparty-INV-018, SPO-Xparty-INV-010
func TestRegistryNodeKeyAndScope(t *testing.T) {
	ctx := context.Background()
	s, reg := newMem(), Registry{}
	a, dup := mkParty(2, "alice"), mkParty(4, "dup")
	n := *a.Identity.Node
	dup.Identity.Node = &n
	dup.Fingerprint = dup.Identity.Fingerprint()
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, a) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, dup) }); !errors.Is(err, party.ErrNodeKeyInUse) {
		t.Fatalf("a shared node key: %v", err)
	}
	narrow := party.Scope{KeyRoles: []custody.Role{custody.RoleStake}, Pools: []string{"p2"}}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.SetScope(w, "alice", narrow); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(r ports.NamedReader) error {
		got, err := reg.ByName(r, "alice")
		if err != nil || got.Scope.Unscoped || len(got.Scope.Pools) != 1 || got.Scope.Pools[0] != "p2" {
			t.Fatalf("%+v %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.SetScope(w, "nobody", narrow); return err }); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("unknown party: %v", err)
	}
}

// Rotate replaces a record by its revoked, renamed self and adds the new one in
// one write: after it, exactly one of the two is active, and a refused rotation
// writes nothing.
//
// spec: SPO-Xparty-INV-032
func TestRegistryRotateIsOneWrite(t *testing.T) {
	ctx := context.Background()
	s, reg := newMem(), Registry{}
	a, b, c := mkParty(1, "alice"), mkParty(3, "bob"), mkParty(5, "carol")
	if err := s.Update(ctx, func(w ports.NamedWriter) error {
		for _, p := range []party.Party{a, b} {
			if err := reg.Put(w, p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	retired := a
	retired.State, retired.Name = party.StateRevoked, party.RetiredName("alice", a.Fingerprint)
	next := c
	next.Name = "alice"
	// a refusal (the new identity's name is bob's) writes nothing
	clash := next
	clash.Name = "bob"
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return replace(w, reg, a.Fingerprint, retired, clash) }); !errors.Is(err, party.ErrNameTaken) {
		t.Fatalf("a name in use: %v", err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return replace(w, reg, party.Fingerprint{9}, retired, next) }); !errors.Is(err, party.ErrUnknownParty) {
		t.Fatalf("an old identity that is not there: %v", err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return replace(w, reg, a.Fingerprint, a, next) }); err == nil {
		t.Fatal("an old record that is still active was accepted as retired")
	}
	s.View(ctx, func(r ports.NamedReader) error {
		got, _ := reg.ByName(r, "alice")
		if got.Fingerprint != a.Fingerprint || !got.Active() {
			t.Fatalf("a refused rotation changed the registry: %+v", got)
		}
		return nil
	})
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return replace(w, reg, a.Fingerprint, retired, next) }); err != nil {
		t.Fatal(err)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		got, err := reg.ByName(r, "alice")
		if err != nil || got.Fingerprint != c.Fingerprint || !got.Active() {
			t.Fatalf("alice is %+v, %v", got, err)
		}
		old, err := reg.ByFingerprint(r, a.Fingerprint)
		if err != nil || old.Active() || old.Name != retired.Name {
			t.Fatalf("the old record is %+v, %v", old, err)
		}
		return nil
	})
}

// A party that keeps its tailcat node key through two rotations (A to B to C):
// the revoked records still carry the key and do not hold it. A second ACTIVE
// party with the key is still refused, and the key can be enrolled again once
// every record that has it is revoked.
//
// spec: SPO-Xparty-INV-032, SPO-Xparty-IF-002
func TestRegistryNodeKeyIsHeldByActiveRecordsOnly(t *testing.T) {
	ctx := context.Background()
	s, reg := newMem(), Registry{}
	n := party.NodeKey{9, 9}
	mk := func(seed byte, name string) party.Party {
		p := mkParty(seed, name)
		p.Identity.Node = &n
		p.Fingerprint = p.Identity.Fingerprint()
		return p
	}
	a, b, c, d := mk(1, "alice"), mk(3, "alice"), mk(5, "alice"), mk(7, "alice2")
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, a) }); err != nil {
		t.Fatal(err)
	}
	rotate := func(from, to party.Party) error {
		retired := from
		retired.State, retired.Name = party.StateRevoked, party.RetiredName("alice", from.Fingerprint)
		return s.Update(ctx, func(w ports.NamedWriter) error { return replace(w, reg, from.Fingerprint, retired, to) })
	}
	if err := rotate(a, b); err != nil {
		t.Fatalf("A to B: %v", err)
	}
	if err := rotate(b, c); err != nil {
		t.Fatalf("B to C: %v", err)
	}
	// another active party with the same node key is refused
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, d) }); !errors.Is(err, party.ErrNodeKeyInUse) {
		t.Fatalf("a node key held by the active C: %v", err)
	}
	// revoke C: the key is free for a new enrollment
	if err := s.Update(ctx, func(w ports.NamedWriter) error { _, err := reg.Revoke(w, "alice"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(w ports.NamedWriter) error { return reg.Put(w, d) }); err != nil {
		t.Fatalf("re-enrolling the node key after every record with it was revoked: %v", err)
	}
	s.View(ctx, func(r ports.NamedReader) error {
		ps, _ := reg.List(r)
		if keys := party.AllowedNodeKeys(ps); len(keys) != 1 || keys[0] != n {
			t.Errorf("allow-list %v", keys)
		}
		return nil
	})
}

// replace is what an accepted rotation does to the registry: the root's Replace between
// Load and Save (party.Registry.Rotate calls it after the check of the statement).
func replace(w ports.NamedWriter, reg Registry, old party.Fingerprint, retired, next party.Party) error {
	g, err := reg.Load(w)
	if err != nil {
		return err
	}
	if err := g.Replace(old, retired, next); err != nil {
		return err
	}
	return reg.Save(w, g)
}

// testdata/replay-before-domain.txt was written by the code before the rules of the
// log were in the domain: a log of three ids of two senders, and the same log after
// a fourth was recorded 90 minutes later. It loads, and the same record writes the
// same bytes. The older form, without senders, loads too and is written anew.
//
// spec: SPO-Xparty-INV-007, SPO-Xparty-INV-022
func TestAReplayLogOfTheCodeBeforeIsKeptByteForByte(t *testing.T) {
	ctx := context.Background()
	text, err := os.ReadFile("testdata/replay-before-domain.txt")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(text))
	before, _ := hex.DecodeString(lines[0])
	later := t0.Add(90 * time.Minute)
	record := func(old []byte) (string, error) {
		s := newMem()
		s.data[replayRef] = old
		for i, want := range []bool{true, true, true, false} {
			s.View(ctx, func(r ports.NamedReader) error {
				if got, err := (Replay{}).Seen(r, party.MessageID{byte(i + 1), 2}, t0); err != nil || got != want {
					t.Errorf("id %d: seen %v, %v", i+1, got, err)
				}
				return nil
			})
		}
		err := s.Update(ctx, func(w ports.NamedWriter) error {
			return Replay{}.Record(w, party.Fingerprint{0xbb, 1}, party.MessageID{4, 2}, t0.Add(5*time.Hour), later)
		})
		return hex.EncodeToString(s.data[replayRef]), err
	}
	if got, err := record(before); err != nil || got != lines[1] {
		t.Errorf("%v\n got %s\nwant %s", err, got, lines[1])
	}
	var legacy []byte
	for b := before[len(replayMagic):]; len(b) > 0; b = b[entryLen:] {
		legacy = append(legacy, b[20:entryLen]...)
	}
	want, _ := hex.DecodeString(lines[1])
	for i := range 2 { // the two old ones have no sender
		clear(want[len(replayMagic)+i*entryLen:][:20])
	}
	if got, err := record(legacy); err != nil || got != hex.EncodeToString(want) {
		t.Errorf("the older form: %v\n got %s\nwant %x", err, got, want)
	}
}
