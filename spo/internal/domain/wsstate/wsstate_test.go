package wsstate

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
)

var (
	ws = strings.Repeat("ab", 16)
	w1 = strings.Repeat("1", 32)
	w2 = strings.Repeat("2", 32)
)

func blob(t *testing.T, c Claim, id string) Blob {
	t.Helper()
	b, err := NewBlob(c, strings.Repeat(id, 32), 100, strings.Repeat(id, 64))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func first(t *testing.T) State {
	t.Helper()
	s, err := First(ws, blob(t, FirstClaim(ws), "a"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A later claim ends an earlier one: the earlier writer can neither commit nor
// retire, on the state it knew or on the current one it is shown, and claims are
// ordered at least as the leases are.
//
// spec: SPO-Xstate-INV-002
func TestALaterClaimFencesAnEarlierOne(t *testing.T) {
	s := first(t)
	a, ca, err := s.Claim(w1, 7)
	if err != nil || a.Generation != 7 || a.Revision != 2 || a.Blob != s.Blob {
		t.Fatalf("%+v %v", a, err)
	}
	b, cb, err := a.Claim(w2, 3) // a lease generation behind never lowers the state's
	if err != nil || b.Generation != 8 {
		t.Fatalf("%+v %v", b, err)
	}
	if _, err := b.Commit(ca, blob(t, ca, "b")); !errors.Is(err, ErrFenced) {
		t.Fatalf("the fenced writer's commit: %v", err)
	}
	if _, err := b.Retire(ca); !errors.Is(err, ErrFenced) {
		t.Fatalf("the fenced writer's retirement: %v", err)
	}
	c, err := b.Commit(cb, blob(t, cb, "c"))
	if err != nil || c.Revision != 4 || c.Generation != 8 {
		t.Fatalf("%+v %v", c, err)
	}
	r, err := c.Retire(cb)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Claim(w1, 100); !errors.Is(err, ErrRetired) {
		t.Fatalf("a claim of a retired state: %v", err)
	}
	if _, err := r.Commit(cb, blob(t, cb, "d")); !errors.Is(err, ErrRetired) {
		t.Fatalf("a commit to a retired state: %v", err)
	}
}

// What a lost answer meant, from what the store shows afterwards.
//
// spec: SPO-Xstate-INV-004
func TestSettle(t *testing.T) {
	s := first(t)
	prev, c, _ := s.Claim(w1, 1)
	next, _ := prev.Commit(c, blob(t, c, "b"))
	after, c2, _ := next.Claim(w2, 1)
	after2, _ := after.Commit(c2, blob(t, c2, "c"))
	instead, _, _ := prev.Claim(w2, 1)
	claim2, _, _ := s.Claim(w2, 1)
	foreign := next
	foreign.Workspace = strings.Repeat("cd", 16)
	for name, tc := range map[string]struct {
		prev, next, seen State
		want             Settled
	}{
		"it is the state":                           {prev, next, next, Landed},
		"the state is unchanged":                    {prev, next, prev, NotYet},
		"claimed after it":                          {prev, next, after, Landed},
		"claimed instead of it":                     {prev, next, instead, NeverLands},
		"moved on twice":                            {prev, next, after2, Unsettled},
		"an older state":                            {prev, next, s, Unsettled},
		"another workspace":                         {prev, next, foreign, Unsettled},
		"another writer's claim instead of a claim": {s, prev, claim2, NeverLands},
	} {
		if got := Settle(tc.prev, tc.next, tc.seen); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// spec: SPO-Xstate-IF-001
func TestTheEncodingIsStrict(t *testing.T) {
	s, _, _ := first(t).Claim(w1, 1)
	b, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(b); err != nil || got != s {
		t.Fatalf("%+v %v", got, err)
	}
	big := State{Workspace: ws, Generation: math.MaxUint64, Writer: w1, Revision: math.MaxUint64, Status: Retired,
		Blob: Blob{Name: BlobPrefix + "18446744073709551615-" + w1, Size: MaxBlobSize, SHA256: strings.Repeat("f", 64)}}
	if b, err := Encode(big); err != nil || len(b) > MaxStateBytes {
		t.Fatalf("the largest: %d bytes %v", len(b), err)
	}
	if _, _, err := big.Claim(w2, 1); !errors.Is(err, ErrRetired) {
		t.Fatal(err)
	}
	big.Status = Live
	if _, _, err := big.Claim(w2, 1); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a claim past the last counter: %v", err)
	}
	text := string(b)
	rep := func(a, b string) string { return strings.Replace(text, a, b, 1) }
	for name, x := range map[string]string{
		"empty":            "",
		"another version":  rep("spo-workspace 1", "spo-workspace 2"),
		"a trailing line":  text + "x 1\n",
		"no final newline": strings.TrimSuffix(text, "\n"),
		"a leading zero":   rep("generation 2", "generation 02"),
		"a zero":           rep("revision 2", "revision 0"),
		"a status":         rep("status live", "status gone"),
		"a path as a blob": rep("blob blobs/", "blob ../blobs/"),
		"another object":   rep("blob blobs/1-", "blob lease/1-"),
		"a carriage":       rep("status live", "status live\r"),
		"a size over 1GiB": rep("size 100", "size 1073741825"),
		"oversized":        text + strings.Repeat("x", MaxStateBytes),
	} {
		if _, err := Decode([]byte(x)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// spec: SPO-Xstate-IF-001
func FuzzDecode(f *testing.F) {
	f.Add([]byte("spo-workspace 1\nworkspace " + ws + "\n"))
	b := Blob{Name: BlobPrefix + "1-" + w1, Size: 1, SHA256: strings.Repeat("0", 64)}
	s, _ := First(ws, b)
	e, _ := Encode(s)
	f.Add(e)
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := Decode(in)
		if err != nil {
			return
		}
		if out, err := Encode(s); err != nil || !bytes.Equal(out, in) {
			t.Fatalf("%q decodes to %+v, encodes to %q (%v)", in, s, out, err)
		}
	})
}

// A workspace arrives only where it is not in use: after it was moved away, or
// over a copy nobody claimed.
//
// spec: SPO-Xstate-INV-008
func TestArriveNeverReplacesAWorkspaceInUse(t *testing.T) {
	s := first(t)
	b := blob(t, FirstClaim(ws), "b")
	n, err := s.Arrive(b)
	if err != nil || n.Blob != b || n.Generation != 2 || !n.Unclaimed() || n.Status != Live {
		t.Fatalf("over an unclaimed copy: %+v %v", n, err)
	}
	c, cl, _ := n.Claim(w1, 1)
	if _, err := c.Arrive(b); !errors.Is(err, ErrInUse) {
		t.Fatalf("over a claimed one: %v", err)
	}
	r, _ := c.Retire(cl)
	if n, err := r.Arrive(b); err != nil || n.Status != Live || n.Generation != 4 {
		t.Fatalf("after a move away: %+v %v", n, err)
	}
}
