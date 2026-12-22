// Package wsstate is where a workspace's state is, as an aggregate: which sealed
// copy is the current one, who may replace it, and whether the workspace is
// still at this place at all. It knows no store, no location and no clock.
//
// # The model
//
// A State is the current pointer: the workspace id, the sealed copy it names
// (Blob), the writer that may replace it (its id and its generation), a revision
// raised at every change, and a status. A Claim is one writer's authority over
// the state. The rules:
//
//   - a writer claims the state before it reads the copy it builds on (Claim):
//     the generation goes up, and never below the generation of its lease, so
//     the claims of two writers are ordered as their leases are;
//   - a commit names a new copy and is allowed only to the writer whose claim
//     the state still carries (Commit). A later claim ends an earlier one for
//     good, whatever the earlier writer still believes about its lease;
//   - a state that was moved away is retired: it is never claimed, committed or
//     opened again (Retire);
//   - every change raises the revision, so every change gives other bytes and a
//     store that replaces only what it was shown can tell them apart.
//
// The state is not authenticated: it names no secret and proves nothing. What
// makes a copy believable is that it unlocks and verifies, and what makes it
// recent is the head each computer remembers.
package wsstate

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Status is the state's status.
type Status string

// The statuses.
const (
	Live    Status = "live"
	Retired Status = "retired"
)

var (
	// ErrFenced: the state carries another writer's claim. This writer's change
	// is not part of the workspace and it never writes again.
	ErrFenced = errors.New("another spo claimed the workspace after this one, so this one may not change it any more")
	// ErrRetired: the workspace was moved away from this place.
	ErrRetired = errors.New("the workspace was moved away from this location: it is not opened here any more")
	// ErrInUse: a workspace arrives where one is already in use.
	ErrInUse = errors.New("the location already holds this workspace, in use")
	// ErrOutdated: the state was put back to an older one.
	ErrOutdated = errors.New("the location names an older state than the newest sealed copy it holds: the storage answered with an old object, or somebody put one back")
	// ErrMalformed: the pointer is not one this version reads.
	ErrMalformed = errors.New("the workspace pointer is not one this version can read")
	// ErrForeign: the pointer is of another workspace than the one expected.
	ErrForeign = errors.New("the location holds another workspace")
)

// Blob names one sealed copy: written once, never changed.
type Blob struct {
	Name   string // BlobPrefix, the generation of its writer, "-", 32 lower-case hex
	Size   int64
	SHA256 string // 64 lower-case hex, of the sealed bytes
}

// BlobPrefix starts the name of every sealed copy.
const BlobPrefix = "blobs/"

// MaxBlobSize bounds a sealed copy.
const MaxBlobSize = 1 << 30

// NewBlob names a copy a writer is about to store; id is 32 random hex.
func NewBlob(c Claim, id string, size int64, sha256 string) (Blob, error) {
	b := Blob{Name: BlobPrefix + strconv.FormatUint(c.Generation, 10) + "-" + id, Size: size, SHA256: sha256}
	return b, b.check()
}

// ValidBlobName reports whether name is the name of a sealed copy.
func ValidBlobName(name string) bool {
	rest, ok := strings.CutPrefix(name, BlobPrefix)
	gen, id, ok2 := strings.Cut(rest, "-")
	_, err := decimal(gen)
	return ok && ok2 && err == nil && lowerHex(id, 32)
}

// Outdated reports whether the copies that are there show that the state was put
// back to an older one: a writer names its copies after its claim, and the state
// keeps the last claim, so a copy of a later generation than the state's was
// made under a claim this state does not know.
func (s State) Outdated(names []string) bool {
	for _, n := range names {
		if g, ok := BlobGeneration(n); ok && g > s.Generation {
			return true
		}
	}
	return false
}

// BlobGeneration is the generation of the claim a sealed copy was made under.
func BlobGeneration(name string) (uint64, bool) {
	gen, _, _ := strings.Cut(strings.TrimPrefix(name, BlobPrefix), "-")
	g, err := decimal(gen)
	return g, err == nil && ValidBlobName(name)
}

func (b Blob) check() error {
	if !ValidBlobName(b.Name) || b.Size <= 0 || b.Size > MaxBlobSize || !lowerHex(b.SHA256, 64) {
		return fmt.Errorf("%w: the sealed copy it names", ErrMalformed)
	}
	return nil
}

// State is the current pointer of a workspace.
type State struct {
	Workspace  string // 32 lower-case hex
	Generation uint64 // of the last claim
	Writer     string // 32 lower-case hex: the holder id of the last claim
	Revision   uint64 // raised at every change
	Status     Status
	Blob       Blob
}

// Claim is the authority of one writer.
type Claim struct {
	Workspace  string
	Writer     string
	Generation uint64
}

// nobody is the writer id of a state no writer claimed.
const nobody = "00000000000000000000000000000000"

// First is the state of a workspace that arrives at a place, claimed by nobody:
// its writer is the zero id.
func First(workspace string, b Blob) (State, error) {
	s := State{Workspace: workspace, Generation: 1, Writer: nobody, Revision: 1, Status: Live, Blob: b}
	return s, s.check()
}

// FirstClaim is the claim the first copy of a workspace is named under.
func FirstClaim(workspace string) Claim {
	return Claim{Workspace: workspace, Writer: nobody, Generation: 1}
}

func (s State) next() (State, error) {
	if s.Revision == math.MaxUint64 || s.Generation == math.MaxUint64 {
		return State{}, fmt.Errorf("%w: a counter is at its maximum", ErrMalformed)
	}
	s.Revision++
	return s, nil
}

// Claim gives the state to writer: the generation is one more than the last
// claim's and at least that of the writer's lease.
func (s State) Claim(writer string, lease uint64) (State, Claim, error) {
	if s.Status != Live {
		return State{}, Claim{}, ErrRetired
	}
	n, err := s.next()
	if err != nil {
		return State{}, Claim{}, err
	}
	n.Generation, n.Writer = max(s.Generation+1, lease), writer
	if err := n.check(); err != nil {
		return State{}, Claim{}, err
	}
	return n, Claim{Workspace: n.Workspace, Writer: writer, Generation: n.Generation}, nil
}

// Holds is nil when the state still carries the claim.
func (s State) Holds(c Claim) error {
	switch {
	case s.Workspace != c.Workspace:
		return ErrForeign
	case s.Generation != c.Generation || s.Writer != c.Writer:
		return ErrFenced
	case s.Status != Live:
		return ErrRetired
	}
	return nil
}

// Commit makes b the current copy, for the writer whose claim the state carries.
func (s State) Commit(c Claim, b Blob) (State, error) {
	if err := s.Holds(c); err != nil {
		return State{}, err
	}
	n, err := s.next()
	if err != nil {
		return State{}, err
	}
	n.Blob = b
	return n, n.check()
}

// Unclaimed reports whether no writer ever claimed the state: a copy that
// arrived and was not used.
func (s State) Unclaimed() bool { return s.Writer == nobody }

// Arrive is the state of a workspace that comes to a place which already holds
// a state of it: allowed when the workspace had been moved away from here, or
// when the copy that arrived before was never claimed (an interrupted move).
// Any other state is somebody's workspace and is never replaced.
func (s State) Arrive(b Blob) (State, error) {
	if s.Status != Retired && !s.Unclaimed() {
		return State{}, ErrInUse
	}
	n, err := s.next()
	if err != nil {
		return State{}, err
	}
	n.Generation++
	n.Writer, n.Status, n.Blob = nobody, Live, b
	return n, n.check()
}

// Retire ends the workspace at this place, for the writer whose claim the state
// carries. The copy it names stays named.
func (s State) Retire(c Claim) (State, error) {
	if err := s.Holds(c); err != nil {
		return State{}, err
	}
	n, err := s.next()
	if err != nil {
		return State{}, err
	}
	n.Status = Retired
	return n, n.check()
}

// Settled is what a later look at the state says about a change whose answer
// was lost.
type Settled int

// The verdicts of Settle.
const (
	// NotYet: the state is still the one the change was made to: it may land, and
	// sending the same change again is harmless.
	NotYet Settled = iota
	// Landed: the change is, or was before a later one, the state.
	Landed
	// NeverLands: the state moved on without it.
	NeverLands
	// Unsettled: the state moved on and does not say whether the change was part
	// of it.
	Unsettled
)

// Settle says what became of the change from prev to next when the state is
// seen: seen is what the store holds now.
func Settle(prev, next, seen State) Settled {
	switch {
	case seen == next:
		return Landed
	case seen == prev:
		return NotYet
	case seen.Workspace != next.Workspace || seen.Revision <= prev.Revision:
		// another workspace, or an older state than the one this process saw: the
		// store does not say anything about the change
		return Unsettled
	case next.Blob != prev.Blob && seen.Blob == next.Blob:
		return Landed // another writer claimed the state after it
	case next.Blob != prev.Blob && seen.Blob == prev.Blob && seen.Revision == next.Revision:
		return NeverLands // another change took its place
	case next.Blob == prev.Blob && next.Writer != prev.Writer && seen.Revision == next.Revision:
		return NeverLands // another writer's claim took the claim's place
	}
	return Unsettled
}

// MaxStateBytes bounds the encoded state.
const MaxStateBytes = 512

// The encoding: nine lines "name value", in this order and no other.
var stateFields = [...]string{"spo-workspace", "workspace", "generation", "writer", "revision", "status", "blob", "size", "sha256"}

// Encode returns the state's bytes; it refuses what Decode would refuse.
func Encode(s State) ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	vals := [...]string{"1", s.Workspace, u(s.Generation), s.Writer, u(s.Revision), string(s.Status), s.Blob.Name, u(uint64(s.Blob.Size)), s.Blob.SHA256}
	var b strings.Builder
	for i, n := range stateFields {
		b.WriteString(n + " " + vals[i] + "\n")
	}
	return []byte(b.String()), nil
}

// Decode reads a state strictly: only what Encode writes is accepted.
func Decode(b []byte) (State, error) {
	bad := func(what string) (State, error) { return State{}, fmt.Errorf("%w: %s", ErrMalformed, what) }
	if len(b) > MaxStateBytes {
		return bad("it is too large")
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) != len(stateFields)+1 || lines[len(stateFields)] != "" {
		return bad("its number of lines")
	}
	var vals [len(stateFields)]string
	for i, n := range stateFields {
		v, ok := strings.CutPrefix(lines[i], n+" ")
		if !ok {
			return bad("line " + strconv.Itoa(i+1) + " is not " + n)
		}
		vals[i] = v
	}
	if vals[0] != "1" {
		return bad("its version")
	}
	gen, err1 := decimal(vals[2])
	rev, err2 := decimal(vals[4])
	size, err3 := decimal(vals[7])
	if err := errors.Join(err1, err2, err3); err != nil || size > MaxBlobSize {
		return bad("a number")
	}
	s := State{Workspace: vals[1], Generation: gen, Writer: vals[3], Revision: rev, Status: Status(vals[5]),
		Blob: Blob{Name: vals[6], Size: int64(size), SHA256: vals[8]}}
	return s, s.check()
}

func (s State) check() error {
	switch {
	case !lowerHex(s.Workspace, 32):
		return fmt.Errorf("%w: the workspace id", ErrMalformed)
	case !lowerHex(s.Writer, 32):
		return fmt.Errorf("%w: the writer id", ErrMalformed)
	case s.Generation == 0 || s.Revision == 0:
		return fmt.Errorf("%w: a counter of 0", ErrMalformed)
	case s.Status != Live && s.Status != Retired:
		return fmt.Errorf("%w: the status", ErrMalformed)
	}
	return s.Blob.check()
}

func decimal(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, errors.New("not a canonical decimal")
	}
	return v, nil
}

func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}
