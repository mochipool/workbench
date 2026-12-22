// Package signing is the signing session: the witnesses of several holders over one
// transaction body. It is an aggregate of its own, whatever the transaction is (a pool
// registration, a retirement, a vote, a payment out of a shared wallet) and wherever
// it is stored. The rules that it keeps:
//
//   - one body, final from the moment the session opens, named by its hash;
//   - the slots are the keys that the body asks for (Required), and not what
//     whoever opened the session says;
//   - a witness is stored only when it verifies over the body and its key is the
//     slot's, whichever way it came: a signer here, a file, an answer of a peer;
//   - what a cold key signs travels as a file and never over a network;
//   - after its last slot the session takes nothing and gives nothing.
//
// Who asks a peer, by which message, is the business of Collaboration; a slot
// records only the fingerprint of the party that is asked.
package signing

import (
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// Type says what the transaction is, in the words that upstream's witness files use.
type Type string

// The types: the two registrations of SPO-05c-INV-002, which differ in the deposit,
// and any other transaction (SPO-Xparty-INV-013).
const (
	PoolRegistration   Type = "PoolRegistration"
	PoolReRegistration Type = "PoolReRegistration"
	GenericTransaction Type = "Transaction"
)

// State is the derived state of a session (spec/upstream/scripts/05d, the lifecycle
// table).
type State string

// The states. Absent is the state of no session; Submitted and Discarded are the two
// ways it ends.
const (
	Absent         State = "Absent"
	OpenIncomplete State = "OpenIncomplete"
	OpenComplete   State = "OpenComplete"
	Expired        State = "Expired"
	Submitted      State = "Submitted"
	Discarded      State = "Discarded"
)

// Refusals of a session.
var (
	// ErrNotOpen: the session accepts no witness in its state.
	ErrNotOpen = errors.New("the witness collection is not open")
	// ErrUnknownSlot: the session has no such slot.
	ErrUnknownSlot = errors.New("the witness collection has no such slot")
	// ErrSlotFilled: the slot already holds a witness.
	ErrSlotFilled = errors.New("the slot already holds a witness")
	// ErrVersionConflict: the session changed since the caller read it.
	ErrVersionConflict = errors.New("the witness collection changed since it was read")
	// ErrByFileOnly: the key of the slot signs by witness file, never at the
	// request of a peer.
	ErrByFileOnly = errors.New("this key signs by witness file only")
	// ErrMalformed: a stored or opened session is malformed.
	ErrMalformed = errors.New("malformed witness collection")
	// ErrEnough: the script of the shared wallet has as many signatures as it asks for.
	ErrEnough = errors.New("the shared wallet has all the signatures that its script asks for: no other is needed")
)

// Slot is one signature the transaction needs: which key (a role and a key
// hash), who signs (the co-signer it is assigned to, if any), and the
// witness once it is in. A slot is the unit of the multi-party protocol
// (SPO-Xparty-PRE-005): a response fills it only after the witness verifies
// against the stored body and the slot's key hash.
type Slot struct {
	// Name is the slot name upstream uses as the key of `witnesses`:
	// `<pool>.node`, the payer's name, `<owner>.staking` (SPO-05c-INV-005).
	// Name is for display and export only: the stored slot names the key
	// identity it needs (Role and KeyHash), never a holder (ADR 0010 decision 4).
	Name    string
	Role    custody.Role
	KeyHash txbuild.KeyHash
	// PartyFingerprint is the ADR 0005 fingerprint of the co-signer the slot
	// is assigned to: a routing instruction, not a holder. The zero value is
	// an unassigned slot. It survives a rename of the party.
	PartyFingerprint identity.Fingerprint
	// LegacyParty is the party NAME an older descriptor stored under `party`.
	// It is read only so that ResolveLegacyParties can turn it into a
	// fingerprint when an existing session is opened; it is never written.
	LegacyParty string
	// Witness is nil while the slot is empty.
	Witness *txbuild.Witness
	// Unauthenticated records that the witness arrived in a witness file, with no
	// party identity behind it (SPO-Xparty-IF-007). It is verified all the same.
	Unauthenticated bool
	// Script marks the key of a member of a native script (a shared wallet's stake
	// key), for which no peer can be asked: see CheckParty. It is read from the record
	// beside the session (Collected.Keys, MarkScripts) and not stored with the slot.
	Script bool
	// Member marks the payment key of a member of the shared wallet that the
	// transaction spends (Session.Needed). Such a key may sign over a session, because
	// its holder's device has the wallet too and works out itself that nothing but that
	// wallet's money moves (SPO-Xparty-SEC-604). Not stored with the slot, like Script.
	Member bool
}

// Assigned reports a slot assigned to a co-signer.
func (s Slot) Assigned() bool { return s.PartyFingerprint != (identity.Fingerprint{}) }

// Filled reports a slot with a witness.
func (s Slot) Filled() bool { return s.Witness != nil }

// MayAssign reports a slot that may be given to an enrolled party, who is asked for it
// over a session. Which roles sign that way is custody's rule.
//
// The one payment key among them is that of a member of the shared wallet that is spent.
//
// spec: SPO-Xparty-INV-203, SPO-Xparty-IF-301, SPO-Xparty-SEC-842, SPO-Xparty-SEC-600, SPO-Xparty-SEC-604
func (s Slot) MayAssign() bool {
	return !s.Script && s.Role.SignsOverSession() || s.Member && s.Role == custody.RolePayment
}

// CheckParty refuses to give the slot to a peer when its key signs by file only: every
// key but one that MayAssign. A stake key that signs as a member of a script is among
// those, because the request a peer reads cannot tell it which script. A pool's cold
// key may name its holder: that request travels as a file (SPO-Xparty-PRE-202) and the
// queue refuses it a session. A slot without a role is one that upstream opened.
//
// spec: SPO-Xparty-SEC-600
func (s Slot) CheckParty(to identity.Fingerprint) error {
	if to == (identity.Fingerprint{}) || s.Role == custody.RolePoolCold || s.Role == "" || s.MayAssign() {
		return nil
	}
	return fmt.Errorf("%w: %s is the %s key", ErrByFileOnly, s.Name, s.Role)
}

// NeverOverNetwork is the rule for a cold key: its slot names a cold role, or its key
// is known to have had one (everCold, which the caller reads from the history of the
// key; a history that cannot be read counts as cold).
//
// spec: SPO-Xparty-PRE-004, SPO-Xparty-SEC-842
func (s Slot) NeverOverNetwork(everCold bool) bool { return s.Role.IsCold() || everCold }

// Session is the aggregate: the transaction body and one slot per signature. It is
// a value: every change returns a new Session with the version advanced, so a store
// can commit it as a compare-and-set (SPO-Xparty-INV-014).
type Session struct {
	// ID is the Unix second of the moment it was opened (SPO-05c-INV-001); a
	// witness is bound to it and to the body hash, which is Body.ID.
	ID   uint64
	Type Type
	// TTL is the transaction's validity end slot.
	TTL       uint64
	PayName   string
	PayAmount chain.Lovelace // deposit + fee
	PayReturn chain.Lovelace // the change
	Body      txbuild.TxBody
	// HardwareWalletIncluded and MetadataFiles are the display fields of
	// SPO-05c-OUT-002.
	HardwareWalletIncluded bool
	MetadataFiles          string
	Version                uint64
	Slots                  []Slot
	// Needed, when set, is how many signatures complete the session: the slots are
	// members of one shared wallet, and its script asks for that many of them. Zero
	// asks for every slot.
	Needed int

	closed State // Submitted or Discarded, else empty
}

// Open starts a session for the body and the slots of s. The body is final: nothing
// in it changes afterwards. Slot names are unique, no slot is filled, and the slots
// are the keys the body asks for (Required.Check); need is Unchecked only where no
// reader of transactions is wired.
//
// spec: SPO-05c-INV-001, SPO-05c-INV-003, SPO-05c-INV-005, SPO-05c-OUT-002, SPO-Xparty-INV-012, SPO-Xparty-PRE-003, SPO-Xparty-SEC-841
func Open(s Session, need Required) (Session, error) {
	if s.ID == 0 {
		return Session{}, fmt.Errorf("%w: id 0 means no collection", ErrMalformed)
	}
	if s.Type != PoolRegistration && s.Type != PoolReRegistration && s.Type != GenericTransaction {
		return Session{}, fmt.Errorf("%w: type %q", ErrMalformed, s.Type)
	}
	if len(s.Body.CBOR) == 0 || s.Body.ID == (chain.TxID{}) {
		return Session{}, fmt.Errorf("%w: no body", ErrMalformed)
	}
	if len(s.Slots) == 0 {
		return Session{}, fmt.Errorf("%w: no slots", ErrMalformed)
	}
	seen := map[string]bool{}
	for _, sl := range s.Slots {
		if sl.Name == "" || seen[sl.Name] {
			return Session{}, fmt.Errorf("%w: slot name %q is empty or repeated", ErrMalformed, sl.Name)
		}
		seen[sl.Name] = true
		if sl.Witness != nil {
			return Session{}, fmt.Errorf("%w: slot %q is filled at open", ErrMalformed, sl.Name)
		}
		if err := sl.CheckParty(sl.PartyFingerprint); err != nil {
			return Session{}, err
		}
	}
	if err := need.CheckSession(s); err != nil {
		return Session{}, err
	}
	s.Slots = append([]Slot(nil), s.Slots...)
	s.Version, s.closed = 1, ""
	return s, nil
}

// State derives the state from the slots and the chain tip. A session is Expired
// when its TTL is at or below the tip: a transaction is invalid from its TTL slot on,
// so nothing is collected for it after that. Expiry is a function of time, nothing is
// stored (SPO-05d-INV-003, which is looser by one slot, and SPO-Xparty-INV-015, which
// is the rule here). There is no arithmetic on the tip, so no tip overflows it.
func (s Session) State(tipSlot uint64) State {
	if s.closed != "" {
		return s.closed
	}
	if s.TTL <= tipSlot {
		return Expired
	}
	if len(s.Missing()) > 0 {
		return OpenIncomplete
	}
	return OpenComplete
}

// StateAtTip is State, under the name the multi-party code uses (SPO-Xparty-INV-015,
// PRE-006).
func (s Session) StateAtTip(tip uint64) State { return s.State(tip) }

// Enough reports that the script of the shared wallet has its signatures.
//
// spec: SPO-Xparty-INV-605
func (s Session) Enough() bool { return s.Needed > 0 && s.signed() >= s.Needed }

func (s Session) signed() (n int) {
	for _, sl := range s.Slots {
		if sl.Filled() {
			n++
		}
	}
	return n
}

// Unsigned is how many slots are empty, wanted or not.
func (s Session) Unsigned() int { return len(s.Slots) - s.signed() }

// StillNeeded is how many signatures the session waits for: fewer than Missing names
// when a shared wallet asks for some of its members only.
func (s Session) StillNeeded() int {
	if s.Needed > 0 {
		return max(s.Needed-s.signed(), 0)
	}
	return s.Unsigned()
}

// Missing lists the names of the empty slots that a signature is still taken for, in
// slot order.
func (s Session) Missing() []string {
	if s.Enough() {
		return nil
	}
	var out []string
	for _, sl := range s.Slots {
		if !sl.Filled() {
			out = append(out, sl.Name)
		}
	}
	return out
}

func (s Session) index(name string) int {
	for i, sl := range s.Slots {
		if sl.Name == name {
			return i
		}
	}
	return -1
}

// Slot returns the slot with the name.
func (s Session) Slot(name string) (Slot, bool) {
	if i := s.index(name); i >= 0 {
		return s.Slots[i], true
	}
	return Slot{}, false
}

// verify is the one check of a witness: it signs the hash of the stored body, and its
// key is the slot's.
func (s Session) verify(sl Slot, w txbuild.Witness) error {
	want, err := identity.NewRef(identity.KindKeyHash, sl.KeyHash[:])
	if err != nil {
		return err
	}
	if err := custody.VerifyTxWitness(s.Body.ID, w.VKey, w.Signature, want); err != nil {
		return fmt.Errorf("the witness for slot %q: %w", sl.Name, err)
	}
	return nil
}

// Witnesses returns the witnesses in slot order, each verified again: the session may
// have been read from a store since it took them. It fails while one is missing.
// Assembly uses nothing but these and the stored body (SPO-Xparty-OUT-005).
//
// spec: SPO-Xparty-OUT-301, SPO-Xparty-SEC-843
func (s Session) Witnesses() ([]txbuild.Witness, error) {
	var out []txbuild.Witness
	for _, sl := range s.Slots {
		if !sl.Filled() {
			if s.Enough() {
				continue
			}
			return nil, fmt.Errorf("slot %q is empty", sl.Name)
		}
		if err := s.verify(sl, *sl.Witness); err != nil {
			return nil, err
		}
		out = append(out, *sl.Witness)
	}
	return out, nil
}

// Fill is a witness offered for a slot.
type Fill struct {
	Slot    string
	Witness txbuild.Witness
	// ExpectVersion is the version of the session the caller read; the
	// fill is refused when the session has moved on.
	ExpectVersion uint64
	// Overwrite accepts replacing a filled slot (SPO-05d-PR-002).
	Overwrite bool
	// Unauthenticated marks a witness that came from a witness file
	// (SPO-Xparty-IF-007).
	Unauthenticated bool
}

// Fill verifies the witness and, when it holds, stores it in the slot. The
// checks are those of SPO-Xparty-PRE-005 that a session can make by
// itself: the session is open at this tip, the slot exists and is empty,
// the version is the caller's, the signature verifies over the body hash and
// the verification key hashes to the slot's key. The slot is untouched on
// any refusal. Local signers, files and remote responses take this one path.
//
// spec: SPO-05d-INV-006, SPO-05d-SEC-003, SPO-Xparty-PRE-005, SPO-Xparty-INV-014, SPO-Xparty-INV-015
func (s Session) Fill(f Fill, tipSlot uint64) (Session, error) {
	if st := s.State(tipSlot); st != OpenIncomplete && st != OpenComplete {
		return s, fmt.Errorf("%w: it is %s", ErrNotOpen, st)
	}
	if f.ExpectVersion != s.Version {
		return s, fmt.Errorf("%w: version %d, expected %d", ErrVersionConflict, s.Version, f.ExpectVersion)
	}
	i := s.index(f.Slot)
	if i < 0 {
		return s, fmt.Errorf("%w: %q", ErrUnknownSlot, f.Slot)
	}
	if s.Slots[i].Filled() && !f.Overwrite {
		return s, fmt.Errorf("%w: %q", ErrSlotFilled, f.Slot)
	}
	if err := s.verify(s.Slots[i], f.Witness); err != nil {
		return s, err
	}
	// The fee was counted for as many signatures as the script asks for.
	if s.Enough() && !s.Slots[i].Filled() {
		return s, fmt.Errorf("%w (%d)", ErrEnough, s.Needed)
	}
	out := s.changed()
	w := f.Witness
	out.Slots[i].Witness, out.Slots[i].Unauthenticated = &w, f.Unauthenticated
	return out, nil
}

// Import is Fill for a witness file, which may be taken in twice: when the slot holds
// this very witness already, the session is returned as it is and changed is false.
// Another witness for a filled slot is still refused without Overwrite.
//
// spec: SPO-05d-OUT-003, SPO-05d-PR-002, SPO-Xparty-INV-844
func (s Session) Import(f Fill, tipSlot uint64) (out Session, changed bool, err error) {
	if st := s.State(tipSlot); st == OpenIncomplete || st == OpenComplete {
		if sl, ok := s.Slot(f.Slot); ok && f.ExpectVersion == s.Version && sl.Filled() && *sl.Witness == f.Witness && s.verify(sl, f.Witness) == nil {
			return s, false, nil
		}
	}
	f.Unauthenticated = true
	out, err = s.Fill(f, tipSlot)
	return out, err == nil, err
}

// changed is a copy that may be changed, with the next version.
func (s Session) changed() Session {
	s.Slots = append([]Slot(nil), s.Slots...)
	s.Version++
	return s
}

// Unassign takes an empty slot from the remote party it was assigned to
// (SPO-Xparty-INV-005: a revoked party's unfilled slots become unassigned).
// A filled slot keeps its witness and its party: the witness was verified.
// The slot stays remote, with no party, until the operator assigns another.
func (s Session) Unassign(name string) (Session, error) {
	return s.Assign(name, identity.Fingerprint{})
}

// Assign says which party is asked for an empty slot; the zero fingerprint is
// nobody. The slot keeps its key, so nothing that was signed changes. A key that
// signs by file only is given to nobody (CheckParty).
//
// spec: SPO-Xparty-SEC-600
func (s Session) Assign(name string, to identity.Fingerprint) (Session, error) {
	i := s.index(name)
	if i < 0 {
		return s, fmt.Errorf("%w: %q", ErrUnknownSlot, name)
	}
	if s.Slots[i].Filled() {
		return s, fmt.Errorf("%w: %q", ErrSlotFilled, name)
	}
	if err := s.Slots[i].CheckParty(to); err != nil {
		return s, err
	}
	out := s.changed()
	out.Slots[i].PartyFingerprint = to
	return out, nil
}

// Reassign moves every unfilled slot assigned to the party with fingerprint
// from to the party with fingerprint to (a rotation of the co-signer's
// identity, SPO-Xparty-INV-032): a filled slot keeps its verified witness and
// its party. It reports how many slots moved; the version advances only then.
func (s Session) Reassign(from, to identity.Fingerprint) (Session, int) {
	out, n := s.changed(), 0
	for i, sl := range out.Slots {
		if sl.Assigned() && sl.PartyFingerprint == from && !sl.Filled() {
			out.Slots[i].PartyFingerprint = to
			n++
		}
	}
	if n == 0 {
		return s, 0
	}
	return out, n
}

// Close ends the session as Submitted or Discarded.
func (s Session) Close(state State) (Session, error) {
	if state != Submitted && state != Discarded {
		return s, fmt.Errorf("%w: a collection ends as Submitted or Discarded, not %s", ErrMalformed, state)
	}
	s.closed = state
	s.Version++
	return s, nil
}

// Key is the key of a slot as this workspace has it.
type Key struct {
	Role    custody.Role
	KeyHash txbuild.KeyHash
	// Party is who is asked when the slot names nobody.
	Party identity.Fingerprint
}

// Bind gives a slot of a session that an upstream script opened, which names no key,
// its key; a slot that names another key than k is an error. It is no change of the
// session: the version stays.
//
// spec: SPO-Xparty-INV-840
func (s Session) Bind(name string, k Key) (Session, error) {
	i := s.index(name)
	if i < 0 {
		return s, fmt.Errorf("%w: %q", ErrUnknownSlot, name)
	}
	out := s
	out.Slots = append([]Slot(nil), s.Slots...)
	sl := &out.Slots[i]
	if sl.KeyHash == (txbuild.KeyHash{}) {
		sl.KeyHash, sl.Role = k.KeyHash, k.Role
	} else if sl.KeyHash != k.KeyHash {
		return s, fmt.Errorf("%w: slot %q is bound to another key than the one here", ErrMalformed, name)
	}
	if !sl.Assigned() {
		sl.PartyFingerprint = k.Party
	}
	return out, nil
}

// MarkScripts marks the stake slots whose public key is kept beside a stored session
// (Collected.Keys): they are members of a script. It refuses a record that gives one of
// them to a party. With Collected.Needed the slots are the members of the shared wallet
// that is spent.
//
// spec: SPO-Xparty-SEC-600, SPO-Xparty-SEC-604
func (s Session) MarkScripts(about Collected) (Session, error) {
	s.Slots = append([]Slot(nil), s.Slots...)
	if about.Needed != 0 {
		if s.Needed = about.Needed; s.Needed < 0 || s.Needed > len(s.Slots) {
			return s, fmt.Errorf("%w: %d signatures of %d", ErrMalformed, s.Needed, len(s.Slots))
		}
		for i := range s.Slots {
			s.Slots[i].Member = s.Slots[i].Role == custody.RolePayment
		}
	}
	for _, k := range about.Keys {
		i := s.index(k[0])
		if i < 0 || s.Slots[i].Role != custody.RoleStake {
			continue
		}
		s.Slots[i].Script = true
		if err := s.Slots[i].CheckParty(s.Slots[i].PartyFingerprint); err != nil {
			return s, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
	}
	return s, nil
}

// ResolveLegacyParties resolves the party names that an older descriptor
// stored to fingerprints through byName, and clears them.
// It returns the names that no longer resolve: their slots stay unassigned
// and the caller reports them.
func (s *Session) ResolveLegacyParties(byName func(string) (identity.Fingerprint, bool)) []string {
	var lost []string
	for i := range s.Slots {
		n := s.Slots[i].LegacyParty
		if n == "" {
			continue
		}
		s.Slots[i].LegacyParty = ""
		if fp, ok := byName(n); ok && !s.Slots[i].Assigned() {
			s.Slots[i].PartyFingerprint = fp
		} else if !ok {
			lost = append(lost, n)
		}
	}
	return lost
}
